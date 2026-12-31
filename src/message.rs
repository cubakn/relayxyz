use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::value::RawValue;

use crate::connection::ConnectionState;
use crate::event::{Event, KIND_AUTH, SerializedEvent, is_ephemeral, unix_now};
use crate::relay::Relay;
use crate::reply;
use crate::subscription::{Filter, Subscription};

const MAX_AUTH_WINDOW: u64 = 600;
const MAX_REQ_FILTERS: usize = 20;
pub const MAX_SUB_ID_CHARS: usize = 64;

pub enum Action {
    Reply(Vec<String>),
    Disconnect(String),
    Write(Arc<SerializedEvent>),
}

impl From<String> for Action {
    fn from(reply: String) -> Self {
        Self::Reply(vec![reply])
    }
}

enum Refusal {
    Message(String),
    AuthRequired(&'static str),
    RateLimited(String),
}

pub fn handle(text: &str, relay: &Relay, state: &mut ConnectionState) -> Action {
    let parts: Result<Vec<&RawValue>, _> = serde_json::from_str(text);

    // Charged before any work, including for messages that turn out to be invalid.
    if let Err(wait) = state
        .message_bucket
        .take(&relay.message_rate, Instant::now())
    {
        return message_rate_limited(parts.as_deref().unwrap_or_default(), wait, relay, state);
    }

    let Ok(parts) = parts else {
        return reply::notice("invalid JSON").into();
    };
    let Some((message_type, args)) = parts.split_first() else {
        return reply::notice("expected JSON array").into();
    };
    let Ok(message_type) = serde_json::from_str::<String>(message_type.get()) else {
        return reply::notice("first element must be string").into();
    };

    match message_type.as_str() {
        "EVENT" => handle_event(args, relay, state),
        "REQ" => Action::Reply(handle_req(args, relay, state)),
        "CLOSE" => handle_close(args, state).into(),
        "AUTH" => handle_auth(args, relay, state).into(),
        _ => reply::notice(&format!("unknown message type: {message_type}")).into(),
    }
}

/// Rejects in the shape the client is waiting for: OK for EVENT, CLOSED for REQ.
fn message_rate_limited(
    parts: &[&RawValue],
    wait: Duration,
    relay: &Relay,
    state: &mut ConnectionState,
) -> Action {
    #[derive(Deserialize)]
    struct EventId {
        id: String,
    }

    let message_type: String = parse_arg(parts, 0).unwrap_or_default();
    let sub_id: String = parse_arg(parts, 1).unwrap_or_default();
    if message_type == "REQ" {
        state.subscriptions.remove(&sub_id);
    }

    let reason = format!("too many messages, retry in {}s", retry_secs(wait));
    let to_reply = |message: &str| match message_type.as_str() {
        "EVENT" => {
            let id = parse_arg::<EventId>(parts, 1).map_or(String::new(), |e| e.id);
            reply::ok(&id, false, message)
        }
        "REQ" => reply::closed(&sub_id, message),
        _ => reply::notice(message),
    };
    rate_limited(&relay.rejections.messages, &reason, relay, state, to_reply)
}

fn rate_limited(
    rejections: &AtomicU64,
    reason: &str,
    relay: &Relay,
    state: &mut ConnectionState,
    to_reply: impl FnOnce(&str) -> String,
) -> Action {
    rejections.fetch_add(1, Ordering::Relaxed);
    let strikes = state.strikes.strike(relay.strike_window(), Instant::now());
    if strikes >= relay.config.abuse_strike_limit {
        Action::Disconnect(to_reply("rate-limited: too many violations, disconnecting"))
    } else {
        to_reply(&format!("rate-limited: {reason}")).into()
    }
}

fn handle_event(args: &[&RawValue], relay: &Relay, state: &mut ConnectionState) -> Action {
    let Some(arg) = args.first() else {
        return reply::notice("EVENT requires event object").into();
    };
    let event: Event = match serde_json::from_str(arg.get()) {
        Ok(event) => event,
        Err(e) => return reply::notice(&format!("bad event: {e}")).into(),
    };

    if let Err(refusal) = check_event(&event, relay, state) {
        let refuse = |message: &str| reply::ok(&event.id, false, message);
        return match refusal {
            Refusal::Message(message) => refuse(&message).into(),
            Refusal::AuthRequired(message) => {
                Action::Reply(with_challenge(refuse(message), relay, state))
            }
            Refusal::RateLimited(reason) => {
                rate_limited(&relay.rejections.events, &reason, relay, state, refuse)
            }
        };
    }

    let id = event.id.clone();
    let serialized = match SerializedEvent::new(event) {
        Ok(serialized) => Arc::new(serialized),
        Err(e) => return reply::ok(&id, false, &format!("error: {e}")).into(),
    };
    if is_ephemeral(serialized.event.kind) {
        let _ = relay.broadcast_tx.send(serialized);
        return reply::ok(&id, true, "").into();
    }
    Action::Write(serialized)
}

/// Checks run cheapest first, so the signature is last. Limiting before it is safe: the
/// sender is a pubkey proven by AUTH or the connection's IP, never a claimed pubkey.
fn check_event(event: &Event, relay: &Relay, state: &ConnectionState) -> Result<(), Refusal> {
    if event.kind == KIND_AUTH {
        return Err(Refusal::Message(
            "blocked: kind 22242 is ephemeral, use AUTH message".into(),
        ));
    }

    let sender = relay.sender_key(&event.pubkey, state.ip);
    if let Some(remaining) = relay.suspension_remaining(&sender) {
        return Err(Refusal::RateLimited(format!(
            "suspended, retry in {}s",
            retry_secs(remaining)
        )));
    }

    event
        .validate(
            &relay.config.allowed_kinds,
            relay.config.max_content_graphemes,
        )
        .map_err(|e| Refusal::Message(e.to_string()))?;

    let authed = state.authed_pubkeys.contains(&event.pubkey);
    if event.is_protected() && !authed {
        return Err(Refusal::AuthRequired(
            "auth-required: protected event requires authentication",
        ));
    }
    if relay.config.require_auth {
        if !authed {
            return Err(Refusal::AuthRequired(
                "auth-required: authenticate to publish",
            ));
        }
        match relay.db.is_whitelisted(&event.pubkey) {
            Ok(true) => {}
            Ok(false) => {
                return Err(Refusal::Message(
                    "restricted: pubkey not whitelisted".into(),
                ));
            }
            Err(e) => return Err(Refusal::Message(format!("error: {e}"))),
        }
    }

    if let Err(wait) = relay.take_write_token(&sender) {
        relay.record_abuse(&sender);
        return Err(Refusal::RateLimited(format!(
            "slow down, retry in {}s",
            retry_secs(wait)
        )));
    }

    event
        .verify_identity()
        .map_err(|e| Refusal::Message(e.to_string()))
}

/// With auth off, no challenge was sent on connect, so it goes out with the refusal.
fn with_challenge(refusal: String, relay: &Relay, state: &ConnectionState) -> Vec<String> {
    if relay.config.require_auth {
        vec![refusal]
    } else {
        vec![reply::auth(&state.challenge), refusal]
    }
}

fn handle_auth(args: &[&RawValue], relay: &Relay, state: &mut ConnectionState) -> String {
    let Some(arg) = args.first() else {
        return reply::notice("AUTH requires event object");
    };
    let event: Event = match serde_json::from_str(arg.get()) {
        Ok(event) => event,
        Err(e) => return reply::ok("", false, &format!("bad auth event: {e}")),
    };

    if let Err(message) = validate_auth_event(&event, &state.challenge, relay) {
        return reply::ok(&event.id, false, &message);
    }
    eprintln!("auth success pubkey={}", &event.pubkey[..16]);
    state.authed_pubkeys.insert(event.pubkey);
    reply::ok(&event.id, true, "")
}

fn validate_auth_event(event: &Event, challenge: &str, relay: &Relay) -> Result<(), String> {
    if event.kind != KIND_AUTH {
        return Err("auth event must be kind 22242".into());
    }
    if event.created_at.abs_diff(unix_now()) > MAX_AUTH_WINDOW {
        return Err("auth event timestamp too far from current time".into());
    }
    if !event.tag_values("challenge").any(|c| c == challenge) {
        return Err("challenge tag missing or mismatch".into());
    }

    let Some(relay_url) = &relay.config.relay_url else {
        return Err("relay not configured for auth".into());
    };
    // Clients disagree on trailing slashes (NDK adds one to every relay URL).
    let relay_url = relay_url.trim_end_matches('/');
    if !event
        .tag_values("relay")
        .any(|url| url.trim_end_matches('/') == relay_url)
    {
        return Err("relay tag missing or mismatch".into());
    }

    event.verify_identity().map_err(|e| format!("invalid: {e}"))
}

fn handle_req(args: &[&RawValue], relay: &Relay, state: &mut ConnectionState) -> Vec<String> {
    if args.len() < 2 {
        return vec![reply::notice("REQ requires sub_id and at least one filter")];
    }
    let sub_id = match parse_sub_id(args) {
        Ok(sub_id) => sub_id,
        Err(refusal) => return vec![refusal],
    };

    let filters: Vec<Filter> = match args[1..]
        .iter()
        .map(|arg| serde_json::from_str(arg.get()))
        .collect()
    {
        Ok(filters) => filters,
        Err(e) => return vec![reply::notice(&format!("bad filter: {e}"))],
    };

    // The client takes CLOSED as final, so a refused REQ also ends the subscription it replaces.
    state.subscriptions.remove(&sub_id);
    let refuse = |message: &str| vec![reply::closed(&sub_id, message)];

    if state.subscriptions.len() >= relay.config.max_subscriptions {
        return refuse("too many subscriptions");
    }
    if filters.len() > MAX_REQ_FILTERS {
        return refuse(&format!(
            "invalid: too many filters (max {MAX_REQ_FILTERS})"
        ));
    }
    if filters.iter().any(Filter::is_oversized) {
        return refuse("invalid: filter too broad");
    }

    let access = relay.read_access(&state.authed_pubkeys);
    let only_unreadable_kinds = |filter: &Filter| {
        filter.kinds.as_ref().is_some_and(|kinds| {
            !kinds.is_empty() && !kinds.iter().any(|kind| access.can_read_kind(*kind))
        })
    };
    if filters.iter().all(only_unreadable_kinds) {
        let refusal = reply::closed(
            &sub_id,
            "auth-required: requested filter requires authentication",
        );
        return with_challenge(refusal, relay, state);
    }

    let mut replies = Vec::new();
    let mut sent = HashSet::new();
    for filter in &filters {
        match relay.db.query(
            filter,
            &relay.config.allowed_kinds,
            relay.config.default_query_limit,
            &access,
        ) {
            Ok(events) => {
                for event in events {
                    if sent.insert(event.id) {
                        replies.push(reply::event(&sub_id, &event.raw));
                    }
                }
            }
            Err(e) => eprintln!("query error: {e}"),
        }
    }
    replies.push(reply::eose(&sub_id));
    state.subscriptions.insert(sub_id, Subscription { filters });
    replies
}

fn handle_close(args: &[&RawValue], state: &mut ConnectionState) -> String {
    if args.is_empty() {
        return reply::notice("CLOSE requires sub_id");
    }
    match parse_sub_id(args) {
        Ok(sub_id) => {
            state.subscriptions.remove(&sub_id);
            reply::closed(&sub_id, "")
        }
        Err(refusal) => refusal,
    }
}

fn parse_sub_id(args: &[&RawValue]) -> Result<String, String> {
    let sub_id: String =
        parse_arg(args, 0).ok_or_else(|| reply::notice("sub_id must be string"))?;
    if sub_id.is_empty() || sub_id.chars().count() > MAX_SUB_ID_CHARS {
        let message = format!("invalid: subscription id must be 1-{MAX_SUB_ID_CHARS} chars");
        return Err(reply::closed(&sub_id, &message));
    }
    Ok(sub_id)
}

fn parse_arg<'a, T: Deserialize<'a>>(args: &[&'a RawValue], index: usize) -> Option<T> {
    serde_json::from_str(args.get(index)?.get()).ok()
}

pub fn retry_secs(wait: Duration) -> u64 {
    (wait.as_secs_f64().ceil() as u64).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_secs_rounds_up() {
        assert_eq!(retry_secs(Duration::from_millis(1)), 1);
        assert_eq!(retry_secs(Duration::from_millis(2100)), 3);
        assert_eq!(retry_secs(Duration::ZERO), 1);
    }
}
