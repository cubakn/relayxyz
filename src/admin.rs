use std::collections::BTreeMap;

use hyper::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use crate::db::DbError;
use crate::relay::Relay;

pub struct AdminError {
    pub status: StatusCode,
    pub message: String,
}

impl AdminError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl From<DbError> for AdminError {
    fn from(e: DbError) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

pub fn is_authorized(auth_header: Option<&str>, admin_key: &str) -> bool {
    auth_header
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|token| admin_key.as_bytes().ct_eq(token.as_bytes()).into())
}

pub fn add_pubkey(relay: &Relay, body: &[u8]) -> Result<Value, AdminError> {
    relay.db.add_pubkey(&parse_pubkey(body)?)?;
    Ok(json!({ "success": true }))
}

pub fn remove_pubkey(relay: &Relay, body: &[u8]) -> Result<Value, AdminError> {
    relay.db.remove_pubkey(&parse_pubkey(body)?)?;
    Ok(json!({ "success": true }))
}

fn parse_pubkey(body: &[u8]) -> Result<String, AdminError> {
    #[derive(Deserialize)]
    struct PubkeyRequest {
        pubkey: String,
    }

    let bad_request = |message: String| AdminError::new(StatusCode::BAD_REQUEST, message);
    let PubkeyRequest { pubkey } =
        serde_json::from_slice(body).map_err(|e| bad_request(e.to_string()))?;
    if pubkey.len() != 64 || hex::decode(&pubkey).is_err() {
        return Err(bad_request("invalid pubkey hex".into()));
    }
    Ok(pubkey)
}

pub fn snapshot(relay: &Relay) -> Result<Value, AdminError> {
    let db = &relay.db;
    let kind_counts = db.count_events_by_kind()?;
    let total_events: u64 = kind_counts.iter().map(|(_, count)| count).sum();
    let counts_by_kind: BTreeMap<String, u64> = kind_counts
        .into_iter()
        .map(|(kind, count)| (kind.to_string(), count))
        .collect();
    let rejected = relay.rejections.counts();

    Ok(json!({
        "whitelisted_pubkeys": db.list_allowed_pubkeys()?,
        "unique_authors": db.list_unique_authors()?,
        "total_events": total_events,
        "counts_by_kind": counts_by_kind,
        "kind_0_profiles": events_of_kind(relay, 0)?,
        "kind_1_events": events_of_kind(relay, 1)?,
        "kind_5_deletions": events_of_kind(relay, 5)?,
        "abuse": relay.abuse_snapshot(),
        "rate_limits": {
            "rejected_connections": rejected.connections,
            "rejected_messages": rejected.messages,
            "rejected_events": rejected.events,
        },
    }))
}

fn events_of_kind(relay: &Relay, kind: u32) -> Result<Vec<Value>, AdminError> {
    let events = relay.db.get_events_by_kind(kind)?;
    Ok(events
        .iter()
        .filter_map(|raw| {
            serde_json::from_slice(raw)
                .inspect_err(|e| eprintln!("snapshot: corrupt event: {e}"))
                .ok()
        })
        .collect())
}
