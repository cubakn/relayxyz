use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::value::RawValue;
use tokio_tungstenite::WebSocketStream;
use tungstenite::Message;
use tungstenite::protocol::WebSocketConfig;

use crate::admin;
use crate::event::{Event, is_ephemeral, is_protected};
use crate::limiter::Bucket;
use crate::relay::{BroadcastEvent, ConnReject, Relay};
use crate::subscription::{Filter, Subscription};
use crate::writer::WriteResult;

type WsUpgradeFut = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
                    tungstenite::Error,
                >,
            > + Send,
    >,
>;

const MAX_AUTH_WINDOW: u64 = 600;
const MAX_REQ_FILTERS: usize = 20;
const MAX_DRAIN: usize = 64;

struct ConnectionState {
    ip: IpAddr,
    message_bucket: Bucket,
    challenge: String,
    authed_pubkeys: HashSet<String>,
    subscriptions: HashMap<String, Subscription>,
    violation_count: u32,
    first_violation: Option<std::time::Instant>,
}

enum HandleResult {
    Immediate(Vec<String>),
    Disconnect(String),
    PendingWrite {
        event: Arc<Event>,
        raw: String,
        event_id: String,
        deletion_targets: Vec<String>,
    },
}

impl ConnectionState {
    fn record_violation(&mut self, relay: &Relay) -> bool {
        let window = std::time::Duration::from_secs(relay.config.abuse_strike_window_secs);
        let now = std::time::Instant::now();

        match self.first_violation {
            Some(first) if now.duration_since(first) > window => {
                self.violation_count = 1;
                self.first_violation = Some(now);
            }
            None => {
                self.violation_count = 1;
                self.first_violation = Some(now);
            }
            _ => {
                self.violation_count += 1;
            }
        }

        self.violation_count >= relay.config.abuse_strike_limit
    }
}

struct PendingEvent {
    event: Arc<Event>,
    raw: String,
    event_id: String,
}

pub async fn handle_request(
    req: Request<Incoming>,
    relay: Arc<Relay>,
    peer: SocketAddr,
) -> Result<Response<Full<Bytes>>, hyper::http::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if (method == hyper::Method::POST || method == hyper::Method::DELETE) && path == "/admin/pubkey"
    {
        let admin_key = match &relay.config.admin_key {
            Some(key) => key,
            None => {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::from("not found")));
            }
        };
        let method_str = method.as_str().to_string();
        let auth = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let limited = http_body_util::Limited::new(req.into_body(), 128);
        let body = match http_body_util::BodyExt::collect(limited).await {
            Ok(b) => b.to_bytes(),
            Err(_) => {
                return Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::from(r#"{"error":"bad body"}"#)));
            }
        };
        return match admin::handle_admin(&relay.db, &method_str, &body, auth.as_deref(), admin_key)
        {
            Ok(json) => {
                eprintln!("{method_str} /admin/pubkey -> 200");
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(json)))
            }
            Err((code, json)) => {
                eprintln!("{method_str} /admin/pubkey -> {code}");
                Response::builder()
                    .status(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(json)))
            }
        };
    }

    if method == hyper::Method::GET && path == "/admin/snapshot" {
        let admin_key = match &relay.config.admin_key {
            Some(key) => key,
            None => {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::from("not found")));
            }
        };
        let auth = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        return match admin::handle_snapshot(&relay, auth.as_deref(), admin_key) {
            Ok(json) => {
                eprintln!("GET /admin/snapshot -> 200");
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(json)))
            }
            Err((code, json)) => {
                eprintln!("GET /admin/snapshot -> {code}");
                Response::builder()
                    .status(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(json)))
            }
        };
    }

    if method == hyper::Method::GET && path == "/public/logo" {
        return match tokio::fs::read("public/logo.png").await {
            Ok(bytes) => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "image/png")
                .header("cache-control", "public, max-age=86400")
                .body(Full::new(Bytes::from(bytes))),
            Err(_) => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from("logo not found"))),
        };
    }

    if method == hyper::Method::GET && path == "/public/og" {
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "image/png")
            .header("cache-control", "public, max-age=86400")
            .body(Full::new(Bytes::from(relay.og_image.clone())));
    }

    if method == hyper::Method::GET && path == "/public/font" {
        return match tokio::fs::read("public/GeistMono-Regular.ttf").await {
            Ok(bytes) => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "font/ttf")
                .header("cache-control", "public, max-age=31536000, immutable")
                .body(Full::new(Bytes::from(bytes))),
            Err(_) => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from("font not found"))),
        };
    }

    if method == hyper::Method::GET && path == "/" {
        if let Some(accept) = req.headers().get("accept").and_then(|v| v.to_str().ok())
            && accept.contains("application/nostr+json")
        {
            return Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/nostr+json")
                .header("access-control-allow-origin", "*")
                .body(Full::new(Bytes::from(relay.nip11.clone())));
        }

        if is_upgrade(&req) {
            let ip = rate_limit_ip(client_ip(
                req.headers(),
                peer,
                relay.config.real_ip_header.as_deref(),
            ));
            return ws_upgrade(req, relay, ip).await;
        }

        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .body(Full::new(Bytes::from(relay.homepage.clone())));
    }

    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::from("not found")))
}

fn is_upgrade(req: &Request<Incoming>) -> bool {
    req.headers()
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// Uses `header` when configured, falling back to the socket peer. In a list like
/// X-Forwarded-For the rightmost entry is the one our proxy added; entries to its
/// left came from the client and can be forged.
pub fn client_ip(headers: &HeaderMap, peer: SocketAddr, header: Option<&str>) -> IpAddr {
    header
        .and_then(|name| headers.get_all(name).iter().next_back())
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .and_then(|entry| parse_ip(entry.trim()))
        .unwrap_or(peer.ip())
        .to_canonical()
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
}

/// One IPv6 subscriber usually gets a whole /64, so per-IP limits apply to the /64.
pub fn rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) if !v6.is_loopback() => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        other => other,
    }
}

fn retry_secs(wait: Duration) -> u64 {
    (wait.as_secs_f64().ceil() as u64).max(1)
}

fn connection_rejected(reject: ConnReject) -> Result<Response<Full<Bytes>>, hyper::http::Error> {
    let mut builder = Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header("content-type", "text/plain; charset=utf-8");
    let body = match reject {
        ConnReject::TooManyConnections => "rate-limited: too many connections".to_string(),
        ConnReject::TooFast(wait) => {
            let secs = retry_secs(wait);
            builder = builder.header("retry-after", secs);
            format!("rate-limited: connecting too fast, retry in {secs}s")
        }
    };
    builder.body(Full::new(Bytes::from(body)))
}

async fn ws_upgrade(
    req: Request<Incoming>,
    relay: Arc<Relay>,
    ip: IpAddr,
) -> Result<Response<Full<Bytes>>, hyper::http::Error> {
    let slot = match relay.admit_connection(ip) {
        Ok(slot) => slot,
        Err(reject) => {
            relay.rejections.connections.fetch_add(1, Ordering::Relaxed);
            return connection_rejected(reject);
        }
    };

    let max_message_length = relay.config.max_message_length;
    let (response, ws_fut) = match hyper_tungstenite_upgrade(req, max_message_length) {
        Ok(pair) => pair,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from("websocket upgrade failed")));
        }
    };

    tokio::spawn(async move {
        let _slot = slot;
        match ws_fut.await {
            Ok(ws) => {
                let count = relay.connect();
                eprintln!("ws connected (active: {count})");
                if let Err(e) = handle_ws(ws, &relay, ip).await {
                    eprintln!("ws error: {e}");
                }
                let count = relay.disconnect();
                eprintln!("ws disconnected (active: {count})");
            }
            Err(e) => eprintln!("ws upgrade error: {e}"),
        }
    });

    Ok(response)
}

fn hyper_tungstenite_upgrade(
    req: Request<Incoming>,
    max_message_length: usize,
) -> Result<(Response<Full<Bytes>>, WsUpgradeFut), ()> {
    use hyper::header::{
        CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION, UPGRADE,
    };
    use tungstenite::handshake::derive_accept_key;

    let key = req.headers().get(SEC_WEBSOCKET_KEY).ok_or(())?.clone();
    let accept = derive_accept_key(key.as_bytes());

    let response = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_ACCEPT, accept)
        .header(SEC_WEBSOCKET_VERSION, "13")
        .body(Full::new(Bytes::new()))
        .map_err(|_| ())?;

    let on_upgrade = hyper::upgrade::on(req);

    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(max_message_length);
    ws_config.max_frame_size = Some(max_message_length);

    let ws_fut = async move {
        let upgraded = on_upgrade.await.map_err(|_| {
            tungstenite::Error::Protocol(tungstenite::error::ProtocolError::HandshakeIncomplete)
        })?;
        let io = TokioIo::new(upgraded);
        let ws = WebSocketStream::from_raw_socket(
            io,
            tungstenite::protocol::Role::Server,
            Some(ws_config),
        )
        .await;
        Ok(ws)
    };

    Ok((response, Box::pin(ws_fut)))
}

fn generate_challenge() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    hex::encode(bytes)
}

async fn handle_ws(
    ws: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    relay: &Relay,
    ip: IpAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (mut sink, mut stream) = ws.split();
    let mut broadcast_rx = relay.broadcast_tx.subscribe();

    let mut state = ConnectionState {
        ip,
        message_bucket: Bucket::full(&relay.message_rate, Instant::now()),
        challenge: generate_challenge(),
        authed_pubkeys: HashSet::new(),
        subscriptions: HashMap::new(),
        violation_count: 0,
        first_violation: None,
    };

    if relay.config.require_auth {
        let auth_msg = auth_challenge_msg(&state.challenge);
        sink.send(Message::Text(auth_msg.into())).await?;
    }

    loop {
        tokio::select! {
            msg = stream.next() => {
                let msg = match msg {
                    Some(Ok(msg)) => msg,
                    Some(Err(e)) => {
                        if !is_normal_close(&e) {
                            eprintln!("ws recv error: {e}");
                        }
                        break;
                    }
                    None => break,
                };

                match msg {
                    Message::Text(text) => {
                        let text_str: &str = &text;
                        match handle_client_message(text_str, relay, &mut state) {
                            HandleResult::Immediate(replies) => {
                                for reply in replies {
                                    sink.feed(Message::Text(reply.into())).await?;
                                }
                                sink.flush().await?;
                            }
                            HandleResult::Disconnect(msg) => {
                                sink.send(Message::Text(msg.into())).await?;
                                sink.send(Message::Close(None)).await?;
                                break;
                            }
                            HandleResult::PendingWrite { event, raw, event_id, deletion_targets } => {
                                let mut pending_writes: Vec<PendingEvent> = Vec::new();
                                let mut pending_deletions: Vec<(String, Vec<String>)> = Vec::new();
                                if !deletion_targets.is_empty() {
                                    pending_deletions.push((event.pubkey.clone(), deletion_targets));
                                }

                                pending_writes.push(PendingEvent {
                                    event,
                                    raw,
                                    event_id,
                                });

                                // Drain up to MAX_DRAIN more ready messages without blocking.
                                // Uses poll_fn to preserve the real task waker (unlike now_or_never
                                // which uses a no-op waker and could cause latency stalls).
                                let mut stream_ended = false;
                                for _ in 0..MAX_DRAIN {
                                    let next = std::future::poll_fn(|cx| {
                                        Poll::Ready(stream.poll_next_unpin(cx))
                                    }).await;
                                    match next {
                                        Poll::Ready(Some(Ok(Message::Text(more_text)))) => {
                                            let more_str: &str = &more_text;
                                            match handle_client_message(more_str, relay, &mut state) {
                                                HandleResult::Immediate(replies) => {
                                                    for reply in replies {
                                                        sink.feed(Message::Text(reply.into())).await?;
                                                    }
                                                }
                                                HandleResult::Disconnect(msg) => {
                                                    sink.feed(Message::Text(msg.into())).await?;
                                                    stream_ended = true;
                                                    break;
                                                }
                                                HandleResult::PendingWrite { event, raw, event_id, deletion_targets } => {
                                                    if !deletion_targets.is_empty() {
                                                        pending_deletions.push((event.pubkey.clone(), deletion_targets));
                                                    }
                                                    pending_writes.push(PendingEvent {
                                                        event,
                                                        raw,
                                                        event_id,
                                                    });
                                                }
                                            }
                                        }
                                        Poll::Ready(Some(Ok(Message::Close(_)))) => {
                                            stream_ended = true;
                                            break;
                                        }
                                        Poll::Ready(Some(Ok(Message::Ping(data)))) => {
                                            sink.feed(Message::Pong(data)).await?;
                                        }
                                        Poll::Ready(Some(Ok(_))) => {} // binary, pong — ignore
                                        Poll::Ready(Some(Err(e))) => {
                                            if !is_normal_close(&e) {
                                                eprintln!("ws recv error: {e}");
                                            }
                                            stream_ended = true;
                                            break;
                                        }
                                        Poll::Ready(None) => {
                                            stream_ended = true;
                                            break;
                                        }
                                        Poll::Pending => break, // no more ready messages — stop draining
                                    }
                                }

                                for (pubkey, targets) in &pending_deletions {
                                    match relay.db.delete_events_by_ids(pubkey, targets) {
                                        Ok(deleted) => {
                                            if !deleted.is_empty() {
                                                eprintln!(
                                                    "nip09 deleted {} events for pubkey={}",
                                                    deleted.len(),
                                                    &pubkey[..16]
                                                );
                                            }
                                        }
                                        Err(e) => eprintln!("nip09 delete error: {e}"),
                                    }
                                }

                                let batch: Vec<(Arc<Event>, Vec<u8>)> = pending_writes
                                    .iter()
                                    .map(|pe| (Arc::clone(&pe.event), pe.raw.as_bytes().to_vec()))
                                    .collect();
                                let results = relay.writer.submit(batch).await;

                                for (pe, result) in pending_writes.into_iter().zip(results) {
                                    let reply = match result {
                                        WriteResult::Stored => {
                                            eprintln!("event stored kind={} id={}", pe.event.kind, pe.event_id);
                                            let _ = relay.broadcast_tx.send(Arc::new(BroadcastEvent {
                                                event: pe.event,
                                                raw: Arc::from(pe.raw),
                                            }));
                                            ok_msg(&pe.event_id, true, "")
                                        }
                                        WriteResult::Duplicate => ok_msg(&pe.event_id, true, "duplicate:"),
                                        WriteResult::Error(e) => ok_msg(&pe.event_id, false, &format!("error: {e}")),
                                    };
                                    sink.feed(Message::Text(reply.into())).await?;
                                }
                                sink.flush().await?;

                                if stream_ended {
                                    break;
                                }
                            }
                        }
                    }
                    Message::Close(_) => break,
                    Message::Ping(data) => {
                        sink.send(Message::Pong(data)).await?;
                    }
                    _ => {}
                }
            }
            event = broadcast_rx.recv() => {
                match event {
                    Ok(broadcast) => {
                        let mut sent = false;
                        for (sub_id, sub) in &state.subscriptions {
                            if sub.matches(&broadcast.event) {
                                let raw_val: Box<serde_json::value::RawValue> =
                                    serde_json::from_str(&broadcast.raw)?;
                                let msg = serde_json::to_string(&("EVENT", sub_id, &raw_val))?;
                                sink.feed(Message::Text(msg.into())).await?;
                                sent = true;
                            }
                        }
                        if sent {
                            sink.flush().await?;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        eprintln!("broadcast lagged, skipped {n} events");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    Ok(())
}

fn is_normal_close(e: &tungstenite::Error) -> bool {
    matches!(
        e,
        tungstenite::Error::ConnectionClosed
            | tungstenite::Error::Protocol(
                tungstenite::error::ProtocolError::ResetWithoutClosingHandshake
            )
    )
}

fn handle_client_message(text: &str, relay: &Relay, state: &mut ConnectionState) -> HandleResult {
    let parts: Result<Vec<&RawValue>, _> = serde_json::from_str(text);

    // Charged before any work, including for messages that turn out to be invalid.
    if let Err(wait) = state
        .message_bucket
        .take(&relay.message_rate, Instant::now())
    {
        return message_rate_limited(parts.as_deref().unwrap_or_default(), wait, relay, state);
    }

    let parts = match parts {
        Ok(p) => p,
        Err(_) => return HandleResult::Immediate(vec![notice("invalid JSON")]),
    };

    if parts.is_empty() {
        return HandleResult::Immediate(vec![notice("expected JSON array")]);
    }

    let msg_type: String = match serde_json::from_str(parts[0].get()) {
        Ok(s) => s,
        Err(_) => return HandleResult::Immediate(vec![notice("first element must be string")]),
    };

    match msg_type.as_str() {
        "EVENT" => handle_event(&parts, relay, state),
        "REQ" => HandleResult::Immediate(handle_req(&parts, relay, &mut state.subscriptions)),
        "CLOSE" => HandleResult::Immediate(handle_close(&parts, &mut state.subscriptions)),
        "AUTH" => HandleResult::Immediate(handle_auth(&parts, relay, state)),
        _ => HandleResult::Immediate(vec![notice(&format!("unknown message type: {msg_type}"))]),
    }
}

#[derive(Deserialize)]
struct EventId {
    id: String,
}

/// Rejects in the shape the client is waiting for: OK for EVENT, CLOSED for REQ.
fn message_rate_limited(
    parts: &[&RawValue],
    wait: Duration,
    relay: &Relay,
    state: &mut ConnectionState,
) -> HandleResult {
    relay.rejections.messages.fetch_add(1, Ordering::Relaxed);

    let disconnect = state.record_violation(relay);
    let reason = if disconnect {
        "rate-limited: too many violations, disconnecting".to_string()
    } else {
        format!(
            "rate-limited: too many messages, retry in {}s",
            retry_secs(wait)
        )
    };

    let msg_type: Option<String> = parts
        .first()
        .and_then(|p| serde_json::from_str(p.get()).ok());
    let second = parts.get(1).map(|p| p.get()).unwrap_or("null");
    let reply = match msg_type.as_deref() {
        Some("EVENT") => {
            let id = serde_json::from_str::<EventId>(second)
                .map(|e| e.id)
                .unwrap_or_default();
            ok_msg(&id, false, &reason)
        }
        Some("REQ") => {
            let sub_id: String = serde_json::from_str(second).unwrap_or_default();
            // The client treats CLOSED as the end of this subscription, so end it here too.
            state.subscriptions.remove(&sub_id);
            closed_msg(&sub_id, &reason)
        }
        _ => notice(&reason),
    };

    if disconnect {
        HandleResult::Disconnect(reply)
    } else {
        HandleResult::Immediate(vec![reply])
    }
}

fn event_rate_limited(
    event_id: &str,
    reason: &str,
    relay: &Relay,
    state: &mut ConnectionState,
) -> HandleResult {
    relay.rejections.events.fetch_add(1, Ordering::Relaxed);
    if state.record_violation(relay) {
        let reply = ok_msg(
            event_id,
            false,
            "rate-limited: too many violations, disconnecting",
        );
        return HandleResult::Disconnect(reply);
    }
    let reply = ok_msg(event_id, false, &format!("rate-limited: {reason}"));
    HandleResult::Immediate(vec![reply])
}

/// Checks run cheapest first. The signature check is the most expensive, so it runs last.
fn handle_event(
    parts: &[&serde_json::value::RawValue],
    relay: &Relay,
    state: &mut ConnectionState,
) -> HandleResult {
    if parts.len() < 2 {
        return HandleResult::Immediate(vec![notice("EVENT requires event object")]);
    }

    let raw = parts[1].get().to_string();
    let event: Event = match serde_json::from_str(&raw) {
        Ok(e) => e,
        Err(e) => return HandleResult::Immediate(vec![notice(&format!("bad event: {e}"))]),
    };

    let event_id = event.id.clone();

    if event.kind == 22242 {
        return HandleResult::Immediate(vec![ok_msg(
            &event_id,
            false,
            "blocked: kind 22242 is ephemeral, use AUTH message",
        )]);
    }

    let sender = relay.sender_key(&event.pubkey, state.ip);

    // This pubkey isn't authenticated yet, but the lookup only reads, so a forged
    // pubkey can't cause harm here.
    if let Some(remaining) = relay.suspension_remaining(&sender) {
        let reason = format!("suspended, retry in {}s", retry_secs(remaining));
        return event_rate_limited(&event_id, &reason, relay, state);
    }

    if let Err(e) = event.validate(
        &relay.config.allowed_kinds,
        relay.config.max_content_graphemes,
    ) {
        return HandleResult::Immediate(vec![ok_msg(&event_id, false, &e.to_string())]);
    }

    if is_protected(&event.tags) && !state.authed_pubkeys.contains(&event.pubkey) {
        let reply = ok_msg(
            &event_id,
            false,
            "auth-required: protected event requires authentication",
        );
        // With auth off, no challenge was sent on connect, so send one now.
        if relay.config.require_auth {
            return HandleResult::Immediate(vec![reply]);
        }
        return HandleResult::Immediate(vec![auth_challenge_msg(&state.challenge), reply]);
    }

    if relay.config.require_auth {
        if !state.authed_pubkeys.contains(&event.pubkey) {
            return HandleResult::Immediate(vec![ok_msg(
                &event_id,
                false,
                "auth-required: authenticate to publish",
            )]);
        }
        match relay.db.is_whitelisted(&event.pubkey) {
            Ok(true) => {}
            Ok(false) => {
                return HandleResult::Immediate(vec![ok_msg(
                    &event_id,
                    false,
                    "restricted: pubkey not whitelisted",
                )]);
            }
            Err(e) => {
                return HandleResult::Immediate(vec![ok_msg(
                    &event_id,
                    false,
                    &format!("error: {e}"),
                )]);
            }
        }
    }

    // OK to run before the signature check: the sender is either a pubkey this
    // connection proved with AUTH or the connection's IP, never a claimed pubkey.
    if let Err(wait) = relay.take_write_token(&sender) {
        relay.record_abuse(&sender);
        let reason = format!("slow down, retry in {}s", retry_secs(wait));
        return event_rate_limited(&event_id, &reason, relay, state);
    }

    if let Err(e) = event.verify_identity() {
        return HandleResult::Immediate(vec![ok_msg(&event_id, false, &e.to_string())]);
    }

    if is_ephemeral(event.kind) {
        let _ = relay.broadcast_tx.send(Arc::new(BroadcastEvent {
            event: Arc::new(event),
            raw: Arc::from(raw),
        }));
        return HandleResult::Immediate(vec![ok_msg(&event_id, true, "")]);
    }

    let deletion_targets = if event.kind == 5 {
        event
            .tags
            .iter()
            .filter(|t| t.len() >= 2 && t[0] == "e")
            .map(|t| t[1].clone())
            .collect()
    } else {
        Vec::new()
    };

    HandleResult::PendingWrite {
        event: Arc::new(event),
        raw,
        event_id,
        deletion_targets,
    }
}

fn handle_auth(
    parts: &[&serde_json::value::RawValue],
    relay: &Relay,
    state: &mut ConnectionState,
) -> Vec<String> {
    if parts.len() < 2 {
        return vec![notice("AUTH requires event object")];
    }

    let event: Event = match serde_json::from_str(parts[1].get()) {
        Ok(e) => e,
        Err(e) => return vec![ok_msg("", false, &format!("bad auth event: {e}"))],
    };

    let event_id = event.id.clone();

    if let Err(msg) = validate_auth_event(&event, &state.challenge, relay) {
        return vec![ok_msg(&event_id, false, &msg)];
    }

    state.authed_pubkeys.insert(event.pubkey.clone());
    eprintln!("auth success pubkey={}", &event.pubkey[..16]);

    vec![ok_msg(&event_id, true, "")]
}

fn validate_auth_event(event: &Event, challenge: &str, relay: &Relay) -> Result<(), String> {
    if event.kind != 22242 {
        return Err("auth event must be kind 22242".into());
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let diff = event.created_at.abs_diff(now);
    if diff > MAX_AUTH_WINDOW {
        return Err("auth event timestamp too far from current time".into());
    }

    let challenge_ok = event
        .tags
        .iter()
        .any(|t| t.len() >= 2 && t[0] == "challenge" && t[1] == challenge);
    if !challenge_ok {
        return Err("challenge tag missing or mismatch".into());
    }

    let relay_url = match &relay.config.relay_url {
        Some(url) => url,
        None => return Err("relay not configured for auth".into()),
    };
    // NIP-42 clients disagree on trailing slashes (NDK normalizes every relay
    // URL to end with one), so the comparison must ignore them.
    let relay_ok = event.tags.iter().any(|t| {
        t.len() >= 2
            && t[0] == "relay"
            && t[1].trim_end_matches('/') == relay_url.trim_end_matches('/')
    });
    if !relay_ok {
        return Err("relay tag missing or mismatch".into());
    }

    // Last, so AUTH messages with garbage signatures fail on the cheap checks first.
    if let Err(e) = event.verify_identity() {
        return Err(format!("invalid: {e}"));
    }

    Ok(())
}

fn handle_req(
    parts: &[&serde_json::value::RawValue],
    relay: &Relay,
    subscriptions: &mut HashMap<String, Subscription>,
) -> Vec<String> {
    if parts.len() < 3 {
        return vec![notice("REQ requires sub_id and at least one filter")];
    }

    let sub_id: String = match serde_json::from_str(parts[1].get()) {
        Ok(s) => s,
        Err(_) => return vec![notice("sub_id must be string")],
    };

    if sub_id.is_empty() || sub_id.chars().count() > 64 {
        return vec![closed_msg(
            &sub_id,
            "invalid: subscription id must be 1-64 chars",
        )];
    }

    if subscriptions.len() >= relay.config.max_subscriptions && !subscriptions.contains_key(&sub_id)
    {
        return vec![closed_msg(&sub_id, "too many subscriptions")];
    }

    if parts.len() - 2 > MAX_REQ_FILTERS {
        let reason = format!("invalid: too many filters (max {MAX_REQ_FILTERS})");
        return vec![closed_msg(&sub_id, &reason)];
    }

    let mut filters = Vec::new();
    for part in &parts[2..] {
        match serde_json::from_str::<Filter>(part.get()) {
            Ok(f) => {
                if f.is_oversized() {
                    return vec![closed_msg(&sub_id, "filter too broad")];
                }
                filters.push(f);
            }
            Err(e) => return vec![notice(&format!("bad filter: {e}"))],
        }
    }

    let mut replies = Vec::new();
    for filter in &filters {
        match relay.db.query(
            filter,
            &relay.config.allowed_kinds,
            relay.config.default_query_limit,
        ) {
            Ok(events) => {
                for raw in events {
                    match std::str::from_utf8(&raw) {
                        Ok(raw_str) => {
                            match serde_json::from_str::<Box<serde_json::value::RawValue>>(raw_str)
                            {
                                Ok(raw_val) => {
                                    match serde_json::to_string(&("EVENT", &sub_id, &raw_val)) {
                                        Ok(msg) => replies.push(msg),
                                        Err(e) => eprintln!("event serialize error: {e}"),
                                    }
                                }
                                Err(e) => eprintln!("corrupt event json in db: {e}"),
                            }
                        }
                        Err(e) => {
                            eprintln!("invalid utf-8 in stored event: {e}");
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("query error: {e}");
            }
        }
    }

    replies.push(serde_json::to_string(&("EOSE", &sub_id)).unwrap());
    subscriptions.insert(sub_id, Subscription { filters });
    replies
}

fn handle_close(
    parts: &[&serde_json::value::RawValue],
    subscriptions: &mut HashMap<String, Subscription>,
) -> Vec<String> {
    if parts.len() < 2 {
        return vec![notice("CLOSE requires sub_id")];
    }
    let sub_id: String = match serde_json::from_str(parts[1].get()) {
        Ok(s) => s,
        Err(_) => return vec![notice("sub_id must be string")],
    };
    if sub_id.is_empty() || sub_id.chars().count() > 64 {
        return vec![closed_msg(
            &sub_id,
            "invalid: subscription id must be 1-64 chars",
        )];
    }
    subscriptions.remove(&sub_id);
    vec![closed_msg(&sub_id, "")]
}

fn auth_challenge_msg(challenge: &str) -> String {
    serde_json::to_string(&("AUTH", challenge)).unwrap()
}

fn notice(msg: &str) -> String {
    serde_json::to_string(&("NOTICE", msg)).unwrap()
}

fn ok_msg(id: &str, success: bool, msg: &str) -> String {
    serde_json::to_string(&("OK", id, success, msg)).unwrap()
}

fn closed_msg(sub_id: &str, msg: &str) -> String {
    serde_json::to_string(&("CLOSED", sub_id, msg)).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> SocketAddr {
        "127.0.0.1:5555".parse().unwrap()
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.append(*k, v.parse().unwrap());
        }
        map
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn client_ip_uses_peer_without_header_setting() {
        let h = headers(&[("x-forwarded-for", "203.0.113.9")]);
        assert_eq!(client_ip(&h, peer(), None), ip("127.0.0.1"));
    }

    #[test]
    fn client_ip_takes_rightmost_forwarded_entry() {
        let h = headers(&[("x-forwarded-for", "1.1.1.1, 2.2.2.2 , 203.0.113.9")]);
        assert_eq!(
            client_ip(&h, peer(), Some("x-forwarded-for")),
            ip("203.0.113.9")
        );
        let h = headers(&[
            ("x-forwarded-for", "1.1.1.1"),
            ("x-forwarded-for", "9.9.9.9"),
        ]);
        assert_eq!(
            client_ip(&h, peer(), Some("x-forwarded-for")),
            ip("9.9.9.9")
        );
    }

    #[test]
    fn client_ip_single_value_headers() {
        let h = headers(&[("cf-connecting-ip", "2001:db8::1")]);
        assert_eq!(
            client_ip(&h, peer(), Some("cf-connecting-ip")),
            ip("2001:db8::1")
        );
        let h = headers(&[("x-real-ip", "198.51.100.4:4433")]);
        assert_eq!(client_ip(&h, peer(), Some("x-real-ip")), ip("198.51.100.4"));
        let h = headers(&[("x-real-ip", "::ffff:198.51.100.4")]);
        assert_eq!(client_ip(&h, peer(), Some("x-real-ip")), ip("198.51.100.4"));
    }

    #[test]
    fn client_ip_falls_back_to_peer() {
        let h = headers(&[]);
        assert_eq!(
            client_ip(&h, peer(), Some("x-forwarded-for")),
            ip("127.0.0.1")
        );
        let h = headers(&[("x-forwarded-for", "not-an-ip")]);
        assert_eq!(
            client_ip(&h, peer(), Some("x-forwarded-for")),
            ip("127.0.0.1")
        );
    }

    #[test]
    fn rate_limit_ip_groups_ipv6_by_64() {
        assert_eq!(rate_limit_ip(ip("203.0.113.9")), ip("203.0.113.9"));
        assert_eq!(
            rate_limit_ip(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
            ip("2001:db8:1:2::")
        );
        assert_eq!(rate_limit_ip(ip("::1")), ip("::1"));
    }

    #[test]
    fn retry_secs_rounds_up() {
        assert_eq!(retry_secs(Duration::from_millis(1)), 1);
        assert_eq!(retry_secs(Duration::from_millis(2100)), 3);
        assert_eq!(retry_secs(Duration::ZERO), 1);
    }
}
