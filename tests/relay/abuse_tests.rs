use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tungstenite::Message;

use crate::common::{self, TEST_RELAY_URL, keypair_from_hex, sign_auth_event, sign_event_at};

const ABUSER_SK: &str = "9a1e56de76e09e3e44e9e98afd6a6ad92f7df08d73c0edf1a0e5b22355870002";
const SK_A: &str = "9a1e56de76e09e3e44e9e98afd6a6ad92f7df08d73c0edf1a0e5b22355870003";
const SK_B: &str = "9a1e56de76e09e3e44e9e98afd6a6ad92f7df08d73c0edf1a0e5b22355870004";

const XFF: &str = "x-forwarded-for";

async fn snapshot(relay: &common::TestRelay) -> Value {
    let (status, body) = relay.admin_snapshot().await;
    assert_eq!(status, 200);
    serde_json::from_str(&body).unwrap()
}

/// Same length and hex, but no longer a valid signature.
fn break_sig(event: &mut Value) {
    let sig = event["sig"].as_str().unwrap();
    let flipped = if sig.starts_with('0') { "1" } else { "0" };
    event["sig"] = Value::String(format!("{flipped}{}", &sig[1..]));
}

#[tokio::test]
async fn test_abuse_disconnect_and_snapshot() {
    let strike_limit = 5u32;
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.event_burst = 1;
        cfg.events_per_minute = 1;
        cfg.abuse_strike_limit = strike_limit;
        cfg.abuse_strike_window_secs = 60;
        cfg.abuse_suspend_secs = 300;
    })
    .await;

    let url = format!("ws://{}/", relay.addr);
    let (ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    // Send strike_limit + 2 events rapidly (all will be rate-limited except the first)
    let total = strike_limit + 2;
    for i in 0..total {
        let event = sign_event_at(
            ABUSER_SK,
            1,
            &format!("spam{i}"),
            vec![],
            1_000_000 + i as u64,
        );
        let msg = serde_json::to_string(&("EVENT", &event)).unwrap();
        sink.send(Message::Text(msg.into())).await.unwrap();
    }

    // Collect replies until stream ends or timeout
    let mut replies = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                if let Ok(val) = serde_json::from_str::<Value>(&text) {
                    replies.push(val);
                }
            }
            Ok(Some(Ok(Message::Close(_)))) => break,
            Ok(Some(Ok(_))) => continue,
            _ => break,
        }
    }

    // First event should succeed
    let first_ok = replies.iter().find(|r| r[0] == "OK" && r[2] == true);
    assert!(first_ok.is_some(), "first event should be accepted");

    // Should have rate-limited replies
    let rate_limited: Vec<_> = replies
        .iter()
        .filter(|r| {
            r[0] == "OK" && r[2] == false && r[3].as_str().unwrap_or("").contains("rate-limited")
        })
        .collect();
    assert!(
        !rate_limited.is_empty(),
        "should have rate-limited responses"
    );

    // The last OK should be the disconnect message
    let disconnect_msg = replies.iter().rfind(|r| r[0] == "OK" && r[2] == false);
    assert!(
        disconnect_msg.is_some_and(|m| m[3].as_str().unwrap_or("").contains("disconnecting")),
        "final message should indicate disconnect, got: {replies:?}"
    );

    let snapshot = snapshot(&relay).await;
    let abuse = snapshot["abuse"].as_array().expect("abuse array");
    assert!(!abuse.is_empty(), "abuse array should not be empty");

    let record = &abuse[0];
    assert_eq!(record["key_type"], "ip");
    assert!(record["id"].as_str().is_some_and(|id| !id.is_empty()));
    assert!(record["violations"].as_u64().unwrap() >= strike_limit as u64);
    assert_eq!(record["suspended"], true);
    assert!(record["suspend_remaining_secs"].as_u64().unwrap() > 0);

    let rejected = snapshot["rate_limits"]["rejected_events"].as_u64().unwrap();
    assert!(rejected >= strike_limit as u64, "got {rejected}");
}

#[tokio::test]
async fn test_suspended_sender_rejected_before_sig_verify() {
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.event_burst = 1;
        cfg.events_per_minute = 1;
        cfg.abuse_strike_limit = 3;
        cfg.abuse_strike_window_secs = 60;
        cfg.abuse_suspend_secs = 300;
    })
    .await;

    // First connection: trigger suspension
    {
        let url = format!("ws://{}/", relay.addr);
        let (ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let (mut sink, mut stream) = ws.split();

        for i in 0..6u32 {
            let event = sign_event_at(ABUSER_SK, 1, &format!("x{i}"), vec![], 2_000_000 + i as u64);
            let msg = serde_json::to_string(&("EVENT", &event)).unwrap();
            sink.send(Message::Text(msg.into())).await.unwrap();
        }

        // Drain replies
        loop {
            match tokio::time::timeout(Duration::from_millis(500), stream.next()).await {
                Ok(Some(Ok(Message::Text(_)))) => continue,
                _ => break,
            }
        }
    }

    // A broken signature still gets "suspended", so the signature was never checked.
    let mut client = relay.connect().await;
    let mut event = sign_event_at(ABUSER_SK, 1, "after suspend", vec![], 3_000_000);
    break_sig(&mut event);
    let ok = client.publish_ok(&event).await;
    assert!(!ok.accepted);
    assert!(
        ok.message.contains("suspended") && ok.message.contains("retry in"),
        "should say suspended, got: {}",
        ok.message
    );
}

#[tokio::test]
async fn test_signup_burst_accepted_with_default_limits() {
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.event_burst = 20;
        cfg.events_per_minute = 20;
        cfg.events_per_day = 1000;
        cfg.messages_per_second = 10;
    })
    .await;
    let mut client = relay.connect().await;

    // Profile, follow list, relay list, and a first note back-to-back.
    for kind in [0u32, 3, 10002, 1] {
        let event = sign_event_at(SK_A, kind, "", vec![], 4_000_000);
        let ok = client.publish_ok(&event).await;
        assert!(
            ok.accepted,
            "kind {kind} should be accepted, got: {}",
            ok.message
        );
    }
}

#[tokio::test]
async fn test_burst_exhaustion_keyed_by_pubkey_in_auth_mode() {
    let relay = common::TestRelay::start_with_overrides(true, |cfg| {
        cfg.event_burst = 3;
        cfg.events_per_minute = 1;
    })
    .await;
    let mut client = relay.authed_client(SK_A).await;

    for i in 0..3u64 {
        let event = sign_event_at(SK_A, 1, &format!("note {i}"), vec![], 5_000_000 + i);
        client.publish(&event).await;
    }
    let event = sign_event_at(SK_A, 1, "one too many", vec![], 5_000_010);
    let ok = client.publish_ok(&event).await;
    assert!(!ok.accepted);
    assert!(
        ok.message.starts_with("rate-limited:") && ok.message.contains("retry in"),
        "got: {}",
        ok.message
    );

    let snapshot = snapshot(&relay).await;
    let (pubkey, _) = keypair_from_hex(SK_A);
    let record = &snapshot["abuse"][0];
    assert_eq!(record["key_type"], "pubkey");
    assert_eq!(record["id"], pubkey.as_str());
    assert_eq!(snapshot["rate_limits"]["rejected_events"], 1);
}

#[tokio::test]
async fn test_daily_cap() {
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.events_per_day = 2;
    })
    .await;
    let mut client = relay.connect().await;

    for i in 0..2u64 {
        let event = sign_event_at(SK_A, 1, &format!("note {i}"), vec![], 6_000_000 + i);
        client.publish(&event).await;
    }
    let event = sign_event_at(SK_A, 1, "third", vec![], 6_000_010);
    let ok = client.publish_ok(&event).await;
    assert!(
        !ok.accepted && ok.message.contains("rate-limited"),
        "got: {}",
        ok.message
    );
}

#[tokio::test]
async fn test_open_mode_keys_writes_by_ip() {
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.real_ip_header = Some(XFF.into());
        cfg.event_burst = 1;
        cfg.events_per_minute = 1;
    })
    .await;

    // Different pubkeys from one IP share a bucket.
    let mut a1 = relay.connect_with_headers(&[(XFF, "10.0.0.1")]).await;
    let event = sign_event_at(SK_A, 1, "from a", vec![], 7_000_000);
    a1.publish(&event).await;

    let mut a2 = relay.connect_with_headers(&[(XFF, "10.0.0.1")]).await;
    let event = sign_event_at(SK_B, 1, "from b, same ip", vec![], 7_000_001);
    let ok = a2.publish_ok(&event).await;
    assert!(
        !ok.accepted && ok.message.contains("rate-limited"),
        "same IP should share a bucket, got: {}",
        ok.message
    );

    // Every test client's real peer is 127.0.0.1, so this only passes if the header is used.
    let mut b = relay.connect_with_headers(&[(XFF, "10.0.0.2")]).await;
    let event = sign_event_at(SK_B, 1, "from b, other ip", vec![], 7_000_002);
    b.publish(&event).await;
}

#[tokio::test]
async fn test_max_connections_per_ip() {
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.real_ip_header = Some(XFF.into());
        cfg.max_connections_per_ip = 2;
    })
    .await;
    let ip1 = [(XFF, "10.0.0.1")];

    let c1 = relay.connect_with_headers(&ip1).await;
    let _c2 = relay.connect_with_headers(&ip1).await;
    let third = relay.try_connect_with_headers(&ip1).await;
    assert_eq!(
        third.err(),
        Some(429),
        "3rd connection from one IP should get 429"
    );

    let _other = relay.connect_with_headers(&[(XFF, "10.0.0.2")]).await;

    c1.close().await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        match relay.try_connect_with_headers(&ip1).await {
            Ok(_) => break,
            Err(429) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(status) => panic!("slot was not released (HTTP {status})"),
        }
    }

    let snapshot = snapshot(&relay).await;
    assert!(
        snapshot["rate_limits"]["rejected_connections"]
            .as_u64()
            .unwrap()
            >= 1
    );
}

#[tokio::test]
async fn test_connection_rate_per_ip() {
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.real_ip_header = Some(XFF.into());
        cfg.connections_per_minute = 2;
    })
    .await;
    let ip1 = [(XFF, "10.0.0.1")];

    let c1 = relay.connect_with_headers(&ip1).await;
    c1.close().await;
    let c2 = relay.connect_with_headers(&ip1).await;
    c2.close().await;
    let third = relay.try_connect_with_headers(&ip1).await;
    assert_eq!(third.err(), Some(429), "3rd rapid connect should get 429");

    let _other = relay.connect_with_headers(&[(XFF, "10.0.0.2")]).await;
}

#[tokio::test]
async fn test_message_flood_closed_then_disconnected() {
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.messages_per_second = 1; // burst of 5
        cfg.abuse_strike_limit = 3;
    })
    .await;
    let mut client = relay.connect().await;

    for i in 0..20 {
        let req = serde_json::to_string(&("REQ", format!("s{i}"), serde_json::json!({"limit": 1})))
            .unwrap();
        client.send_raw(&req).await;
    }
    let (replies, closed) = client.collect_until_closed(Duration::from_secs(3)).await;

    let eose = replies.iter().filter(|r| r[0] == "EOSE").count();
    assert!(eose >= 1, "the burst should be served, got: {replies:?}");
    let limited: Vec<_> = replies
        .iter()
        .filter(|r| r[0] == "CLOSED" && r[2].as_str().unwrap_or("").contains("rate-limited"))
        .collect();
    assert!(
        !limited.is_empty(),
        "expected CLOSED rate-limited, got: {replies:?}"
    );
    assert!(
        limited.last().unwrap()[2]
            .as_str()
            .unwrap()
            .contains("disconnecting"),
        "last rejection should announce the disconnect, got: {replies:?}"
    );
    assert!(closed, "flooding connection should be disconnected");

    let snapshot = snapshot(&relay).await;
    let rejected = snapshot["rate_limits"]["rejected_messages"]
        .as_u64()
        .unwrap();
    assert!(rejected >= 3, "got {rejected}");
}

#[tokio::test]
async fn test_auth_message_signature_checked_last() {
    let relay = common::TestRelay::start().await;
    let mut client = relay.connect().await;

    // Broken signature and wrong challenge: the challenge error, so the signature wasn't checked.
    let mut auth = sign_auth_event(SK_A, "not-the-challenge", TEST_RELAY_URL);
    break_sig(&mut auth);
    let replies = client
        .send(&serde_json::to_string(&("AUTH", &auth)).unwrap())
        .await;
    assert_eq!(replies[0][2], false);
    assert_eq!(replies[0][3], "challenge tag missing or mismatch");

    // Broken signature with everything else correct is still rejected.
    let mut auth = sign_auth_event(SK_A, &client.challenge, TEST_RELAY_URL);
    break_sig(&mut auth);
    let replies = client
        .send(&serde_json::to_string(&("AUTH", &auth)).unwrap())
        .await;
    assert_eq!(replies[0][2], false);
    let message = replies[0][3].as_str().unwrap();
    assert!(message.starts_with("invalid:"), "got: {message}");

    // Never authenticated, so publishing still needs AUTH.
    let event = sign_event_at(SK_A, 1, "after failed auth", vec![], 11_000_000);
    let ok = client.publish_ok(&event).await;
    assert!(
        ok.message.starts_with("auth-required"),
        "got: {}",
        ok.message
    );
}

#[tokio::test]
async fn test_auth_checked_before_signature() {
    let relay = common::TestRelay::start_with_overrides(true, |_| {}).await;
    let (pubkey, _) = keypair_from_hex(SK_A);
    relay.admin_add(&pubkey).await;

    let mut event = sign_event_at(SK_A, 1, "broken", vec![], 8_000_000);
    break_sig(&mut event);

    // auth-required rather than invalid: the signature was never checked.
    let mut client = relay.connect().await;
    let ok = client.publish_ok(&event).await;
    assert!(
        !ok.accepted && ok.message.starts_with("auth-required"),
        "got: {}",
        ok.message
    );

    client.authenticate(SK_A).await;
    let ok = client.publish_ok(&event).await;
    assert!(
        !ok.accepted && ok.message.contains("invalid"),
        "got: {}",
        ok.message
    );
}

#[tokio::test]
async fn test_snapshot_never_contains_ip() {
    const FAKE_IP: &str = "203.0.113.77";
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.real_ip_header = Some(XFF.into());
        cfg.event_burst = 1;
        cfg.events_per_minute = 1;
    })
    .await;

    let mut client = relay.connect_with_headers(&[(XFF, FAKE_IP)]).await;
    for i in 0..3u64 {
        let event = sign_event_at(SK_A, 1, &format!("n{i}"), vec![], 9_000_000 + i);
        client.publish_ok(&event).await;
    }

    let (status, body) = relay.admin_snapshot().await;
    assert_eq!(status, 200);
    assert!(!body.contains(FAKE_IP), "snapshot leaked the IP: {body}");
    assert!(
        !body.contains("127.0.0.1"),
        "snapshot leaked the peer IP: {body}"
    );

    let snapshot: Value = serde_json::from_str(&body).unwrap();
    let record = &snapshot["abuse"][0];
    assert_eq!(record["key_type"], "ip");
    assert_eq!(record["violations"], 2);
    let id = record["id"].as_str().unwrap();
    assert_eq!(id.len(), 16, "id should be a short hash, got {id}");
}

#[tokio::test]
async fn test_suspended_sender_disconnected_after_strikes() {
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.event_burst = 1;
        cfg.events_per_minute = 1;
        cfg.abuse_strike_limit = 3;
    })
    .await;

    let mut first = relay.connect().await;
    for i in 0..4u64 {
        let event = sign_event_at(SK_A, 1, &format!("n{i}"), vec![], 10_000_000 + i);
        first
            .send_raw(&serde_json::to_string(&("EVENT", &event)).unwrap())
            .await;
    }
    let (_, closed) = first.collect_until_closed(Duration::from_secs(2)).await;
    assert!(closed, "first connection should be disconnected");

    let mut second = relay.connect().await;
    for i in 0..3u64 {
        let event = sign_event_at(SK_B, 1, &format!("m{i}"), vec![], 10_000_010 + i);
        second
            .send_raw(&serde_json::to_string(&("EVENT", &event)).unwrap())
            .await;
    }
    let (replies, closed) = second.collect_until_closed(Duration::from_secs(2)).await;
    let messages: Vec<&str> = replies.iter().filter_map(|r| r[3].as_str()).collect();
    assert_eq!(
        messages,
        [
            "rate-limited: suspended, retry in 300s",
            "rate-limited: suspended, retry in 300s",
            "rate-limited: too many violations, disconnecting",
        ]
    );
    assert!(
        closed,
        "suspended sender should be disconnected after strikes"
    );
}
