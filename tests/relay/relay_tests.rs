use std::time::Duration;

use crate::common::{
    self, TEST_RELAY_URL, keypair_from_hex, sign_auth_event, sign_event, sign_event_at,
};
use crate::signing::sign_event_as;
use bech32::{Bech32, Hrp};
use relayxyz::event::unix_now;
use serde_json::{Value, json};

const ALICE_SK: &str = "9a1e56de76e09e3e44e9e98afd6a6ad92f7df08d73c0edf1a0e5b22355870002";
const BOB_SK: &str = "3c2e0f6d7f4e8a9b1c5d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b";

#[tokio::test]
async fn test_end_to_end() {
    let relay = common::TestRelay::start().await;
    let mut alice = relay.authed_client(ALICE_SK).await;

    let event = sign_event(ALICE_SK, 1, "hello nostr", vec![]);
    let event_id = alice.publish(&event).await;

    let events = alice.query("sub1", json!({"kinds": [1]})).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["id"], event_id);
}

#[tokio::test]
async fn test_auth_enforcement() {
    let relay = common::TestRelay::start().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    let mut client = relay.connect().await;

    // No auth -> rejected
    let ok = client
        .publish_ok(&sign_event(ALICE_SK, 1, "no auth", vec![]))
        .await;
    assert!(!ok.accepted);
    assert!(ok.message.contains("auth-required"));

    // Auth but not whitelisted -> rejected
    client.authenticate(ALICE_SK).await;
    let ok = client
        .publish_ok(&sign_event(ALICE_SK, 1, "no whitelist", vec![]))
        .await;
    assert!(!ok.accepted);
    assert!(ok.message.contains("not whitelisted"));

    // Auth + whitelisted -> accepted
    relay.admin_add(&alice_pubkey).await;
    let ok = client
        .publish_ok(&sign_event(ALICE_SK, 1, "should work", vec![]))
        .await;
    assert!(ok.accepted);
}

#[tokio::test]
async fn test_admin_auth() {
    let relay = common::TestRelay::start().await;
    let dummy = "a".repeat(64);

    assert_eq!(relay.admin_request_no_auth().await, 401, "no auth -> 401");
    assert_eq!(
        relay.admin_request("POST", "wrong-key", &dummy).await,
        401,
        "bad key -> 401"
    );
    assert_eq!(relay.admin_add(&dummy).await, 200, "correct key -> 200");
}

#[tokio::test]
async fn test_auth_challenge_on_connect() {
    let relay = common::TestRelay::start().await;
    let client = relay.connect().await;

    assert_eq!(
        client.challenge.len(),
        64,
        "challenge should be 64 hex chars"
    );
    assert!(client.challenge.chars().all(|c| c.is_ascii_hexdigit()));
}

#[tokio::test]
async fn test_auth_wrong_challenge() {
    let relay = common::TestRelay::start().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    relay.admin_add(&alice_pubkey).await;

    let mut client = relay.connect().await;
    let bad_auth = sign_auth_event(ALICE_SK, "wrong_challenge", TEST_RELAY_URL);
    let msg = serde_json::to_string(&("AUTH", &bad_auth)).unwrap();
    let replies = client.send(&msg).await;

    assert_eq!(replies[0][2], false, "wrong challenge should fail");
    assert!(replies[0][3].as_str().unwrap().contains("challenge"));
}

#[tokio::test]
async fn test_auth_wrong_relay_url() {
    let relay = common::TestRelay::start().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    relay.admin_add(&alice_pubkey).await;

    let mut client = relay.connect().await;
    let bad_auth = sign_auth_event(ALICE_SK, &client.challenge, "wss://wrong.relay/");
    let msg = serde_json::to_string(&("AUTH", &bad_auth)).unwrap();
    let replies = client.send(&msg).await;

    assert_eq!(replies[0][2], false, "wrong relay URL should fail");
    assert!(replies[0][3].as_str().unwrap().contains("relay"));
}

#[tokio::test]
async fn test_auth_expired_timestamp() {
    let relay = common::TestRelay::start().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    relay.admin_add(&alice_pubkey).await;

    let mut client = relay.connect().await;
    let old_auth = sign_event_at(
        ALICE_SK,
        22242,
        "",
        vec![
            vec!["relay".into(), TEST_RELAY_URL.into()],
            vec!["challenge".into(), client.challenge.clone()],
        ],
        unix_now() - 700,
    );
    let msg = serde_json::to_string(&("AUTH", &old_auth)).unwrap();
    let replies = client.send(&msg).await;

    assert_eq!(replies[0][2], false, "expired timestamp should fail");
    assert!(replies[0][3].as_str().unwrap().contains("timestamp"));
}

#[tokio::test]
async fn test_auth_multiple_pubkeys() {
    let relay = common::TestRelay::start().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    let (bob_pubkey, _) = keypair_from_hex(BOB_SK);
    relay.admin_add(&alice_pubkey).await;
    relay.admin_add(&bob_pubkey).await;

    let mut client = relay.connect().await;
    client.authenticate(ALICE_SK).await;
    client.authenticate(BOB_SK).await;

    let ok_a = client
        .publish_ok(&sign_event(ALICE_SK, 1, "from alice", vec![]))
        .await;
    assert!(ok_a.accepted, "Alice should publish");

    let ok_b = client
        .publish_ok(&sign_event(BOB_SK, 1, "from bob", vec![]))
        .await;
    assert!(ok_b.accepted, "Bob should publish");
}

#[tokio::test]
async fn test_kind_22242_via_event_rejected() {
    let relay = common::TestRelay::start().await;
    let mut alice = relay.authed_client(ALICE_SK).await;

    let auth_event = sign_auth_event(ALICE_SK, &alice.challenge, TEST_RELAY_URL);
    let ok = alice.publish_ok(&auth_event).await;
    assert!(!ok.accepted, "kind 22242 via EVENT should be rejected");
    assert!(ok.message.contains("22242"));
}

#[tokio::test]
async fn test_reads_open_without_auth() {
    let relay = common::TestRelay::start().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    let mut alice = relay.authed_client(ALICE_SK).await;

    let event = sign_event(ALICE_SK, 1, "readable without auth", vec![]);
    let event_id = alice.publish(&event).await;

    let mut reader = relay.connect().await;
    let events = reader
        .query("read", json!({"kinds": [1], "authors": [&alice_pubkey]}))
        .await;
    assert!(!events.is_empty(), "should read without auth");
    assert_eq!(events[0]["id"], event_id);
}

#[tokio::test]
async fn test_protected_event_accepted_with_auth() {
    let relay = common::TestRelay::start().await;
    let mut alice = relay.authed_client(ALICE_SK).await;

    let event = sign_event(ALICE_SK, 1, "protected post", vec![vec!["-".into()]]);
    let event_id = alice.publish(&event).await;

    let events = alice.query("prot", json!({"ids": [&event_id]})).await;
    assert_eq!(events.len(), 1);
}

#[tokio::test]
async fn test_protected_event_rejected_from_other_author() {
    let relay = common::TestRelay::start_open().await;
    let event = sign_event(ALICE_SK, 1, "alice only", vec![vec!["-".into()]]);

    // Authenticated, but as someone else.
    let mut bob = relay.connect().await;
    bob.challenge = protected_rejection_challenge(&mut bob, &event).await;
    bob.authenticate(BOB_SK).await;
    let ok = bob.publish_ok(&event).await;
    assert!(
        !ok.accepted && ok.message.starts_with("auth-required"),
        "got: {}",
        ok.message
    );
}

#[tokio::test]
async fn test_protected_event_in_open_mode() {
    // With auth off, the challenge arrives with the first auth-required rejection.
    let relay = common::TestRelay::start_open().await;
    let event = sign_event(ALICE_SK, 1, "protected, open relay", vec![vec!["-".into()]]);

    let mut alice = relay.connect().await;
    alice.challenge = protected_rejection_challenge(&mut alice, &event).await;
    let replies = alice.authenticate(ALICE_SK).await;
    assert_eq!(replies[0][2], true, "auth should succeed: {replies:?}");
    alice.publish(&event).await;
}

/// Publishes a protected event unauthenticated; returns the AUTH challenge sent with the rejection.
async fn protected_rejection_challenge(client: &mut common::TestClient, event: &Value) -> String {
    let msg = serde_json::to_string(&("EVENT", event)).unwrap();
    let replies = client.send(&msg).await;
    assert_eq!(replies.len(), 2, "expected AUTH then OK, got: {replies:?}");
    assert_eq!(replies[0][0], "AUTH");
    assert_eq!(replies[1][0], "OK");
    assert_eq!(replies[1][2], false);
    assert!(replies[1][3].as_str().unwrap().starts_with("auth-required"));
    replies[0][1].as_str().unwrap().to_string()
}

#[tokio::test]
async fn test_replaceable_events() {
    let relay = common::TestRelay::start_open().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    let mut client = relay.connect().await;

    for kind in [0u32, 3, 10000, 10001, 10002] {
        let event_a = sign_event_at(ALICE_SK, kind, "", vec![], 1000);
        client.publish(&event_a).await;

        let event_b = sign_event_at(ALICE_SK, kind, "", vec![], 2000);
        let event_b_id = client.publish(&event_b).await;

        let events = client
            .query(
                &format!("k{kind}"),
                json!({"kinds": [kind], "authors": [&alice_pubkey]}),
            )
            .await;
        assert_eq!(
            events.len(),
            1,
            "kind {kind}: should have one event after replacement"
        );
        assert_eq!(
            events[0]["id"], event_b_id,
            "kind {kind}: should be the newer event"
        );
    }
}

#[tokio::test]
async fn test_replaceable_tiebreak() {
    let relay = common::TestRelay::start_open().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    let mut client = relay.connect().await;

    let event_a = sign_event_at(ALICE_SK, 0, r#"{"name":"first"}"#, vec![], 5000);
    let event_a_id = event_a["id"].as_str().unwrap().to_string();
    client.publish(&event_a).await;

    let event_b = sign_event_at(ALICE_SK, 0, r#"{"name":"second"}"#, vec![], 5000);
    let event_b_id = event_b["id"].as_str().unwrap().to_string();
    client.publish(&event_b).await;

    let events = client
        .query("tie", json!({"kinds": [0], "authors": [&alice_pubkey]}))
        .await;
    assert_eq!(events.len(), 1, "should have one event after tiebreak");

    let winner = events[0]["id"].as_str().unwrap();
    let expected = if event_a_id < event_b_id {
        &event_a_id
    } else {
        &event_b_id
    };
    assert_eq!(winner, expected, "lowest id should win");
}

#[tokio::test]
async fn test_regular_kinds_stored() {
    let relay = common::TestRelay::start_open().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    let mut client = relay.connect().await;

    for (kind, content, tags) in [
        (6u32, "", vec![vec!["e".to_string(), "a".repeat(64)]]),
        (16, "", vec![vec!["e".to_string(), "a".repeat(64)]]),
        (
            1111,
            "a comment",
            vec![
                vec!["K".to_string(), "1".to_string()],
                vec!["E".to_string(), "a".repeat(64)],
                vec!["k".to_string(), "1".to_string()],
                vec!["e".to_string(), "a".repeat(64)],
            ],
        ),
    ] {
        let event = sign_event(ALICE_SK, kind, content, tags);
        let event_id = client.publish(&event).await;

        let events = client
            .query(
                &format!("k{kind}"),
                json!({"kinds": [kind], "authors": [&alice_pubkey]}),
            )
            .await;
        assert_eq!(events.len(), 1, "kind {kind}: should be stored");
        assert_eq!(events[0]["id"], event_id, "kind {kind}: should match");
    }
}

#[tokio::test]
async fn test_ephemeral_not_stored() {
    let relay = common::TestRelay::start_open().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    let mut client = relay.connect().await;

    let event = sign_event(ALICE_SK, 20000, "ephemeral", vec![]);
    let ok = client.publish_ok(&event).await;
    assert!(ok.accepted, "ephemeral event should be OK'd");

    let events = client
        .query("eph", json!({"kinds": [20000], "authors": [&alice_pubkey]}))
        .await;
    assert_eq!(events.len(), 0, "ephemeral should not be stored");
}

#[tokio::test]
async fn test_ephemeral_broadcast() {
    let relay = common::TestRelay::start_open().await;

    let mut sub = relay.connect().await;
    let req = serde_json::to_string(&("REQ", "eph_live", json!({"kinds": [20000]}))).unwrap();
    let replies = sub.send(&req).await;
    assert!(replies.iter().any(|r| r[0] == "EOSE"));

    let mut pub_ = relay.connect().await;
    let event = sign_event(BOB_SK, 20000, "ephemeral broadcast", vec![]);
    let event_id = event["id"].as_str().unwrap().to_string();
    let ok = pub_.publish_ok(&event).await;
    assert!(ok.accepted);

    let received = sub.expect_event("eph_live").await;
    assert_eq!(received["id"], event_id);
}

#[tokio::test]
async fn test_live_broadcast() {
    let relay = common::TestRelay::start_open().await;

    let mut sub = relay.connect().await;
    let req = serde_json::to_string(&("REQ", "live", json!({"kinds": [1]}))).unwrap();
    let replies = sub.send(&req).await;
    assert!(replies.iter().any(|r| r[0] == "EOSE"));

    let mut pub_ = relay.connect().await;
    let event = sign_event(BOB_SK, 1, "broadcast test", vec![]);
    let event_id = event["id"].as_str().unwrap().to_string();
    pub_.publish(&event).await;

    let received = sub.expect_event("live").await;
    assert_eq!(received["id"], event_id);
}

#[tokio::test]
async fn test_nip09_deletion() {
    let relay = common::TestRelay::start_open().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    let mut client = relay.connect().await;

    let event = sign_event(ALICE_SK, 1, "to be deleted", vec![]);
    let event_id = client.publish(&event).await;

    let del = sign_event(
        ALICE_SK,
        5,
        "delete",
        vec![vec!["e".into(), event_id.clone()]],
    );
    let del_id = client.publish(&del).await;

    let events = client.query("check", json!({"ids": [&event_id]})).await;
    assert_eq!(events.len(), 0, "deleted event should not be returned");

    let events = client
        .query("del", json!({"kinds": [5], "authors": [&alice_pubkey]}))
        .await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["id"], del_id);
}

#[tokio::test]
async fn test_nip09_wrong_pubkey() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;

    let event = sign_event(ALICE_SK, 1, "alice's event", vec![]);
    let event_id = client.publish(&event).await;

    let del = sign_event(
        BOB_SK,
        5,
        "delete",
        vec![vec!["e".into(), event_id.clone()]],
    );
    client.publish(&del).await;

    let events = client.query("check", json!({"ids": [&event_id]})).await;
    assert_eq!(events.len(), 1, "Alice's event should survive Bob's delete");
}

#[tokio::test]
async fn test_nip09_delete_delete_noop() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;

    let event = sign_event(ALICE_SK, 1, "target", vec![]);
    let event_id = client.publish(&event).await;

    let del1 = sign_event(
        ALICE_SK,
        5,
        "delete original",
        vec![vec!["e".into(), event_id]],
    );
    let del1_id = client.publish(&del1).await;

    let del2 = sign_event(
        ALICE_SK,
        5,
        "delete the delete",
        vec![vec!["e".into(), del1_id.clone()]],
    );
    client.publish(&del2).await;

    let events = client.query("check", json!({"ids": [&del1_id]})).await;
    assert_eq!(events.len(), 1, "kind 5 should survive deletion attempt");
}

#[tokio::test]
async fn test_generic_tag_filter() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;

    let event = sign_event(
        ALICE_SK,
        1,
        "tagged",
        vec![vec!["t".into(), "nostr".into()]],
    );
    let event_id = client.publish(&event).await;

    let other = sign_event(
        ALICE_SK,
        1,
        "other",
        vec![vec!["t".into(), "bitcoin".into()]],
    );
    client.publish(&other).await;

    let events = client
        .query("tag", json!({"kinds": [1], "#t": ["nostr"]}))
        .await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["id"], event_id);
}

#[tokio::test]
async fn test_prefix_id_query() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;

    let event = sign_event(ALICE_SK, 1, "prefix test", vec![]);
    let event_id = client.publish(&event).await;

    let prefix = &event_id[..8];
    let events = client.query("pfx", json!({"ids": [prefix]})).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["id"], event_id);
}

#[tokio::test]
async fn test_prefix_author_query() {
    let relay = common::TestRelay::start_open().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    let mut client = relay.connect().await;

    let event = sign_event(ALICE_SK, 1, "author prefix", vec![]);
    let event_id = client.publish(&event).await;

    let prefix = &alice_pubkey[..12];
    let events = client
        .query("apfx", json!({"kinds": [1], "authors": [prefix]}))
        .await;
    assert!(!events.is_empty());
    assert_eq!(events[0]["id"], event_id);
}

#[tokio::test]
async fn test_sub_id_validation() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;

    let replies = client
        .send(&serde_json::to_string(&("REQ", "", json!({"kinds": [1]}))).unwrap())
        .await;
    assert_eq!(replies[0][0], "CLOSED", "empty sub_id -> CLOSED");

    let long_id = "x".repeat(65);
    let replies = client
        .send(&serde_json::to_string(&("REQ", &long_id, json!({"kinds": [1]}))).unwrap())
        .await;
    assert_eq!(replies[0][0], "CLOSED", ">64 char sub_id -> CLOSED");

    let ok_id = "y".repeat(64);
    let replies = client
        .send(&serde_json::to_string(&("REQ", &ok_id, json!({"kinds": [1]}))).unwrap())
        .await;
    assert!(
        replies.iter().any(|r| r[0] == "EOSE"),
        "64-char sub_id should work"
    );
}

#[tokio::test]
async fn test_expiration_tag_rejected() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;

    let tags = vec![vec!["expiration".into(), "9999999999".into()]];
    let ok = client
        .publish_ok(&sign_event(ALICE_SK, 1, "temporary", tags))
        .await;
    assert!(
        !ok.accepted && ok.message.contains("NIP-40"),
        "got: {}",
        ok.message
    );
}

#[tokio::test]
async fn test_disallowed_kind_rejected() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;

    let event = sign_event(ALICE_SK, 9999, "not allowed", vec![]);
    let ok = client.publish_ok(&event).await;
    assert!(!ok.accepted);
    assert!(ok.message.contains("kind 9999 not accepted"));
}

#[tokio::test]
async fn test_deprecated_recommend_relay_rejected() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;

    let event = sign_event(ALICE_SK, 2, "wss://relay.example.com", vec![]);
    let ok = client.publish_ok(&event).await;
    assert!(!ok.accepted);
    assert!(
        ok.message.contains("kind 2 not accepted"),
        "got: {}",
        ok.message
    );

    // Its replacement, the NIP-65 relay list, is accepted.
    let tags = vec![vec!["r".to_string(), "wss://relay.example.com".to_string()]];
    client.publish(&sign_event(ALICE_SK, 10002, "", tags)).await;
}

fn nostr_link(prefix: &str) -> String {
    let hrp = Hrp::parse(prefix).unwrap();
    format!("nostr:{}", bech32::encode::<Bech32>(hrp, &[7; 32]).unwrap())
}

#[tokio::test]
async fn test_only_real_nostr_links_are_free() {
    let relay = common::TestRelay::start_with_overrides(false, |c| {
        c.max_content_graphemes = 10;
    })
    .await;
    let mut client = relay.connect().await;
    let (npub, note) = (nostr_link("npub"), nostr_link("note"));

    for content in [
        format!("hey {npub}"),
        format!("cc {npub} {note}!"),
        format!("{npub}{note}"),
    ] {
        client
            .publish(&sign_event(ALICE_SK, 1, &content, vec![]))
            .await;
    }

    for content in [
        format!("this is too long {note}"),
        "nostr:this nostr:is nostr:free".to_string(),
        format!("{npub}withtextstuckon"),
        nostr_link("nsec"),
    ] {
        let ok = client
            .publish_ok(&sign_event(ALICE_SK, 1, &content, vec![]))
            .await;
        assert!(!ok.accepted, "{content} should be rejected");
        assert!(ok.message.contains("content exceeds 10 grapheme"));
    }
}

#[tokio::test]
async fn test_note_byte_cap() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    let stacked_accents = |bytes: usize| format!("aa{}", "\u{301}".repeat((bytes - 2) / 2));

    client
        .publish(&sign_event(ALICE_SK, 1, &stacked_accents(8192), vec![]))
        .await;
    for event in [
        sign_event(ALICE_SK, 1, &stacked_accents(8194), vec![]),
        repost_of_note(6, &stacked_accents(8194)),
    ] {
        let ok = client.publish_ok(&event).await;
        assert!(!ok.accepted && ok.message.contains("content exceeds 8192 bytes"));
    }
}

fn repost(kind: u32, content: &str) -> Value {
    sign_event(
        ALICE_SK,
        kind,
        content,
        vec![vec!["e".into(), "a".repeat(64)]],
    )
}

fn repost_of_note(kind: u32, note: &str) -> Value {
    repost(kind, &sign_event(BOB_SK, 1, note, vec![]).to_string())
}

#[tokio::test]
async fn test_repost_embedded_nostr_uri_stripped() {
    let relay = common::TestRelay::start_with_overrides(false, |c| {
        c.max_content_graphemes = 20;
    })
    .await;
    let mut client = relay.connect().await;
    let note = format!("short {}", nostr_link("nevent"));
    client.publish(&repost_of_note(6, &note)).await;
}

#[tokio::test]
async fn test_repost_accepted() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    client.publish(&repost_of_note(6, "short note")).await;
    client.publish(&repost(6, "")).await;
}

#[tokio::test]
async fn test_repost_long_content_rejected() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    for kind in [6, 16] {
        let event = repost_of_note(kind, &"a".repeat(281));
        let ok = client.publish_ok(&event).await;
        assert!(!ok.accepted, "kind {kind} should be rejected");
        assert!(ok.message.contains("reposted event content exceeds"));
    }
}

#[tokio::test]
async fn test_repost_content_must_be_an_event() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    for content in [
        "not valid json",
        r#""a string""#,
        "[]",
        r#"{"content":"x"}"#,
    ] {
        let ok = client.publish_ok(&repost(6, content)).await;
        assert!(!ok.accepted, "{content} should be rejected");
        assert!(ok.message.contains("valid event JSON"));
    }
}

/// RUSTSEC serde_json advisory: this overflowed the stack and aborted the whole relay.
#[tokio::test]
async fn test_nested_raw_value_repost_does_not_crash() {
    let mut nested = "1".to_string();
    for _ in 0..80 {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }

    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    let ok = client.publish_ok(&repost(6, &nested)).await;
    assert!(!ok.accepted);
}

#[tokio::test]
async fn test_snapshot_auth() {
    let relay = common::TestRelay::start().await;

    let (status, _) = relay.admin_snapshot_with_key("").await;
    assert_eq!(status, 401);

    let (status, _) = relay.admin_snapshot_with_key("wrong-key").await;
    assert_eq!(status, 401);

    let (status, body) = relay.admin_snapshot().await;
    assert_eq!(status, 200);
    let val: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    assert!(val["total_events"].is_number());
}

#[tokio::test]
async fn test_snapshot_contents() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;

    let k0 = sign_event(ALICE_SK, 0, r#"{"name":"alice"}"#, vec![]);
    client.publish(&k0).await;

    let k1 = sign_event(ALICE_SK, 1, "hello snapshot", vec![]);
    client.publish(&k1).await;

    let k7 = sign_event(ALICE_SK, 7, "+", vec![vec!["e".into(), "a".repeat(64)]]);
    client.publish(&k7).await;

    let k5 = sign_event(
        ALICE_SK,
        5,
        "delete",
        vec![vec!["e".into(), "b".repeat(64)]],
    );
    client.publish(&k5).await;

    let k1b = sign_event(BOB_SK, 1, "bob here", vec![]);
    client.publish(&k1b).await;

    let (status, body) = relay.admin_snapshot().await;
    assert_eq!(status, 200);

    let val: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");

    assert_eq!(val["total_events"].as_u64().unwrap(), 5);

    let counts = &val["counts_by_kind"];
    assert_eq!(counts["0"].as_u64().unwrap(), 1);
    assert_eq!(counts["1"].as_u64().unwrap(), 2);
    assert_eq!(counts["5"].as_u64().unwrap(), 1);
    assert_eq!(counts["7"].as_u64().unwrap(), 1);

    assert_eq!(val["kind_0_profiles"].as_array().unwrap().len(), 1);
    assert_eq!(val["kind_1_events"].as_array().unwrap().len(), 2);
    assert_eq!(val["kind_5_deletions"].as_array().unwrap().len(), 1);

    let authors = val["unique_authors"].as_array().unwrap();
    assert_eq!(authors.len(), 2);

    let whitelisted = val["whitelisted_pubkeys"].as_array().unwrap();
    assert_eq!(whitelisted.len(), 0);
}

#[tokio::test]
async fn test_snapshot_with_whitelist() {
    let relay = common::TestRelay::start().await;
    let (alice_pubkey, _) = keypair_from_hex(ALICE_SK);
    let (bob_pubkey, _) = keypair_from_hex(BOB_SK);

    relay.admin_add(&alice_pubkey).await;
    relay.admin_add(&bob_pubkey).await;

    let (status, body) = relay.admin_snapshot().await;
    assert_eq!(status, 200);

    let val: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    let whitelisted = val["whitelisted_pubkeys"].as_array().unwrap();
    assert_eq!(whitelisted.len(), 2);

    let pubkeys: Vec<&str> = whitelisted.iter().map(|v| v.as_str().unwrap()).collect();
    assert!(pubkeys.contains(&alice_pubkey.as_str()));
    assert!(pubkeys.contains(&bob_pubkey.as_str()));
}

#[tokio::test]
async fn test_client_limit_clamped_to_max() {
    let relay = common::TestRelay::start_with_overrides(false, |cfg| {
        cfg.default_query_limit = 2;
    })
    .await;
    let mut alice = relay.connect().await;
    for i in 0..3u64 {
        alice
            .publish(&sign_event_at(
                ALICE_SK,
                1,
                &format!("n{i}"),
                vec![],
                1_000_000 + i,
            ))
            .await;
    }

    assert_eq!(alice.query("none", json!({"kinds": [1]})).await.len(), 2);
    assert_eq!(
        alice
            .query("huge", json!({"kinds": [1], "limit": 4294967295u64}))
            .await
            .len(),
        2
    );
    assert_eq!(
        alice
            .query("one", json!({"kinds": [1], "limit": 1}))
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn test_large_follow_list_accepted() {
    let relay = common::TestRelay::start_open().await;
    let mut alice = relay.connect().await;

    let tags: Vec<Vec<String>> = (0..3000u32)
        .map(|i| {
            vec![
                "p".into(),
                format!("{i:064x}"),
                "wss://relay.example.com".into(),
            ]
        })
        .collect();
    let event = sign_event_at(ALICE_SK, 3, "", tags, 1_000_000);
    assert!(serde_json::to_string(&event).unwrap().len() > 256 * 1024);
    alice.publish(&event).await;

    let (pubkey, _) = keypair_from_hex(ALICE_SK);
    let got = alice
        .query("follows", json!({"kinds": [3], "authors": [pubkey]}))
        .await;
    assert_eq!(got[0]["tags"].as_array().unwrap().len(), 3000);
}

#[tokio::test]
async fn test_indexed_tag_value_capped() {
    let relay = common::TestRelay::start_open().await;
    let mut alice = relay.connect().await;
    let tag = |name: &str, len: usize| vec![vec![name.to_string(), "a".repeat(len)]];

    alice
        .publish(&sign_event_at(ALICE_SK, 1, "ok", tag("t", 1024), 1_000_000))
        .await;

    let ok = alice
        .publish_ok(&sign_event_at(
            ALICE_SK,
            1,
            "big",
            tag("t", 1025),
            1_000_001,
        ))
        .await;
    assert!(
        !ok.accepted && ok.message.contains("tag value exceeds 1024 bytes"),
        "got: {}",
        ok.message
    );

    alice
        .publish(&sign_event_at(
            ALICE_SK,
            9735,
            "",
            tag("description", 4096),
            1_000_002,
        ))
        .await;
}

#[tokio::test]
async fn test_req_filter_count_capped() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    let req = |n: usize| {
        let mut msg = vec![json!("REQ"), json!("many")];
        msg.extend((0..n).map(|_| json!({"kinds": [1]})));
        serde_json::to_string(&msg).unwrap()
    };

    let replies = client.send(&req(20)).await;
    assert!(replies.iter().any(|r| r[0] == "EOSE"), "got: {replies:?}");

    let replies = client.send(&req(21)).await;
    assert!(
        replies
            .iter()
            .any(|r| r[0] == "CLOSED" && r[2].as_str().unwrap_or("").contains("too many filters")),
        "got: {replies:?}"
    );
}

#[tokio::test]
async fn test_query_returns_newest_across_authors() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    let (alice, _) = keypair_from_hex(ALICE_SK);
    let (bob, _) = keypair_from_hex(BOB_SK);
    let t = unix_now();
    for i in 0..5 {
        client
            .publish(&sign_event_at(
                ALICE_SK,
                1,
                &format!("old{i}"),
                vec![],
                t - 1000 + i,
            ))
            .await;
    }
    for i in 0..5 {
        client
            .publish(&sign_event_at(
                BOB_SK,
                1,
                &format!("new{i}"),
                vec![],
                t - 10 + i,
            ))
            .await;
    }
    let events = client
        .query(
            "q",
            json!({"authors": [alice, bob], "kinds": [1], "limit": 5}),
        )
        .await;
    assert_eq!(events.len(), 5);
    assert!(
        events
            .iter()
            .all(|e| e["content"].as_str().unwrap().starts_with("new")),
        "expected newest-5, got {:?}",
        events
            .iter()
            .map(|e| e["content"].clone())
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_pipelined_delete_removes_event() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    let e = sign_event(ALICE_SK, 1, "pipelined", vec![]);
    let id = e["id"].as_str().unwrap().to_string();
    let d = sign_event(ALICE_SK, 5, "", vec![vec!["e".into(), id.clone()]]);
    client.send_raw(&json!(["EVENT", e]).to_string()).await;
    client.send_raw(&json!(["EVENT", d]).to_string()).await;
    client
        .recv_until(|v| v[0] == "OK" && v[1] == d["id"], Duration::from_secs(2))
        .await;
    assert_eq!(client.query("q", json!({"ids": [id]})).await.len(), 0);
}

#[tokio::test]
async fn test_deleted_event_cannot_be_republished() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    let event = sign_event(ALICE_SK, 1, "once", vec![]);
    let id = client.publish(&event).await;
    let deletion = sign_event(ALICE_SK, 5, "", vec![vec!["e".into(), id.clone()]]);
    client.publish(&deletion).await;

    let ok = client.publish_ok(&event).await;
    assert!(!ok.accepted);
    assert_eq!(ok.message, "deleted: user requested deletion");
    assert_eq!(client.query("q", json!({"ids": [id]})).await.len(), 0);
}

#[tokio::test]
async fn test_deletion_by_another_author_does_not_block_publishing() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    let event = sign_event(ALICE_SK, 1, "mine", vec![]);
    let id = event["id"].as_str().unwrap().to_string();
    let deletion = sign_event(BOB_SK, 5, "", vec![vec!["e".into(), id]]);
    client.publish(&deletion).await;
    client.publish(&event).await;
}

#[tokio::test]
async fn test_address_deletion_covers_all_older_versions() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    let (alice, _) = keypair_from_hex(ALICE_SK);
    let t = unix_now();
    let version = |created_at| sign_event_at(ALICE_SK, 10002, "", vec![], created_at);
    let address = vec![vec!["a".into(), format!("10002:{alice}:")]];
    let filter = json!({"authors": [alice], "kinds": [10002]});

    client.publish(&version(t - 50)).await;
    client
        .publish(&sign_event_at(ALICE_SK, 5, "", address, t - 40))
        .await;
    assert_eq!(client.query("q", filter.clone()).await.len(), 0);

    let ok = client.publish_ok(&version(t - 60)).await;
    assert!(!ok.accepted && ok.message.starts_with("deleted:"));

    client.publish(&version(t - 30)).await;
    assert_eq!(client.query("after", filter).await.len(), 1);
}

#[tokio::test]
async fn test_unindexable_tag_filter_matches_nothing() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    client.publish(&sign_event(ALICE_SK, 1, "x", vec![])).await;
    assert_eq!(
        client.query("q", json!({"#emoji": ["nope"]})).await.len(),
        0
    );
    assert_eq!(client.query("q2", json!({"ids": [""]})).await.len(), 0);
}

#[tokio::test]
async fn test_req_dedup_across_filters() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    client
        .publish(&sign_event(ALICE_SK, 1, "once", vec![]))
        .await;
    let events = client.query("q", json!({"kinds": [1]})).await;
    assert_eq!(events.len(), 1);
    let req = json!(["REQ", "d", {"kinds": [1]}, {"kinds": [1]}, {"kinds": [1]}]).to_string();
    let replies = client.send(&req).await;
    assert_eq!(replies.iter().filter(|v| v[0] == "EVENT").count(), 1);
}

#[tokio::test]
async fn test_uppercase_pubkey_rejected() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    let (pubkey, keypair) = keypair_from_hex(ALICE_SK);
    let uppercase = pubkey.to_uppercase();
    let event = sign_event_as(&uppercase, &keypair, 1, "UP", vec![], unix_now());
    let ok = client.publish_ok(&event).await;
    assert!(!ok.accepted, "uppercase pubkey should be rejected");
}

#[tokio::test]
async fn test_limit_zero_returns_no_stored_events() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    client.publish(&sign_event(ALICE_SK, 1, "x", vec![])).await;
    let events = client.query("q", json!({"kinds": [1], "limit": 0})).await;
    assert_eq!(events.len(), 0);
}

#[tokio::test]
async fn test_refused_req_ends_the_subscription_it_replaces() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    client.query("s", json!({"kinds": [1]})).await;

    let too_broad: Vec<u32> = (0..51).collect();
    let req = json!(["REQ", "s", {"kinds": too_broad}]).to_string();
    assert_eq!(client.send(&req).await[0][0], "CLOSED");

    let event = sign_event(ALICE_SK, 1, "x", vec![]);
    let replies = client.send(&json!(["EVENT", event]).to_string()).await;
    assert!(replies.iter().all(|r| r[0] != "EVENT"), "got: {replies:?}");
}

#[tokio::test]
async fn test_extra_toplevel_fields_dropped() {
    let relay = common::TestRelay::start_open().await;
    let mut client = relay.connect().await;
    let mut e = sign_event(ALICE_SK, 1, "clean", vec![]);
    e["injected"] = json!("should not survive");
    let id = client.publish(&e).await;
    let got = client.query("q", json!({"ids": [id]})).await;
    assert_eq!(got.len(), 1);
    assert!(
        got[0].get("injected").is_none(),
        "unsigned field was stored"
    );
}

fn dm(from: &str, to: &str, created_at: u64) -> Value {
    let (recipient, _) = keypair_from_hex(to);
    let tags = vec![vec!["p".into(), recipient]];
    sign_event_at(from, 4, "cipher?iv=x", tags, created_at)
}

#[tokio::test]
async fn test_dms_served_only_to_participants() {
    const CAROL_SK: &str = "3c2e0f6d7f4e8a9b1c5d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3c";
    let relay = common::TestRelay::start_open().await;
    let mut publisher = relay.connect().await;
    publisher.publish(&dm(ALICE_SK, BOB_SK, unix_now())).await;

    for (reader, expected) in [(ALICE_SK, 1), (BOB_SK, 1), (CAROL_SK, 0)] {
        let mut client = relay.connect().await;
        let mixed = client.query("mixed", json!({"kinds": [1, 4]})).await;
        assert_eq!(mixed.len(), 0, "DMs leaked to an anonymous reader");

        let req = json!(["REQ", "dms", {"kinds": [4]}]).to_string();
        let replies = client.send(&req).await;
        assert_eq!(replies[0][0], "AUTH");
        assert_eq!(replies[1][0], "CLOSED");
        assert!(
            replies[1][2]
                .as_str()
                .unwrap()
                .starts_with("auth-required:")
        );

        client.challenge = replies[0][1].as_str().unwrap().to_string();
        client.authenticate(reader).await;
        let dms = client.query("dms", json!({"kinds": [4]})).await;
        assert_eq!(dms.len(), expected);
    }
}

#[tokio::test]
async fn test_unreadable_dms_do_not_use_up_the_limit() {
    let relay = common::TestRelay::start().await;
    let mut alice = relay.authed_client(ALICE_SK).await;
    let mut bob = relay.authed_client(BOB_SK).await;
    let t = unix_now();
    alice.publish(&dm(ALICE_SK, BOB_SK, t - 10)).await;
    for i in 0..3 {
        alice.publish(&dm(ALICE_SK, ALICE_SK, t + i)).await;
    }
    let dms = bob.query("q", json!({"kinds": [4], "limit": 1})).await;
    assert_eq!(dms.len(), 1);
}

#[tokio::test]
async fn test_live_dms_reach_only_participants() {
    let relay = common::TestRelay::start().await;
    let mut alice = relay.authed_client(ALICE_SK).await;
    let mut bob = relay.authed_client(BOB_SK).await;
    let mut anonymous = relay.connect().await;
    let filter = json!({"kinds": [1, 4]});
    bob.query("live", filter.clone()).await;
    anonymous.query("live", filter).await;

    alice.publish(&dm(ALICE_SK, BOB_SK, unix_now())).await;
    assert_eq!(bob.expect_event("live").await["kind"], 4);
    let leaked = anonymous.collect(Duration::from_millis(300)).await;
    assert!(leaked.is_empty(), "got: {leaked:?}");
}

#[tokio::test]
async fn test_dms_open_without_relay_url() {
    let relay = common::TestRelay::start_with_overrides(false, |c| c.relay_url = None).await;
    let mut client = relay.connect().await;
    client.publish(&dm(ALICE_SK, BOB_SK, unix_now())).await;
    assert_eq!(client.query("q", json!({"kinds": [4]})).await.len(), 1);
}
