use secp256k1::{Keypair, SECP256K1, SecretKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn keypair_from_hex(secret_hex: &str) -> (String, Keypair) {
    let secret = SecretKey::from_slice(&hex::decode(secret_hex).unwrap()).unwrap();
    let keypair = Keypair::from_secret_key(SECP256K1, &secret);
    let (pubkey, _) = keypair.x_only_public_key();
    (hex::encode(pubkey.serialize()), keypair)
}

pub fn sign_event_at(
    secret_hex: &str,
    kind: u32,
    content: &str,
    tags: Vec<Vec<String>>,
    created_at: u64,
) -> Value {
    let (pubkey, keypair) = keypair_from_hex(secret_hex);
    sign_event_as(&pubkey, &keypair, kind, content, tags, created_at)
}

pub fn sign_event_as(
    pubkey: &str,
    keypair: &Keypair,
    kind: u32,
    content: &str,
    tags: Vec<Vec<String>>,
    created_at: u64,
) -> Value {
    let canonical =
        serde_json::to_string(&(0u8, pubkey, created_at, kind, &tags, content)).unwrap();
    let hash = Sha256::digest(canonical.as_bytes());
    let sig = SECP256K1.sign_schnorr_no_aux_rand(&hash, keypair);

    serde_json::json!({
        "id": hex::encode(hash),
        "pubkey": pubkey,
        "created_at": created_at,
        "kind": kind,
        "tags": tags,
        "content": content,
        "sig": hex::encode(sig.to_byte_array()),
    })
}
