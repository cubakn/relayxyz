use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use bech32::Bech32;
use bech32::primitives::decode::CheckedHrpstring;
use secp256k1::{SECP256K1, XOnlyPublicKey, schnorr::Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_segmentation::UnicodeSegmentation;

pub const KIND_DELETION: u32 = 5;
pub const KIND_AUTH: u32 = 22242;

pub const MAX_FUTURE_SECONDS: u64 = 600;
const MAX_NOTE_CONTENT_BYTES: usize = 8192;
const MAX_DM_CONTENT_BYTES: usize = 6144;
const MAX_TAG_VALUE_BYTES: usize = 1024;
const NOSTR_LINK_PREFIXES: [&str; 5] = ["npub", "note", "nprofile", "nevent", "naddr"];

#[derive(Debug)]
pub enum EventError {
    Invalid(String),
    Rejected(String),
}

impl fmt::Display for EventError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) => write!(f, "invalid event: {msg}"),
            Self::Rejected(msg) => write!(f, "rejected: {msg}"),
        }
    }
}

impl std::error::Error for EventError {}

fn invalid<T>(msg: impl Into<String>) -> Result<T, EventError> {
    Err(EventError::Invalid(msg.into()))
}

fn rejected<T>(msg: impl Into<String>) -> Result<T, EventError> {
    Err(EventError::Rejected(msg.into()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

pub struct SerializedEvent {
    pub event: Event,
    pub raw: String,
}

impl SerializedEvent {
    /// Serializes from the parsed event, so unsigned extra fields a client sent are dropped.
    pub fn new(event: Event) -> Result<Self, serde_json::Error> {
        let raw = serde_json::to_string(&event)?;
        Ok(Self { event, raw })
    }
}

impl Event {
    /// Policy checks only. The id and signature are checked by `verify_identity`.
    pub fn validate(
        &self,
        allowed_kinds: &[u32],
        max_content_graphemes: usize,
    ) -> Result<(), EventError> {
        let ephemeral = is_ephemeral(self.kind);

        if self.kind > 65535 {
            return rejected(format!("kind {} out of range (0-65535)", self.kind));
        }
        if !ephemeral && !allowed_kinds.contains(&self.kind) {
            return rejected(format!("kind {} not accepted", self.kind));
        }
        if self.created_at > unix_now() + MAX_FUTURE_SECONDS {
            return rejected("created_at too far in the future");
        }
        if !ephemeral && self.has_tag("expiration") {
            return rejected("expiration tags (NIP-40) are not supported");
        }
        if self
            .tags
            .iter()
            .any(|t| is_indexable_tag(t) && t[1].len() > MAX_TAG_VALUE_BYTES)
        {
            return rejected(format!("tag value exceeds {MAX_TAG_VALUE_BYTES} bytes"));
        }
        self.validate_content(max_content_graphemes)
    }

    fn validate_content(&self, max_graphemes: usize) -> Result<(), EventError> {
        match self.kind {
            1 => check_note_length(&self.content, max_graphemes, "content"),
            4 if self.content.len() > MAX_DM_CONTENT_BYTES => rejected(format!(
                "kind 4 content exceeds {MAX_DM_CONTENT_BYTES} bytes"
            )),
            6 | 16 if !self.content.is_empty() => {
                let Ok(reposted) = serde_json::from_str::<Event>(&self.content) else {
                    return rejected("repost content must be empty or valid event JSON");
                };
                check_note_length(&reposted.content, max_graphemes, "reposted event content")
            }
            _ => Ok(()),
        }
    }

    pub fn verify_identity(&self) -> Result<(), EventError> {
        if !is_lower_hex(&self.id, 64)
            || !is_lower_hex(&self.pubkey, 64)
            || !is_lower_hex(&self.sig, 128)
        {
            return invalid("id, pubkey and sig must be full-length lowercase hex");
        }

        let canonical = serde_json::to_string(&(
            0u8,
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        ))
        .map_err(|e| EventError::Invalid(e.to_string()))?;
        let hash = Sha256::digest(canonical.as_bytes());
        if hex::encode(hash) != self.id {
            return invalid("id mismatch");
        }

        let pubkey = XOnlyPublicKey::from_str(&self.pubkey)
            .map_err(|e| EventError::Invalid(format!("bad pubkey: {e}")))?;
        let sig = Signature::from_str(&self.sig)
            .map_err(|e| EventError::Invalid(format!("bad sig: {e}")))?;
        SECP256K1
            .verify_schnorr(&sig, &hash, &pubkey)
            .or_else(|_| invalid("signature verification failed"))
    }

    pub fn has_tag(&self, name: &str) -> bool {
        self.tags
            .iter()
            .any(|t| t.first().is_some_and(|n| n == name))
    }

    pub fn tag_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.tags
            .iter()
            .filter(move |t| t.len() >= 2 && t[0] == name)
            .map(|t| t[1].as_str())
    }

    pub fn is_protected(&self) -> bool {
        self.tags.iter().any(|t| t.len() == 1 && t[0] == "-")
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_indexable_tag(tag: &[String]) -> bool {
    tag.len() >= 2 && is_indexable_name(&tag[0])
}

pub fn is_indexable_name(name: &str) -> bool {
    matches!(name.as_bytes(), [b] if b.is_ascii_alphabetic())
}

pub fn is_replaceable(kind: u32) -> bool {
    matches!(kind, 0 | 3 | 10000..=19999)
}

pub fn is_ephemeral(kind: u32) -> bool {
    matches!(kind, 20000..=29999)
}

fn check_note_length(content: &str, max_graphemes: usize, label: &str) -> Result<(), EventError> {
    if content.len() > MAX_NOTE_CONTENT_BYTES {
        return rejected(format!("{label} exceeds {MAX_NOTE_CONTENT_BYTES} bytes"));
    }
    if strip_nostr_links(content).graphemes(true).count() > max_graphemes {
        return rejected(format!("{label} exceeds {max_graphemes} grapheme clusters"));
    }
    Ok(())
}

fn strip_nostr_links(content: &str) -> String {
    let mut parts = content.split("nostr:");
    let mut result = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let end = part
            .find(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit())
            .unwrap_or(part.len());
        let (link, rest) = part.split_at(end);
        if !is_nostr_entity(link) {
            result.push_str("nostr:");
            result.push_str(link);
        }
        result.push_str(rest);
    }
    result
}

fn is_nostr_entity(link: &str) -> bool {
    CheckedHrpstring::new::<Bech32>(link)
        .is_ok_and(|entity| NOSTR_LINK_PREFIXES.contains(&entity.hrp().as_str()))
}
