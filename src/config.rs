use std::net::SocketAddr;
use std::str::FromStr;

use hyper::header::HeaderName;

pub struct Config {
    pub bind: SocketAddr,
    pub db_path: String,
    pub admin_key: Option<String>,
    pub require_auth: bool,
    pub relay_url: Option<String>,
    pub name: String,
    pub description: String,
    pub pubkey: String,
    pub contact: String,
    pub allowed_kinds: Vec<u32>,
    pub max_content_graphemes: usize,
    pub max_subscriptions: usize,
    pub max_message_length: usize,
    pub default_query_limit: u32,
    pub icon_url: String,
    pub real_ip_header: Option<String>,
    pub max_connections_per_ip: u32,
    pub connections_per_minute: u32,
    pub messages_per_second: u32,
    pub event_burst: u32,
    pub events_per_minute: u32,
    pub events_per_day: u32,
    pub abuse_strike_limit: u32,
    pub abuse_strike_window_secs: u64,
    pub abuse_suspend_secs: u64,
    pub payments_url: Option<String>,
    pub admission_fee_msats: Option<u64>,
}

impl Config {
    pub fn from_env() -> Self {
        let config = Self {
            bind: env_parse("RELAY_BIND", SocketAddr::from(([0, 0, 0, 0], 7777))),
            db_path: env_or("RELAY_DB_PATH", "relay.redb"),
            admin_key: env_opt("RELAY_ADMIN_KEY"),
            require_auth: env_parse("RELAY_REQUIRE_AUTH", false),
            relay_url: env_opt("RELAY_URL"),
            name: env_or("RELAY_NAME", "relayxyz"),
            description: env_or("RELAY_DESCRIPTION", "A private Nostr relay"),
            pubkey: env_or("RELAY_PUBKEY", ""),
            contact: env_or("RELAY_CONTACT", ""),
            allowed_kinds: env_or(
                "RELAY_ALLOWED_KINDS",
                "0,1,3,4,5,6,7,16,1111,9735,10000,10001,10002",
            )
            .split(',')
            .map(|kind| {
                kind.trim()
                    .parse()
                    .expect("RELAY_ALLOWED_KINDS must be comma-separated u32 values")
            })
            .collect(),
            max_content_graphemes: env_parse("RELAY_MAX_CONTENT_GRAPHEMES", 280),
            max_subscriptions: env_parse("RELAY_MAX_SUBSCRIPTIONS", 20),
            max_message_length: env_parse("RELAY_MAX_MESSAGE_LENGTH", 524_288),
            default_query_limit: env_parse("RELAY_DEFAULT_QUERY_LIMIT", 500),
            icon_url: env_or("RELAY_ICON_URL", "http://localhost:7777/public/logo"),
            real_ip_header: env_opt("RELAY_REAL_IP_HEADER")
                .map(|header| header.trim().to_ascii_lowercase())
                .filter(|header| !header.is_empty()),
            max_connections_per_ip: env_parse("RELAY_MAX_CONNECTIONS_PER_IP", 20),
            connections_per_minute: env_parse("RELAY_CONNECTIONS_PER_MINUTE", 30),
            messages_per_second: env_parse("RELAY_MESSAGES_PER_SECOND", 10),
            event_burst: env_parse("RELAY_EVENT_BURST", 20),
            events_per_minute: env_parse("RELAY_EVENTS_PER_MINUTE", 20),
            events_per_day: env_parse("RELAY_EVENTS_PER_DAY", 1000),
            abuse_strike_limit: env_parse("RELAY_ABUSE_STRIKE_LIMIT", 10),
            abuse_strike_window_secs: env_parse("RELAY_ABUSE_STRIKE_WINDOW_SECS", 60),
            abuse_suspend_secs: env_parse("RELAY_ABUSE_SUSPEND_SECS", 300),
            payments_url: env_opt("RELAY_PAYMENTS_URL"),
            admission_fee_msats: env_opt("RELAY_ADMISSION_FEE_MSATS")
                .map(|fee| fee.parse().expect("invalid RELAY_ADMISSION_FEE_MSATS")),
        };
        config.check();
        config
    }

    fn check(&self) {
        if self.require_auth {
            assert!(
                self.admin_key.is_some(),
                "RELAY_ADMIN_KEY is required when RELAY_REQUIRE_AUTH=true"
            );
            assert!(
                self.relay_url.is_some(),
                "RELAY_URL is required when RELAY_REQUIRE_AUTH=true"
            );
        }
        let is_hex_key = |key: &str| key.len() == 64 && hex::decode(key).is_ok();
        assert!(
            self.pubkey.is_empty() || is_hex_key(&self.pubkey),
            "RELAY_PUBKEY must be a 64-character hex string"
        );
        if let Some(header) = &self.real_ip_header {
            HeaderName::from_bytes(header.as_bytes())
                .expect("RELAY_REAL_IP_HEADER must be a valid HTTP header name");
        }
    }
}

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

fn env_parse<T: FromStr>(name: &str, default: T) -> T {
    match std::env::var(name) {
        Ok(v) => v
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("invalid {name}: {v:?}")),
        Err(_) => default,
    }
}
