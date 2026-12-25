use std::net::SocketAddr;
use std::str::FromStr;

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
        let bind = std::env::var("RELAY_BIND")
            .unwrap_or_else(|_| "0.0.0.0:7777".into())
            .parse()
            .expect("invalid RELAY_BIND address");
        let db_path = std::env::var("RELAY_DB_PATH").unwrap_or_else(|_| "relay.redb".into());
        let admin_key = std::env::var("RELAY_ADMIN_KEY").ok();
        let require_auth: bool = env_parse("RELAY_REQUIRE_AUTH", false);
        let relay_url = std::env::var("RELAY_URL").ok();
        if require_auth && admin_key.is_none() {
            panic!("RELAY_ADMIN_KEY is required when RELAY_REQUIRE_AUTH=true");
        }
        if require_auth && relay_url.is_none() {
            panic!("RELAY_URL is required when RELAY_REQUIRE_AUTH=true");
        }
        let name = std::env::var("RELAY_NAME").unwrap_or_else(|_| "relayxyz".into());
        let description =
            std::env::var("RELAY_DESCRIPTION").unwrap_or_else(|_| "A private Nostr relay".into());

        let pubkey = std::env::var("RELAY_PUBKEY").unwrap_or_default();
        if !pubkey.is_empty()
            && (pubkey.len() != 64 || !pubkey.chars().all(|c| c.is_ascii_hexdigit()))
        {
            panic!("RELAY_PUBKEY must be a 64-character hex string");
        }
        let contact = std::env::var("RELAY_CONTACT").unwrap_or_default();

        let allowed_kinds: Vec<u32> = std::env::var("RELAY_ALLOWED_KINDS")
            .unwrap_or_else(|_| "0,1,3,4,5,6,7,16,1111,9735,10000,10001,10002".into())
            .split(',')
            .map(|s| {
                s.trim()
                    .parse()
                    .expect("RELAY_ALLOWED_KINDS must be comma-separated u32 values")
            })
            .collect();
        assert!(
            !allowed_kinds.is_empty(),
            "RELAY_ALLOWED_KINDS must not be empty"
        );

        let max_content_graphemes: usize = env_parse("RELAY_MAX_CONTENT_GRAPHEMES", 280);
        let max_subscriptions: usize = env_parse("RELAY_MAX_SUBSCRIPTIONS", 20);
        let max_message_length: usize = env_parse("RELAY_MAX_MESSAGE_LENGTH", 524288);
        let default_query_limit: u32 = env_parse("RELAY_DEFAULT_QUERY_LIMIT", 500);

        let icon_url = std::env::var("RELAY_ICON_URL")
            .unwrap_or_else(|_| "http://localhost:7777/public/logo".into());

        let real_ip_header = std::env::var("RELAY_REAL_IP_HEADER")
            .ok()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty());
        if let Some(h) = &real_ip_header {
            hyper::header::HeaderName::from_bytes(h.as_bytes())
                .expect("RELAY_REAL_IP_HEADER must be a valid HTTP header name");
        }
        let max_connections_per_ip: u32 = env_parse("RELAY_MAX_CONNECTIONS_PER_IP", 20);
        let connections_per_minute: u32 = env_parse("RELAY_CONNECTIONS_PER_MINUTE", 30);
        let messages_per_second: u32 = env_parse("RELAY_MESSAGES_PER_SECOND", 10);
        let event_burst: u32 = env_parse("RELAY_EVENT_BURST", 20);
        let events_per_minute: u32 = env_parse("RELAY_EVENTS_PER_MINUTE", 20);
        let events_per_day: u32 = env_parse("RELAY_EVENTS_PER_DAY", 1000);

        let abuse_strike_limit: u32 = env_parse("RELAY_ABUSE_STRIKE_LIMIT", 10);
        let abuse_strike_window_secs: u64 = env_parse("RELAY_ABUSE_STRIKE_WINDOW_SECS", 60);
        let abuse_suspend_secs: u64 = env_parse("RELAY_ABUSE_SUSPEND_SECS", 300);

        let payments_url = std::env::var("RELAY_PAYMENTS_URL").ok();
        let admission_fee_msats: Option<u64> = std::env::var("RELAY_ADMISSION_FEE_MSATS")
            .ok()
            .map(|s| s.parse().expect("invalid RELAY_ADMISSION_FEE_MSATS"));

        Self {
            bind,
            db_path,
            admin_key,
            require_auth,
            relay_url,
            name,
            description,
            pubkey,
            contact,
            allowed_kinds,
            max_content_graphemes,
            max_subscriptions,
            max_message_length,
            default_query_limit,
            icon_url,
            real_ip_header,
            max_connections_per_ip,
            connections_per_minute,
            messages_per_second,
            event_burst,
            events_per_minute,
            events_per_day,
            abuse_strike_limit,
            abuse_strike_window_secs,
            abuse_suspend_secs,
            payments_url,
            admission_fee_msats,
        }
    }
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
