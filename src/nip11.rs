use crate::config::Config;
use crate::event::MAX_FUTURE_SECONDS;
use crate::message::MAX_SUB_ID_CHARS;

pub const SUPPORTED_NIPS: [(u32, &str); 12] = [
    (1, "protocol"),
    (2, "follows"),
    (4, "DMs"),
    (9, "delete"),
    (11, "info"),
    (18, "repost"),
    (22, "comment"),
    (25, "react"),
    (42, "auth"),
    (51, "lists"),
    (65, "relays"),
    (70, "protect"),
];

pub fn nip11_json(config: &Config) -> String {
    let mut doc = serde_json::json!({
        "name": config.name,
        "description": config.description,
        "icon": config.icon_url,
        "pubkey": config.pubkey,
        "contact": config.contact,
        "supported_nips": SUPPORTED_NIPS.map(|(number, _)| number),
        "software": "git+https://github.com/cubakn/relayxyz.git",
        "version": env!("CARGO_PKG_VERSION"),
        "limitation": {
            "max_message_length": config.max_message_length,
            "max_subscriptions": config.max_subscriptions,
            "max_subid_length": MAX_SUB_ID_CHARS,
            "max_limit": config.default_query_limit,
            "default_limit": config.default_query_limit,
            "auth_required": config.require_auth,
            "payment_required": config.require_auth,
            "restricted_writes": config.require_auth,
            "created_at_upper_limit": MAX_FUTURE_SECONDS
        }
    });
    if let Some(url) = &config.payments_url {
        doc["payments_url"] = serde_json::json!(url);
    }
    if let Some(msats) = config.admission_fee_msats {
        doc["fees"] = serde_json::json!({
            "admission": [{ "amount": msats, "unit": "msats" }]
        });
    }
    doc.to_string()
}
