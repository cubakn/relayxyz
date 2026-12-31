use serde::Serialize;

pub fn event(sub_id: &str, raw_event: &str) -> String {
    format!(r#"["EVENT",{},{raw_event}]"#, json(sub_id))
}

pub fn eose(sub_id: &str) -> String {
    json(("EOSE", sub_id))
}

pub fn closed(sub_id: &str, message: &str) -> String {
    json(("CLOSED", sub_id, message))
}

pub fn ok(event_id: &str, accepted: bool, message: &str) -> String {
    json(("OK", event_id, accepted, message))
}

pub fn auth(challenge: &str) -> String {
    json(("AUTH", challenge))
}

pub fn notice(message: &str) -> String {
    json(("NOTICE", message))
}

fn json(value: impl Serialize) -> String {
    serde_json::to_string(&value).expect("strings and bools always serialize")
}
