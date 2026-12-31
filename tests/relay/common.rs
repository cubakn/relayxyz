use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tungstenite::Message;

use relayxyz::config::Config;
use relayxyz::db::Db;
use relayxyz::event::unix_now;
use relayxyz::relay::Relay;
use relayxyz::server;

pub use crate::signing::{keypair_from_hex, sign_event_at};

pub const TEST_RELAY_URL: &str = "ws://test.relay/";

pub struct TestRelay {
    pub addr: SocketAddr,
    pub admin_key: String,
    require_auth: bool,
    _db_file: NamedTempFile,
    _shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl TestRelay {
    pub async fn start_open() -> Self {
        Self::start_with_auth(false).await
    }

    pub async fn start() -> Self {
        Self::start_with_auth(true).await
    }

    pub async fn start_with_overrides(
        require_auth: bool,
        configure: impl FnOnce(&mut Config),
    ) -> Self {
        let db_file = NamedTempFile::new().expect("failed to create temp db file");
        let db_path = db_file.path().to_str().unwrap().to_string();
        let admin_key = "test-admin-key".to_string();

        let mut config = Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            db_path,
            admin_key: Some(admin_key.clone()),
            require_auth,
            relay_url: Some(TEST_RELAY_URL.to_string()),
            name: "test-relay".into(),
            description: "test relay".into(),
            pubkey: String::new(),
            contact: String::new(),
            allowed_kinds: vec![0, 1, 3, 4, 5, 6, 7, 16, 1111, 9735, 10000, 10001, 10002],
            max_content_graphemes: 180,
            max_subscriptions: 20,
            max_message_length: 524288,
            default_query_limit: 500,
            icon_url: "http://localhost:7777/public/logo".into(),
            real_ip_header: None,
            max_connections_per_ip: 0,
            connections_per_minute: 0,
            messages_per_second: 0,
            event_burst: 0,
            events_per_minute: 0,
            events_per_day: 0,
            abuse_strike_limit: 10,
            abuse_strike_window_secs: 60,
            abuse_suspend_secs: 300,
            payments_url: None,
            admission_fee_msats: None,
        };
        configure(&mut config);

        let db = Db::open(config.db_path.as_str()).expect("failed to open db");
        let relay = Arc::new(Relay::new(config, db));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind");
        let addr = listener.local_addr().unwrap();

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        tokio::spawn(server::serve(listener, relay, shutdown_rx));

        Self {
            addr,
            admin_key,
            require_auth,
            _db_file: db_file,
            _shutdown_tx: shutdown_tx,
        }
    }

    async fn start_with_auth(require_auth: bool) -> Self {
        Self::start_with_overrides(require_auth, |_| {}).await
    }

    pub async fn connect(&self) -> TestClient {
        self.connect_with_headers(&[]).await
    }

    /// Extra headers let tests fake a client IP through `real_ip_header`.
    pub async fn connect_with_headers(&self, headers: &[(&str, &str)]) -> TestClient {
        match self.try_connect_with_headers(headers).await {
            Ok(client) => client,
            Err(status) => panic!("ws connect failed with HTTP {status}"),
        }
    }

    /// Returns the HTTP status if the upgrade is refused.
    pub async fn try_connect_with_headers(
        &self,
        headers: &[(&str, &str)],
    ) -> Result<TestClient, u16> {
        use tungstenite::client::IntoClientRequest;
        use tungstenite::http::{HeaderName, HeaderValue};

        let mut request = format!("ws://{}/", self.addr)
            .into_client_request()
            .unwrap();
        for (name, value) in headers {
            request.headers_mut().append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        let ws = match tokio_tungstenite::connect_async(request).await {
            Ok((ws, _)) => ws,
            Err(tungstenite::Error::Http(response)) => return Err(response.status().as_u16()),
            Err(e) => panic!("ws connect failed: {e}"),
        };
        let (sink, mut stream) = ws.split();

        let challenge = if self.require_auth {
            match tokio::time::timeout(Duration::from_millis(500), stream.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => {
                    let val: Value = serde_json::from_str(&text).expect("AUTH parse failed");
                    assert_eq!(val[0], "AUTH", "first message should be AUTH challenge");
                    val[1].as_str().unwrap().to_string()
                }
                other => panic!("expected AUTH challenge, got: {other:?}"),
            }
        } else {
            String::new()
        };

        Ok(TestClient {
            sink,
            stream,
            challenge,
        })
    }

    pub async fn authed_client(&self, secret_hex: &str) -> TestClient {
        let (pubkey, _) = keypair_from_hex(secret_hex);
        self.admin_add(&pubkey).await;
        let mut client = self.connect().await;
        let replies = client.authenticate(secret_hex).await;
        assert_eq!(replies[0][2], true, "auth should succeed");
        client
    }

    pub async fn admin_add(&self, pubkey: &str) -> u16 {
        self.admin_request("POST", &self.admin_key, pubkey).await
    }

    pub async fn admin_request(&self, method: &str, key: &str, pubkey: &str) -> u16 {
        let body = pubkey_body(pubkey);
        http_request(self.addr, method, "/admin/pubkey", Some(key), &body)
            .await
            .0
    }

    pub async fn admin_request_no_auth(&self) -> u16 {
        let body = pubkey_body(&"0".repeat(64));
        http_request(self.addr, "POST", "/admin/pubkey", None, &body)
            .await
            .0
    }

    pub async fn admin_snapshot(&self) -> (u16, String) {
        self.admin_snapshot_with_key(&self.admin_key).await
    }

    pub async fn admin_snapshot_with_key(&self, key: &str) -> (u16, String) {
        http_request(self.addr, "GET", "/admin/snapshot", Some(key), "").await
    }
}

type WsSink = SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, Message>;
type WsStream = SplitStream<WebSocketStream<MaybeTlsStream<TcpStream>>>;

pub struct OkReply {
    pub id: String,
    pub accepted: bool,
    pub message: String,
}

pub struct TestClient {
    sink: WsSink,
    stream: WsStream,
    pub challenge: String,
}

impl TestClient {
    pub async fn authenticate(&mut self, secret_hex: &str) -> Vec<Value> {
        let auth_event = sign_auth_event(secret_hex, &self.challenge, TEST_RELAY_URL);
        let msg = serde_json::to_string(&("AUTH", &auth_event)).unwrap();
        self.send(&msg).await
    }

    /// Publish event, assert accepted, return event id.
    pub async fn publish(&mut self, event: &Value) -> String {
        let ok = self.publish_ok(event).await;
        assert!(ok.accepted, "event should be accepted: {}", ok.message);
        ok.id
    }

    /// Publish event, return the OK reply for inspection.
    pub async fn publish_ok(&mut self, event: &Value) -> OkReply {
        let msg = serde_json::to_string(&("EVENT", event)).unwrap();
        self.sink.send(Message::Text(msg.into())).await.unwrap();
        let replies = self
            .recv_until(|v| v[0] == "OK", Duration::from_secs(2))
            .await;
        let ok = replies
            .iter()
            .find(|r| r[0] == "OK")
            .expect("should get OK reply");
        OkReply {
            id: ok[1].as_str().unwrap().to_string(),
            accepted: ok[2].as_bool().unwrap(),
            message: ok[3].as_str().unwrap_or("").to_string(),
        }
    }

    /// Query with filter, return just the event objects (no envelope).
    pub async fn query(&mut self, sub_id: &str, filter: Value) -> Vec<Value> {
        let req = serde_json::to_string(&("REQ", sub_id, filter)).unwrap();
        self.sink.send(Message::Text(req.into())).await.unwrap();
        let replies = self
            .recv_until(|v| v[0] == "EOSE" && v[1] == sub_id, Duration::from_secs(2))
            .await;
        assert!(
            replies.iter().any(|r| r[0] == "EOSE" && r[1] == sub_id),
            "should get EOSE for {sub_id}, got: {replies:?}"
        );
        replies
            .into_iter()
            .filter(|r| r[0] == "EVENT" && r[1] == sub_id)
            .map(|r| r[2].clone())
            .collect()
    }

    /// Wait for a broadcast EVENT on the given subscription.
    pub async fn expect_event(&mut self, sub_id: &str) -> Value {
        let replies = self
            .recv_until(
                |v| v[0] == "EVENT" && v[1] == sub_id,
                Duration::from_secs(2),
            )
            .await;
        let event_msg = replies
            .iter()
            .find(|r| r[0] == "EVENT" && r[1] == sub_id)
            .expect("should receive broadcast EVENT");
        event_msg[2].clone()
    }

    /// Collects messages until `predicate` matches or the timeout passes.
    pub async fn recv_until(
        &mut self,
        predicate: impl Fn(&Value) -> bool,
        timeout: Duration,
    ) -> Vec<Value> {
        self.collect_while(timeout, |reply| !predicate(reply))
            .await
            .0
    }

    /// Returns the messages received and whether the server closed the connection.
    pub async fn collect_until_closed(&mut self, timeout: Duration) -> (Vec<Value>, bool) {
        self.collect_while(timeout, |_| true).await
    }

    async fn collect_while(
        &mut self,
        timeout: Duration,
        keep_going: impl Fn(&Value) -> bool,
    ) -> (Vec<Value>, bool) {
        let mut replies = Vec::new();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match tokio::time::timeout_at(deadline, self.stream.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => {
                    replies.push(serde_json::from_str(&text).unwrap());
                    if !keep_going(replies.last().unwrap()) {
                        return (replies, false);
                    }
                }
                Ok(Some(Ok(Message::Close(_))) | Some(Err(_)) | None) => return (replies, true),
                Ok(Some(Ok(_))) => {}
                Err(_) => return (replies, false),
            }
        }
    }

    pub async fn send_raw(&mut self, msg: &str) {
        self.sink.send(Message::Text(msg.into())).await.unwrap();
    }

    pub async fn close(mut self) {
        let _ = self.sink.send(Message::Close(None)).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(Ok(_)) = self.stream.next().await {}
        })
        .await;
    }

    /// Send raw message, collect replies.
    pub async fn send(&mut self, msg: &str) -> Vec<Value> {
        self.sink.send(Message::Text(msg.into())).await.unwrap();
        self.collect(Duration::from_millis(300)).await
    }

    /// Collect pending messages from the stream.
    pub async fn collect(&mut self, timeout: Duration) -> Vec<Value> {
        let mut replies = Vec::new();
        loop {
            match tokio::time::timeout(timeout, self.stream.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => {
                    if let Ok(val) = serde_json::from_str::<Value>(&text) {
                        replies.push(val);
                    }
                }
                Ok(Some(Ok(_))) => continue,
                _ => break,
            }
        }
        replies
    }
}

pub fn sign_event(secret_hex: &str, kind: u32, content: &str, tags: Vec<Vec<String>>) -> Value {
    sign_event_at(secret_hex, kind, content, tags, unix_now())
}

pub fn sign_auth_event(secret_hex: &str, challenge: &str, relay_url: &str) -> Value {
    sign_event(
        secret_hex,
        22242,
        "",
        vec![
            vec!["relay".to_string(), relay_url.to_string()],
            vec!["challenge".to_string(), challenge.to_string()],
        ],
    )
}

fn pubkey_body(pubkey: &str) -> String {
    serde_json::json!({ "pubkey": pubkey }).to_string()
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    key: Option<&str>,
    body: &str,
) -> (u16, String) {
    let auth = key.map_or(String::new(), |key| {
        format!("Authorization: Bearer {key}\r\n")
    });
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();

    let status = response.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = response.split_once("\r\n\r\n").unwrap().1;
    (status, body.to_string())
}
