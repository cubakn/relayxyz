use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{
    ACCEPT, ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_TYPE,
    HeaderName, HeaderValue, RETRY_AFTER, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, UPGRADE,
};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio_tungstenite::WebSocketStream;
use tungstenite::handshake::derive_accept_key;
use tungstenite::protocol::{Role, WebSocketConfig};

use crate::admin::{self, AdminError};
use crate::client_ip::{client_ip, rate_limit_ip};
use crate::connection;
use crate::message::retry_secs;
use crate::relay::{ConnReject, Relay};

const TEXT: &str = "text/plain; charset=utf-8";
const ONE_DAY: &str = "public, max-age=86400";
const FOREVER: &str = "public, max-age=31536000, immutable";
const MAX_ADMIN_BODY_BYTES: usize = 128;

type HttpResponse = Response<Full<Bytes>>;

pub async fn handle_request(
    req: Request<Incoming>,
    relay: Arc<Relay>,
    peer: SocketAddr,
) -> HttpResponse {
    match (req.method().as_str(), req.uri().path()) {
        ("GET", "/") => handle_root(req, relay, peer),
        ("GET", "/public/logo") => serve_file("public/logo.png", "image/png", ONE_DAY).await,
        ("GET", "/public/font") => {
            serve_file("public/GeistMono-Regular.ttf", "font/ttf", FOREVER).await
        }
        ("GET", "/public/og") => {
            let image = response(StatusCode::OK, "image/png", relay.og_image.clone());
            with_header(image, CACHE_CONTROL, ONE_DAY)
        }
        ("POST" | "DELETE", "/admin/pubkey") | ("GET", "/admin/snapshot") => {
            handle_admin(req, &relay).await
        }
        _ => not_found(),
    }
}

fn handle_root(req: Request<Incoming>, relay: Arc<Relay>, peer: SocketAddr) -> HttpResponse {
    let headers = req.headers();
    if header_str(headers, ACCEPT).is_some_and(|v| v.contains("application/nostr+json")) {
        let doc = response(
            StatusCode::OK,
            "application/nostr+json",
            relay.nip11.clone(),
        );
        return with_header(doc, ACCESS_CONTROL_ALLOW_ORIGIN, "*");
    }
    if header_str(headers, UPGRADE).is_some_and(|v| v.eq_ignore_ascii_case("websocket")) {
        let ip = client_ip(headers, peer, relay.config.real_ip_header.as_deref());
        return upgrade(req, relay, rate_limit_ip(ip));
    }
    response(
        StatusCode::OK,
        "text/html; charset=utf-8",
        relay.homepage.clone(),
    )
}

fn upgrade(mut req: Request<Incoming>, relay: Arc<Relay>, ip: IpAddr) -> HttpResponse {
    let slot = match relay.admit_connection(ip) {
        Ok(slot) => slot,
        Err(reject) => {
            relay.rejections.connections.fetch_add(1, Ordering::Relaxed);
            return connection_rejected(reject);
        }
    };
    let Some(key) = req.headers().get(SEC_WEBSOCKET_KEY) else {
        return response(StatusCode::BAD_REQUEST, TEXT, "websocket upgrade failed");
    };
    let accept = derive_accept_key(key.as_bytes());

    let upgraded = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let _slot = slot;
        let io = match upgraded.await {
            Ok(io) => TokioIo::new(io),
            Err(e) => return eprintln!("ws upgrade error: {e}"),
        };
        let mut config = WebSocketConfig::default();
        config.max_message_size = Some(relay.config.max_message_length);
        config.max_frame_size = Some(relay.config.max_message_length);
        let socket = WebSocketStream::from_raw_socket(io, Role::Server, Some(config)).await;

        eprintln!("ws connected (active: {})", relay.connect());
        if let Err(e) = connection::run(socket, &relay, ip).await {
            eprintln!("ws error: {e}");
        }
        eprintln!("ws disconnected (active: {})", relay.disconnect());
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_ACCEPT, accept)
        .body(Full::default())
        .expect("static headers and a base64 key are valid")
}

fn connection_rejected(reject: ConnReject) -> HttpResponse {
    let reject_with = |message: String| response(StatusCode::TOO_MANY_REQUESTS, TEXT, message);
    match reject {
        ConnReject::TooManyConnections => reject_with("rate-limited: too many connections".into()),
        ConnReject::TooFast(wait) => {
            let secs = retry_secs(wait);
            let mut res = reject_with(format!(
                "rate-limited: connecting too fast, retry in {secs}s"
            ));
            res.headers_mut().insert(RETRY_AFTER, secs.into());
            res
        }
    }
}

async fn handle_admin(req: Request<Incoming>, relay: &Relay) -> HttpResponse {
    let Some(admin_key) = &relay.config.admin_key else {
        return not_found();
    };
    let route = format!("{} {}", req.method(), req.uri().path());

    let result = if admin::is_authorized(header_str(req.headers(), AUTHORIZATION), admin_key) {
        run_admin_request(req, relay).await
    } else {
        Err(AdminError::new(StatusCode::UNAUTHORIZED, "unauthorized"))
    };
    let (status, body) = match result {
        Ok(body) => (StatusCode::OK, body),
        Err(e) => (e.status, serde_json::json!({ "error": e.message })),
    };
    eprintln!("{route} -> {}", status.as_u16());
    response(status, "application/json", body.to_string())
}

async fn run_admin_request(
    req: Request<Incoming>,
    relay: &Relay,
) -> Result<serde_json::Value, AdminError> {
    let method = req.method().clone();
    if method == Method::GET {
        return admin::snapshot(relay);
    }
    let body = Limited::new(req.into_body(), MAX_ADMIN_BODY_BYTES)
        .collect()
        .await
        .map_err(|_| AdminError::new(StatusCode::BAD_REQUEST, "bad body"))?
        .to_bytes();
    if method == Method::POST {
        admin::add_pubkey(relay, &body)
    } else {
        admin::remove_pubkey(relay, &body)
    }
}

async fn serve_file(
    path: &str,
    content_type: &'static str,
    cache_control: &'static str,
) -> HttpResponse {
    match tokio::fs::read(path).await {
        Ok(bytes) => with_header(
            response(StatusCode::OK, content_type, bytes),
            CACHE_CONTROL,
            cache_control,
        ),
        Err(_) => not_found(),
    }
}

fn not_found() -> HttpResponse {
    response(StatusCode::NOT_FOUND, TEXT, "not found")
}

fn response(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> HttpResponse {
    let mut res = Response::new(Full::new(body.into()));
    *res.status_mut() = status;
    with_header(res, CONTENT_TYPE, content_type)
}

fn with_header(mut res: HttpResponse, name: HeaderName, value: &'static str) -> HttpResponse {
    res.headers_mut()
        .insert(name, HeaderValue::from_static(value));
    res
}

fn header_str(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    headers.get(name)?.to_str().ok()
}
