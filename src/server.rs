use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::http::handle_request;
use crate::relay::Relay;

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn serve(listener: TcpListener, relay: Arc<Relay>, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    tokio::spawn(serve_connection(stream, peer, relay.clone(), shutdown.clone()));
                }
                Err(e) => eprintln!("accept error: {e}"),
            },
            _ = shutdown.changed() => break,
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    relay: Arc<Relay>,
    mut shutdown: watch::Receiver<bool>,
) {
    let service = service_fn(move |req| {
        let relay = relay.clone();
        async move { Ok::<_, Infallible>(handle_request(req, relay, peer).await) }
    });
    let mut conn = std::pin::pin!(
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
    );

    let result = tokio::select! {
        result = conn.as_mut() => result,
        _ = shutdown.changed() => {
            conn.as_mut().graceful_shutdown();
            conn.await
        }
    };
    if let Err(e) = result
        && !is_routine(&e)
    {
        eprintln!("connection error: {e}");
    }
}

fn is_routine(e: &hyper::Error) -> bool {
    let message = e.to_string();
    e.is_timeout()
        || ["early eof", "connection reset", "broken pipe"]
            .iter()
            .any(|routine| message.contains(routine))
}
