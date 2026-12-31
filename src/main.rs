use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;

use relayxyz::config::Config;
use relayxyz::db::Db;
use relayxyz::relay::Relay;
use relayxyz::server;

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();
    let config = Config::from_env();
    let bind = config.bind;
    startup_warnings(&config);

    let db = Db::open(&config.db_path).expect("failed to open database");
    let relay = Arc::new(Relay::new(config, db));

    let listener = TcpListener::bind(bind).await.expect("failed to bind");
    eprintln!("listening on {bind}");

    tokio::spawn(log_rate_limit_summary(relay.clone()));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        eprintln!("shutting down...");
        let _ = shutdown_tx.send(true);
    });

    server::serve(listener, relay, shutdown_rx).await;
    eprintln!("stopped accepting connections");
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).expect("failed to listen for SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.ok();
}

fn startup_warnings(config: &Config) {
    let loopback = config.bind.ip().is_loopback();
    match &config.real_ip_header {
        Some(header) if !loopback => eprintln!(
            "warning: RELAY_REAL_IP_HEADER={header} is set but RELAY_BIND={} is reachable \
             directly, so clients can fake their IP. Bind to 127.0.0.1 behind the proxy",
            config.bind
        ),
        None if loopback => eprintln!(
            "warning: RELAY_REAL_IP_HEADER is unset. Behind a reverse proxy, every client \
             will share the proxy's IP and its per-IP limits"
        ),
        _ => {}
    }
}

async fn log_rate_limit_summary(relay: Arc<Relay>) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.tick().await;
    let mut last = relay.rejections.counts();
    loop {
        interval.tick().await;
        let now = relay.rejections.counts();
        if now != last {
            let by = if relay.config.require_auth {
                "pubkey"
            } else {
                "ip"
            };
            eprintln!(
                "rate-limit (60s): events={} (by {by}), messages={}, connections={}",
                now.events - last.events,
                now.messages - last.messages,
                now.connections - last.connections,
            );
        }
        last = now;
    }
}
