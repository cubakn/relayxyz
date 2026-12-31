use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;

use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt, poll};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use tokio::sync::broadcast::error::RecvError;
use tokio_tungstenite::WebSocketStream;
use tungstenite::Message;
use tungstenite::error::{Error as WsError, ProtocolError};

use crate::db::WriteOutcome;
use crate::event::SerializedEvent;
use crate::limiter::{Bucket, StrikeWindow};
use crate::message::{self, Action};
use crate::relay::Relay;
use crate::reply;
use crate::subscription::Subscription;

const MAX_BATCH: usize = 64;

type Socket = WebSocketStream<TokioIo<Upgraded>>;
type Sink = SplitSink<Socket, Message>;

pub struct ConnectionState {
    pub ip: IpAddr,
    pub message_bucket: Bucket,
    pub challenge: String,
    pub authed_pubkeys: HashSet<String>,
    pub subscriptions: HashMap<String, Subscription>,
    pub strikes: StrikeWindow,
}

impl ConnectionState {
    fn new(ip: IpAddr, relay: &Relay) -> Self {
        let now = Instant::now();
        Self {
            ip,
            message_bucket: Bucket::full(&relay.message_rate, now),
            challenge: hex::encode(rand::random::<[u8; 32]>()),
            authed_pubkeys: HashSet::new(),
            subscriptions: HashMap::new(),
            strikes: StrikeWindow::new(now),
        }
    }
}

enum Flow {
    Continue,
    PeerClosed,
    Disconnect,
}

pub async fn run(socket: Socket, relay: &Relay, ip: IpAddr) -> Result<(), WsError> {
    let (mut sink, mut stream) = socket.split();
    let mut broadcast_rx = relay.broadcast_tx.subscribe();
    let mut state = ConnectionState::new(ip, relay);

    if relay.config.require_auth {
        sink.send(text(reply::auth(&state.challenge))).await?;
    }

    loop {
        tokio::select! {
            frame = stream.next() => {
                let mut writes = Vec::new();
                let mut flow = handle_frame(frame, relay, &mut state, &mut sink, &mut writes).await?;

                // Pipelined events that have already arrived share one database transaction.
                for _ in 0..MAX_BATCH {
                    if writes.is_empty() || !matches!(flow, Flow::Continue) {
                        break;
                    }
                    let Poll::Ready(frame) = poll!(stream.next()) else {
                        break;
                    };
                    flow = handle_frame(frame, relay, &mut state, &mut sink, &mut writes).await?;
                }

                store_and_broadcast(writes, relay, &mut sink).await?;
                match flow {
                    Flow::Continue => sink.flush().await?,
                    Flow::PeerClosed => {
                        let _ = sink.flush().await;
                        return Ok(());
                    }
                    Flow::Disconnect => return sink.send(Message::Close(None)).await,
                }
            }
            event = broadcast_rx.recv() => match event {
                Ok(event) => send_to_subscribers(&event, relay, &state, &mut sink).await?,
                Err(RecvError::Lagged(n)) => eprintln!("broadcast lagged, skipped {n} events"),
                Err(RecvError::Closed) => return Ok(()),
            },
        }
    }
}

async fn handle_frame(
    frame: Option<Result<Message, WsError>>,
    relay: &Relay,
    state: &mut ConnectionState,
    sink: &mut Sink,
    writes: &mut Vec<Arc<SerializedEvent>>,
) -> Result<Flow, WsError> {
    match frame {
        Some(Ok(Message::Text(message))) => match message::handle(&message, relay, state) {
            Action::Reply(replies) => {
                for reply in replies {
                    sink.feed(text(reply)).await?;
                }
            }
            Action::Write(event) => writes.push(event),
            Action::Disconnect(reply) => {
                sink.feed(text(reply)).await?;
                return Ok(Flow::Disconnect);
            }
        },
        Some(Ok(Message::Ping(data))) => sink.feed(Message::Pong(data)).await?,
        Some(Ok(Message::Close(_))) | None => return Ok(Flow::PeerClosed),
        Some(Ok(_)) => {}
        Some(Err(e)) => {
            if !is_normal_close(&e) {
                eprintln!("ws recv error: {e}");
            }
            return Ok(Flow::PeerClosed);
        }
    }
    Ok(Flow::Continue)
}

async fn store_and_broadcast(
    events: Vec<Arc<SerializedEvent>>,
    relay: &Relay,
    sink: &mut Sink,
) -> Result<(), WsError> {
    if events.is_empty() {
        return Ok(());
    }
    let results = relay.writer.submit(events.clone()).await;
    let mut replies = Vec::with_capacity(events.len());
    for (serialized, result) in events.into_iter().zip(results) {
        let id = serialized.event.id.clone();
        replies.push(match result {
            Ok(WriteOutcome::Stored) => {
                eprintln!("event stored kind={} id={id}", serialized.event.kind);
                let _ = relay.broadcast_tx.send(serialized);
                reply::ok(&id, true, "")
            }
            Ok(WriteOutcome::Duplicate) => reply::ok(&id, true, "duplicate:"),
            Ok(WriteOutcome::Deleted) => reply::ok(&id, false, "deleted: user requested deletion"),
            Err(e) => reply::ok(&id, false, &format!("error: {e}")),
        });
    }
    for reply in replies {
        sink.feed(text(reply)).await?;
    }
    Ok(())
}

async fn send_to_subscribers(
    serialized: &SerializedEvent,
    relay: &Relay,
    state: &ConnectionState,
    sink: &mut Sink,
) -> Result<(), WsError> {
    let event = &serialized.event;
    if !relay.read_access(&state.authed_pubkeys).can_read(event) {
        return Ok(());
    }
    for (sub_id, subscription) in &state.subscriptions {
        if subscription.matches(event) {
            sink.feed(text(reply::event(sub_id, &serialized.raw)))
                .await?;
        }
    }
    sink.flush().await
}

fn text(reply: String) -> Message {
    Message::Text(reply.into())
}

fn is_normal_close(e: &WsError) -> bool {
    matches!(
        e,
        WsError::ConnectionClosed | WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake)
    )
}
