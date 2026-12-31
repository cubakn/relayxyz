use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

use crate::access::ReadAccess;
use crate::config::Config;
use crate::db::Db;
use crate::event::SerializedEvent;
use crate::limiter::{KeyedLimiter, Rate, StrikeWindow};
use crate::writer::BatchWriter;

/// Who a write counts against. Keys are free to create, so with auth off it's the IP.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum SenderKey {
    Pubkey(String),
    Ip(IpAddr),
}

struct AbuseRecord {
    strikes: StrikeWindow,
    suspended_until: Option<Instant>,
}

const ABUSE_PRUNE_THRESHOLD: usize = 1000;

struct AbuseRecords {
    map: HashMap<SenderKey, AbuseRecord>,
    prune_at: usize,
}

#[derive(Serialize)]
pub struct AbuseSnapshot {
    pub key_type: &'static str,
    pub id: String,
    pub violations: u32,
    pub suspended: bool,
    pub suspend_remaining_secs: u64,
}

#[derive(Default)]
pub struct Rejections {
    pub connections: AtomicU64,
    pub messages: AtomicU64,
    pub events: AtomicU64,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct RejectionCounts {
    pub connections: u64,
    pub messages: u64,
    pub events: u64,
}

impl Rejections {
    pub fn counts(&self) -> RejectionCounts {
        RejectionCounts {
            connections: self.connections.load(Ordering::Relaxed),
            messages: self.messages.load(Ordering::Relaxed),
            events: self.events.load(Ordering::Relaxed),
        }
    }
}

pub enum ConnReject {
    TooManyConnections,
    TooFast(Duration),
}

/// One of an IP's concurrent connection slots. Dropping it frees the slot.
pub struct ConnSlot {
    counts: Arc<Mutex<HashMap<IpAddr, u32>>>,
    ip: IpAddr,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap();
        if let Some(n) = counts.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

pub struct Relay {
    pub db: Arc<Db>,
    pub writer: BatchWriter,
    pub broadcast_tx: broadcast::Sender<Arc<SerializedEvent>>,
    pub config: Config,
    pub nip11: String,
    pub homepage: String,
    pub og_image: Vec<u8>,
    ws_connections: AtomicUsize,
    pub message_rate: Rate,
    pub rejections: Rejections,
    conns_per_ip: Arc<Mutex<HashMap<IpAddr, u32>>>,
    conn_rate: KeyedLimiter<IpAddr>,
    event_rate: KeyedLimiter<SenderKey>,
    daily_rate: KeyedLimiter<SenderKey>,
    abuse_records: Mutex<AbuseRecords>,
    ip_salt: [u8; 32],
}

impl Relay {
    pub fn new(config: Config, db: Db) -> Self {
        let db = Arc::new(db);
        let writer = BatchWriter::new(Arc::clone(&db), 256, Duration::from_millis(5));
        let (broadcast_tx, _) = broadcast::channel(4096);
        let nip11 = crate::nip11::nip11_json(&config);
        let og_image = crate::og::generate(&config);
        let homepage = crate::homepage::homepage_html(&config);

        let second = Duration::from_secs(1);
        let minute = Duration::from_secs(60);
        let day = Duration::from_secs(86_400);
        let messages_per_second = config.messages_per_second;
        let connections_per_minute = config.connections_per_minute;
        let events_per_day = config.events_per_day;

        Self {
            db,
            writer,
            broadcast_tx,
            nip11,
            homepage,
            og_image,
            ws_connections: AtomicUsize::new(0),
            message_rate: Rate::new(
                messages_per_second.saturating_mul(5),
                messages_per_second,
                second,
            ),
            rejections: Rejections::default(),
            conns_per_ip: Arc::new(Mutex::new(HashMap::new())),
            conn_rate: KeyedLimiter::new(Rate::new(
                connections_per_minute,
                connections_per_minute,
                minute,
            )),
            event_rate: KeyedLimiter::new(Rate::new(
                config.event_burst,
                config.events_per_minute,
                minute,
            )),
            daily_rate: KeyedLimiter::new(Rate::new(events_per_day, events_per_day, day)),
            abuse_records: Mutex::new(AbuseRecords {
                map: HashMap::new(),
                prune_at: ABUSE_PRUNE_THRESHOLD,
            }),
            ip_salt: rand::random(),
            config,
        }
    }

    pub fn connect(&self) -> usize {
        self.ws_connections.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn disconnect(&self) -> usize {
        self.ws_connections
            .fetch_sub(1, Ordering::Relaxed)
            .saturating_sub(1)
    }

    /// Every attempt counts toward the connect rate, even ones refused for the cap.
    pub fn admit_connection(&self, ip: IpAddr) -> Result<ConnSlot, ConnReject> {
        self.conn_rate
            .take(&ip, Instant::now())
            .map_err(ConnReject::TooFast)?;

        let mut counts = self.conns_per_ip.lock().unwrap();
        let count = counts.entry(ip).or_insert(0);
        let max = self.config.max_connections_per_ip;
        if max > 0 && *count >= max {
            return Err(ConnReject::TooManyConnections);
        }
        *count += 1;
        Ok(ConnSlot {
            counts: Arc::clone(&self.conns_per_ip),
            ip,
        })
    }

    /// Without RELAY_URL nobody can authenticate, so restricting reads would hide DMs from everyone.
    pub fn read_access<'a>(&self, authed_pubkeys: &'a HashSet<String>) -> ReadAccess<'a> {
        if self.config.relay_url.is_some() {
            ReadAccess::for_pubkeys(authed_pubkeys)
        } else {
            ReadAccess::unrestricted()
        }
    }

    pub fn strike_window(&self) -> Duration {
        Duration::from_secs(self.config.abuse_strike_window_secs)
    }

    pub fn sender_key(&self, pubkey: &str, ip: IpAddr) -> SenderKey {
        if self.config.require_auth {
            SenderKey::Pubkey(pubkey.to_string())
        } else {
            SenderKey::Ip(ip)
        }
    }

    pub fn take_write_token(&self, sender: &SenderKey) -> Result<(), Duration> {
        let now = Instant::now();
        // Burst first, so events it rejects don't use up the daily quota.
        self.event_rate.take(sender, now)?;
        self.daily_rate.take(sender, now)
    }

    pub fn record_abuse(&self, sender: &SenderKey) {
        let window = self.strike_window();
        let now = Instant::now();
        let mut records = self.abuse_records.lock().unwrap();

        let record = records.map.entry(sender.clone()).or_insert(AbuseRecord {
            strikes: StrikeWindow::new(now),
            suspended_until: None,
        });

        let violations = record.strikes.strike(window, now);
        if violations >= self.config.abuse_strike_limit {
            let suspend = Duration::from_secs(self.config.abuse_suspend_secs);
            record.suspended_until = Some(now + suspend);
            let (key_type, id) = self.public_id(sender);
            eprintln!(
                "abuse: suspended {key_type}={} for {}s ({violations} violations)",
                &id[..16],
                self.config.abuse_suspend_secs,
            );
        }

        if records.map.len() > records.prune_at {
            records.map.retain(|_, r| {
                r.suspended_until.is_some_and(|t| t > now) || !r.strikes.is_expired(window, now)
            });
            records.prune_at = ABUSE_PRUNE_THRESHOLD.max(records.map.len() * 2);
        }
    }

    pub fn suspension_remaining(&self, sender: &SenderKey) -> Option<Duration> {
        let now = Instant::now();
        let records = self.abuse_records.lock().unwrap();
        let until = records.map.get(sender)?.suspended_until?;
        until.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    pub fn abuse_snapshot(&self) -> Vec<AbuseSnapshot> {
        let now = Instant::now();
        let records = self.abuse_records.lock().unwrap();
        records
            .map
            .iter()
            .map(|(sender, r)| {
                let remaining = r
                    .suspended_until
                    .and_then(|t| t.checked_duration_since(now))
                    .unwrap_or_default();
                let (key_type, id) = self.public_id(sender);
                AbuseSnapshot {
                    key_type,
                    id,
                    violations: r.strikes.count(),
                    suspended: !remaining.is_zero(),
                    suspend_remaining_secs: remaining.as_secs(),
                }
            })
            .collect()
    }

    /// IPs are shown as a salted hash, so the admin can tell them apart without seeing them.
    fn public_id(&self, sender: &SenderKey) -> (&'static str, String) {
        match sender {
            SenderKey::Pubkey(pubkey) => ("pubkey", pubkey.clone()),
            SenderKey::Ip(ip) => {
                let hash = Sha256::new()
                    .chain_update(self.ip_salt)
                    .chain_update(ip.to_string())
                    .finalize();
                ("ip", hex::encode(&hash[..8]))
            }
        }
    }
}
