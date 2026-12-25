use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use crate::db::Db;
use crate::event::{Event, is_replaceable};

pub enum WriteResult {
    Stored,
    Duplicate,
    Error(String),
}

struct WriteRequest {
    events: Vec<(Arc<Event>, Vec<u8>)>,
    response_tx: oneshot::Sender<Vec<WriteResult>>,
}

pub struct BatchWriter {
    tx: mpsc::Sender<WriteRequest>,
}

impl BatchWriter {
    pub fn new(db: Arc<Db>, batch_size: usize, batch_timeout: Duration) -> Self {
        let (tx, rx) = mpsc::channel(4096);
        tokio::spawn(writer_loop(db, rx, batch_size, batch_timeout));
        Self { tx }
    }

    pub async fn submit(&self, events: Vec<(Arc<Event>, Vec<u8>)>) -> Vec<WriteResult> {
        let count = events.len();
        let (response_tx, response_rx) = oneshot::channel();
        let request = WriteRequest {
            events,
            response_tx,
        };
        if self.tx.send(request).await.is_err() {
            return (0..count)
                .map(|_| WriteResult::Error("writer shutdown".into()))
                .collect();
        }
        match response_rx.await {
            Ok(results) => results,
            Err(_) => (0..count)
                .map(|_| WriteResult::Error("writer dropped".into()))
                .collect(),
        }
    }
}

struct InternalEntry {
    event: Arc<Event>,
    raw_json: Vec<u8>,
    request_idx: usize,
}

async fn writer_loop(
    db: Arc<Db>,
    mut rx: mpsc::Receiver<WriteRequest>,
    batch_size: usize,
    batch_timeout: Duration,
) {
    loop {
        let Some(first) = rx.recv().await else {
            break;
        };

        let mut entries: Vec<InternalEntry> = Vec::new();
        let mut responders: Vec<oneshot::Sender<Vec<WriteResult>>> = Vec::new();
        add_request(first, &mut entries, &mut responders);

        let deadline = tokio::time::Instant::now() + batch_timeout;
        while entries.len() < batch_size {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(request)) => add_request(request, &mut entries, &mut responders),
                _ => break,
            }
        }

        let mut seen_ids = HashSet::new();
        let mut skip: Vec<bool> = entries
            .iter()
            .map(|entry| !seen_ids.insert(entry.event.id.as_str()))
            .collect();

        // Only the newest replaceable event per (pubkey, kind) in the batch is written.
        let mut best_replaceable: HashMap<(String, u32), usize> = HashMap::new();
        for i in 0..entries.len() {
            if skip[i] {
                continue;
            }
            let ev = &entries[i].event;
            if is_replaceable(ev.kind) {
                let key = (ev.pubkey.clone(), ev.kind);
                match best_replaceable.entry(key) {
                    std::collections::hash_map::Entry::Occupied(mut e) => {
                        let prev_i = *e.get();
                        let prev = &entries[prev_i].event;
                        if ev.created_at > prev.created_at
                            || (ev.created_at == prev.created_at && ev.id < prev.id)
                        {
                            skip[prev_i] = true;
                            e.insert(i);
                        } else {
                            skip[i] = true;
                        }
                    }
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(i);
                    }
                }
            }
        }

        let write_batch: Vec<(Arc<Event>, Vec<u8>)> = entries
            .iter_mut()
            .enumerate()
            .filter(|(i, _)| !skip[*i])
            .map(|(_, entry)| {
                (
                    Arc::clone(&entry.event),
                    std::mem::take(&mut entry.raw_json),
                )
            })
            .collect();

        let results: Vec<WriteResult> = match db.write_event_batch(&write_batch) {
            Ok(outcomes) => {
                let mut stored = outcomes.into_iter();
                skip.iter()
                    .map(|&skipped| {
                        if !skipped && stored.next().unwrap_or(false) {
                            WriteResult::Stored
                        } else {
                            WriteResult::Duplicate
                        }
                    })
                    .collect()
            }
            Err(e) => {
                let msg = e.to_string();
                entries
                    .iter()
                    .map(|_| WriteResult::Error(msg.clone()))
                    .collect()
            }
        };

        let mut per_request: Vec<Vec<WriteResult>> =
            responders.iter().map(|_| Vec::new()).collect();
        for (entry, result) in entries.iter().zip(results) {
            per_request[entry.request_idx].push(result);
        }
        for (tx, results) in responders.into_iter().zip(per_request) {
            let _ = tx.send(results);
        }
    }
}

fn add_request(
    request: WriteRequest,
    entries: &mut Vec<InternalEntry>,
    responders: &mut Vec<oneshot::Sender<Vec<WriteResult>>>,
) {
    let request_idx = responders.len();
    responders.push(request.response_tx);
    for (event, raw_json) in request.events {
        entries.push(InternalEntry {
            event,
            raw_json,
            request_idx,
        });
    }
}
