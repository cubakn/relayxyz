use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout_at};

use crate::db::{Db, WriteOutcome};
use crate::event::SerializedEvent;

pub type WriteResult = Result<WriteOutcome, String>;

struct WriteRequest {
    events: Vec<Arc<SerializedEvent>>,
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

    pub async fn submit(&self, events: Vec<Arc<SerializedEvent>>) -> Vec<WriteResult> {
        let count = events.len();
        let (response_tx, response_rx) = oneshot::channel();
        let request = WriteRequest {
            events,
            response_tx,
        };
        if self.tx.send(request).await.is_ok()
            && let Ok(results) = response_rx.await
        {
            return results;
        }
        vec![Err("writer stopped".into()); count]
    }
}

async fn writer_loop(
    db: Arc<Db>,
    mut rx: mpsc::Receiver<WriteRequest>,
    batch_size: usize,
    batch_timeout: Duration,
) {
    while let Some(first) = rx.recv().await {
        let mut batch = first.events.clone();
        let mut requests = vec![first];

        let deadline = Instant::now() + batch_timeout;
        while batch.len() < batch_size
            && let Ok(Some(request)) = timeout_at(deadline, rx.recv()).await
        {
            batch.extend(request.events.iter().cloned());
            requests.push(request);
        }

        let mut results = match db.write_event_batch(&batch) {
            Ok(outcomes) => outcomes.into_iter().map(Ok).collect(),
            Err(e) => vec![Err(e.to_string()); batch.len()],
        }
        .into_iter();

        for request in requests {
            let own_results = results.by_ref().take(request.events.len()).collect();
            let _ = request.response_tx.send(own_results);
        }
    }
}
