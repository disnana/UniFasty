use std::io::{Write, stderr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;
use tokio::sync::mpsc;

#[derive(Clone)]
pub struct Observe {
    sender: mpsc::Sender<(&'static str, u16)>,
    dropped: Arc<AtomicU64>,
}

impl Observe {
    pub fn new() -> Self {
        let (sender, mut receiver) = mpsc::channel(256);
        let dropped = Arc::new(AtomicU64::new(0));
        let counter = dropped.clone();
        std::thread::spawn(move || {
            let mut output = stderr();
            while let Some((event, status)) = receiver.blocking_recv() {
                let dropped = counter.swap(0, Ordering::Relaxed);
                let row = json!({"event": event, "status": status, "dropped": dropped});
                let _ = writeln!(output, "{row}");
            }
        });
        Self { sender, dropped }
    }

    pub fn event(&self, event: &'static str, status: u16) {
        if self.sender.try_send((event, status)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}
