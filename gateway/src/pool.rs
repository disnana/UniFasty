use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, StatusCode, client, header};
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::{Notify, Semaphore};
use tokio::time::{Instant, MissedTickBehavior, interval_at, timeout, timeout_at};
use unifasty_edge_contracts::{Contract, parse_json};

use crate::policy::{HEAD_LIMIT, HEADER_COUNT};

const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const PROBE_BODY_LIMIT: usize = 16 * 1024;
const POINTER_LIMIT: usize = 256;
const HEALTH_THRESHOLD: u8 = 3;

pub struct Pool {
    state: Mutex<State>,
    changed: Notify,
}

struct State {
    slots: Vec<Slot>,
    cursor: usize,
}

#[derive(Default)]
struct Slot {
    worker: Option<Arc<Worker>>,
    health: Health,
    usage: [usize; 2],
    connect_epoch: u64,
}

struct Worker {
    start_id: String,
    socket: PathBuf,
}

#[derive(Default)]
struct Health {
    ready: bool,
    successes: u8,
    failures: u8,
}

#[derive(Clone, Copy)]
enum ProbeResult {
    Ready,
    Failed,
    Disconnected,
}

impl Health {
    fn record(&mut self, result: ProbeResult) {
        match result {
            ProbeResult::Ready => {
                self.failures = 0;
                self.successes = (self.successes + 1).min(HEALTH_THRESHOLD);
                if self.successes == HEALTH_THRESHOLD {
                    self.ready = true;
                }
            }
            ProbeResult::Failed => {
                self.successes = 0;
                self.failures = (self.failures + 1).min(HEALTH_THRESHOLD);
                if self.failures == HEALTH_THRESHOLD {
                    self.ready = false;
                }
            }
            ProbeResult::Disconnected => *self = Self::default(),
        }
    }
}

pub enum AcquireError {
    Unavailable,
    Full,
}

pub struct Lease {
    pool: Arc<Pool>,
    worker: Arc<Worker>,
    index: usize,
    class: usize,
}

impl Lease {
    pub fn socket(&self) -> &Path {
        &self.worker.socket
    }

    pub fn connect_failed(&self) {
        let mut state = self.pool.state.lock().unwrap();
        let slot = &mut state.slots[self.index];
        if slot
            .worker
            .as_ref()
            .is_some_and(|worker| Arc::ptr_eq(worker, &self.worker))
        {
            slot.health.record(ProbeResult::Disconnected);
            slot.connect_epoch = slot.connect_epoch.wrapping_add(1);
            self.pool.changed.notify_waiters();
        }
    }

    pub fn promote(&mut self, limit: usize) -> bool {
        let mut state = self.pool.state.lock().unwrap();
        let usage = &mut state.slots[self.index].usage;
        if usage[1] >= limit {
            return false;
        }
        usage[0] -= 1;
        usage[1] += 1;
        self.class = 1;
        self.pool.changed.notify_waiters();
        true
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.pool.state.lock().unwrap().slots[self.index].usage[self.class] -= 1;
        self.pool.changed.notify_waiters();
    }
}

impl Pool {
    pub fn any_ready(&self) -> bool {
        self.state
            .lock()
            .unwrap()
            .slots
            .iter()
            .any(|slot| slot.health.ready)
    }

    pub fn all_ready(&self) -> bool {
        self.state
            .lock()
            .unwrap()
            .slots
            .iter()
            .all(|slot| slot.health.ready)
    }

    pub fn new(root: PathBuf, count: usize) -> Arc<Self> {
        let schema = parse_json(include_bytes!("../../contracts/probe.schema.json")).unwrap();
        let contract = Arc::new(Contract::compile(&schema).unwrap());
        let pool = Arc::new(Self {
            state: Mutex::new(State {
                slots: (0..count).map(|_| Slot::default()).collect(),
                cursor: 0,
            }),
            changed: Notify::new(),
        });
        let start = Instant::now();
        for index in 0..count {
            let pool = Arc::downgrade(&pool);
            let contract = contract.clone();
            let directory = root.join(index.to_string());
            let pointer = directory.join("current.json");
            let expected_slot = format!("slot-{index}");
            // スロットごとに監視の開始時刻をずらし、同時接続の偏りを抑える。
            let phase = PROBE_INTERVAL.mul_f64(index as f64 / count as f64);
            let mut ticks = interval_at(start + phase, PROBE_INTERVAL);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
            tokio::spawn(async move {
                loop {
                    ticks.tick().await;
                    if pool.strong_count() == 0 {
                        break;
                    }
                    let pointer = pointer.clone();
                    let start_id = tokio::task::spawn_blocking(move || read_pointer(&pointer))
                        .await
                        .ok()
                        .flatten();
                    let Some(current) = pool.upgrade() else {
                        break;
                    };
                    let target = current.target(index, &directory, start_id);
                    drop(current);
                    let Some((worker, epoch)) = target else {
                        continue;
                    };
                    let result = probe(&worker, &expected_slot, &contract).await;
                    if let Some(current) = pool.upgrade() {
                        current.record_probe(index, &worker, epoch, result);
                    }
                }
            });
        }
        pool
    }

    fn target(
        &self,
        index: usize,
        directory: &Path,
        start_id: Option<String>,
    ) -> Option<(Arc<Worker>, u64)> {
        let mut state = self.state.lock().unwrap();
        let slot = &mut state.slots[index];
        // 一時的な読み取り失敗では観測済みの起動 ID を維持し、プローブを続ける。
        if let Some(start_id) = start_id
            && slot
                .worker
                .as_ref()
                .is_none_or(|worker| worker.start_id != start_id)
        {
            let socket = directory.join(&start_id).join("worker.sock");
            slot.worker = Some(Arc::new(Worker { start_id, socket }));
            slot.health = Health::default();
            self.changed.notify_waiters();
        }
        Some((slot.worker.as_ref()?.clone(), slot.connect_epoch))
    }

    fn record_probe(&self, index: usize, worker: &Arc<Worker>, epoch: u64, result: ProbeResult) {
        let mut state = self.state.lock().unwrap();
        let slot = &mut state.slots[index];
        if slot.connect_epoch == epoch
            && slot
                .worker
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, worker))
        {
            let ready = slot.health.ready;
            slot.health.record(result);
            if ready != slot.health.ready {
                self.changed.notify_waiters();
            }
        }
    }

    fn try_acquire(self: &Arc<Self>, class: usize, limit: usize) -> Result<Lease, AcquireError> {
        let mut state = self.state.lock().unwrap();
        let count = state.slots.len();
        let mut selected = None;
        let mut available = false;
        for offset in 0..count {
            let index = (state.cursor + offset) % count;
            let slot = &state.slots[index];
            if slot.health.ready {
                available = true;
                let load = slot.usage[class];
                if load < limit && selected.is_none_or(|(_, best)| load < best) {
                    selected = Some((index, load));
                }
            }
        }
        let Some((index, _)) = selected else {
            return Err(if available {
                AcquireError::Full
            } else {
                AcquireError::Unavailable
            });
        };
        state.cursor = (index + 1) % count;
        let slot = &mut state.slots[index];
        slot.usage[class] += 1;
        Ok(Lease {
            pool: self.clone(),
            worker: slot.worker.as_ref().unwrap().clone(),
            index,
            class,
        })
    }

    pub async fn acquire(
        self: &Arc<Self>,
        dedicated: bool,
        limit: usize,
        queue: &Semaphore,
        wait: Duration,
    ) -> Result<Lease, AcquireError> {
        let class = usize::from(dedicated);
        match self.try_acquire(class, limit) {
            Err(AcquireError::Full) => {}
            result => return result,
        }
        let _queued = queue.try_acquire().map_err(|_| AcquireError::Full)?;
        timeout(wait, async {
            loop {
                // 確認の前に通知を登録し、枠返却との競合で待ち続けないようにする。
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                match self.try_acquire(class, limit) {
                    Err(AcquireError::Full) => changed.await,
                    result => return result,
                }
            }
        })
        .await
        .unwrap_or(Err(AcquireError::Full))
    }
}

fn read_pointer(path: &Path) -> Option<String> {
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(POINTER_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > POINTER_LIMIT {
        return None;
    }
    let value = parse_json(&bytes).ok()?;
    let object = value.as_object()?;
    if object.len() != 1 {
        return None;
    }
    let id = object.get("start_id")?.as_str()?;
    (id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then(|| id.to_owned())
}

async fn probe(worker: &Worker, slot_id: &str, contract: &Contract) -> ProbeResult {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let Ok(Ok(socket)) = timeout_at(deadline, UnixStream::connect(&worker.socket)).await else {
        return ProbeResult::Disconnected;
    };
    let ready = timeout_at(deadline, probe_socket(socket, worker, slot_id, contract)).await;
    if matches!(ready, Ok(Some(true))) {
        ProbeResult::Ready
    } else {
        ProbeResult::Failed
    }
}

async fn probe_socket(
    socket: UnixStream,
    worker: &Worker,
    slot_id: &str,
    contract: &Contract,
) -> Option<bool> {
    let mut builder = client::conn::http1::Builder::new();
    builder.max_buf_size(HEAD_LIMIT).max_headers(HEADER_COUNT);
    let (mut sender, connection) = builder.handshake(TokioIo::new(socket)).await.ok()?;
    let request = Request::builder()
        .uri("/__unifasty/probe")
        .header(header::HOST, "localhost")
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .ok()?;
    let response = async {
        let response = sender.send_request(request).await.ok()?;
        if response.status() != StatusCode::OK {
            return Some(false);
        }
        let bytes = Limited::new(response.into_body(), PROBE_BODY_LIMIT)
            .collect()
            .await
            .ok()?
            .to_bytes();
        let value = parse_json(&bytes).ok()?;
        Some(
            contract.is_valid(&value)
                && value["slot_id"] == slot_id
                && value["start_id"] == worker.start_id
                && value["ready"] == true
                && value["lifespan_started"] == true,
        )
    };
    tokio::pin!(response);
    tokio::select! {
        result = &mut response => result,
        _ = connection => response.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single_slot() -> Arc<Pool> {
        Arc::new(Pool {
            state: Mutex::new(State {
                slots: vec![Slot::default()],
                cursor: 0,
            }),
            changed: Notify::new(),
        })
    }

    fn mark_ready(pool: &Pool, worker: &Arc<Worker>, epoch: u64) {
        for _ in 0..HEALTH_THRESHOLD {
            pool.record_probe(0, worker, epoch, ProbeResult::Ready);
        }
    }

    #[test]
    fn connect_failure_invalidates_an_in_progress_probe() {
        let pool = single_slot();
        let dir = Path::new("/workers/0");
        let (worker, epoch) = pool.target(0, dir, Some("first".into())).unwrap();
        mark_ready(&pool, &worker, epoch);
        let lease = pool.try_acquire(0, 2).ok().unwrap();
        lease.connect_failed();
        mark_ready(&pool, &worker, epoch);
        assert!(matches!(
            pool.try_acquire(0, 2),
            Err(AcquireError::Unavailable)
        ));

        let (current, new_epoch) = pool.target(0, dir, None).unwrap();
        assert!(Arc::ptr_eq(&worker, &current));
        mark_ready(&pool, &current, new_epoch);
        assert!(pool.try_acquire(0, 2).is_ok());
    }

    #[test]
    fn replacement_preserves_slot_budgets_and_existing_reservations() {
        let pool = single_slot();
        let dir = Path::new("/workers/0");
        let (old, epoch) = pool.target(0, dir, Some("old".into())).unwrap();
        mark_ready(&pool, &old, epoch);
        let mut lease = pool.try_acquire(0, 1).ok().unwrap();

        let (new, epoch) = pool.target(0, dir, Some("new".into())).unwrap();
        assert!(matches!(
            pool.try_acquire(0, 1),
            Err(AcquireError::Unavailable)
        ));
        mark_ready(&pool, &new, epoch);
        lease.connect_failed();
        assert!(matches!(pool.try_acquire(0, 1), Err(AcquireError::Full)));
        assert!(lease.promote(1));
        assert_eq!(lease.socket(), dir.join("old/worker.sock"));
        assert_eq!(pool.try_acquire(0, 1).ok().unwrap().socket(), new.socket);
        assert!(matches!(pool.try_acquire(1, 1), Err(AcquireError::Full)));
        drop(lease);
        assert!(pool.try_acquire(1, 1).is_ok());
    }
}
