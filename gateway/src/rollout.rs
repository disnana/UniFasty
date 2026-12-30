use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;
use unifasty_edge_contracts::parse_json;

use crate::observe::Observe;
use crate::pool::{AcquireError, Pool};

const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const FRAME_LIMIT: usize = 1024 * 1024;
const FRAME_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_FALLBACK_SECONDS: u64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Generation {
    A = 0,
    B = 1,
}

impl Generation {
    fn from_label(label: &str) -> Option<Self> {
        match label {
            "a" => Some(Self::A),
            "b" => Some(Self::B),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

struct Snapshot {
    revision: u64,
    digest: String,
    generation: Generation,
    percent: u64,
}

impl Snapshot {
    fn weight(&self, generation: Generation) -> u64 {
        if self.generation == generation {
            self.percent
        } else {
            100 - self.percent
        }
    }

    fn initial() -> Self {
        Self {
            revision: 0,
            digest: ZERO_DIGEST.to_owned(),
            generation: Generation::B,
            percent: 0,
        }
    }

    fn parse(payload: &Value) -> Option<Self> {
        if payload.as_object()?.len() != 4 || !valid_digest(payload["previous_digest"].as_str()?) {
            return None;
        }
        let revision = payload["revision"].as_u64()?;
        let generation = Generation::from_label(payload["generation"].as_str()?)?;
        let percent = payload["percent"].as_u64()?;
        if revision == 0 || percent > 100 {
            return None;
        }
        // 許可した ASCII の文字列と整数だけをキー順で直列化する。
        let previous_digest = payload["previous_digest"].as_str()?;
        let canonical = format!(
            "{{\"generation\":\"{}\",\"percent\":{percent},\"previous_digest\":\"{previous_digest}\",\"revision\":{revision}}}",
            generation.label(),
        );
        let digest = digest(&SHA256, canonical.as_bytes())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Some(Self {
            revision,
            digest,
            generation,
            percent,
        })
    }
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

struct Routing {
    snapshot: Snapshot,
    fallback: Option<Fallback>,
}

impl Routing {
    fn new(snapshot: Snapshot) -> Self {
        Self {
            snapshot,
            fallback: None,
        }
    }

    fn fallback_at(&self, now: Instant) -> Option<Generation> {
        self.fallback
            .as_ref()
            .filter(|lease| now < lease.expires)
            .map(|lease| lease.generation)
    }
}

struct Fallback {
    generation: Generation,
    expires: Instant,
}

fn route_with_fallback(
    selected: Generation,
    authorized: Option<Generation>,
    any_ready: impl FnOnce(Generation) -> bool,
    all_ready: impl FnOnce(Generation) -> bool,
) -> Generation {
    authorized
        .filter(|&target| target != selected && !any_ready(selected) && all_ready(target))
        .unwrap_or(selected)
}

pub struct Rollout {
    pools: [Arc<Pool>; 2],
    active: [AtomicUsize; 2],
    routing: Mutex<Routing>,
    random: SystemRandom,
    writer: Arc<File>,
}

impl Rollout {
    pub fn select(self: &Arc<Self>) -> Result<(&Arc<Pool>, GenerationLease), AcquireError> {
        let routing = self.routing.lock().unwrap();
        let snapshot = &routing.snapshot;
        let generation = match snapshot.percent {
            0 => snapshot.generation.other(),
            100 => snapshot.generation,
            percent => {
                let mut bytes = [0; 4];
                self.random
                    .fill(&mut bytes)
                    .map_err(|_| AcquireError::Unavailable)?;
                let sample = (u64::from(u32::from_le_bytes(bytes)) * 100) >> 32;
                if sample < percent {
                    snapshot.generation
                } else {
                    snapshot.generation.other()
                }
            }
        };
        let generation = route_with_fallback(
            generation,
            routing.fallback_at(Instant::now()),
            |generation| self.pools[generation as usize].any_ready(),
            |generation| self.pools[generation as usize].all_ready(),
        );
        self.active[generation as usize].fetch_add(1, Ordering::Relaxed);
        Ok((
            &self.pools[generation as usize],
            GenerationLease {
                rollout: self.clone(),
                generation,
            },
        ))
    }

    fn inspect(&self) -> Value {
        let routing = self.routing.lock().unwrap();
        let snapshot = &routing.snapshot;
        json!({
            "revision": snapshot.revision,
            "digest": snapshot.digest,
            "generation": snapshot.generation.label(),
            "percent": snapshot.percent,
            "ready_a": self.pools[0].all_ready(),
            "ready_b": self.pools[1].all_ready(),
            "active_a": self.active[0].load(Ordering::Relaxed),
            "active_b": self.active[1].load(Ordering::Relaxed),
            "fallback": routing.fallback_at(Instant::now()).map(Generation::label),
        })
    }

    fn arm(&self, request: &Value) -> Result<(), &'static str> {
        let revision = request["revision"]
            .as_u64()
            .ok_or("invalid_fallback_lease")?;
        let generation = request["generation"]
            .as_str()
            .and_then(Generation::from_label)
            .ok_or("invalid_fallback_lease")?;
        let seconds = request["seconds"]
            .as_u64()
            .filter(|seconds| (1..=MAX_FALLBACK_SECONDS).contains(seconds))
            .ok_or("invalid_fallback_lease")?;
        let mut routing = self.routing.lock().unwrap();
        if revision != routing.snapshot.revision {
            return Err("routing_revision_conflict");
        }
        if routing.snapshot.weight(generation.other()) == 0 {
            return Err("fallback_inactive_source");
        }
        if !self.pools[generation as usize].all_ready() {
            return Err("target_not_ready");
        }
        routing.fallback = Some(Fallback {
            generation,
            expires: Instant::now() + Duration::from_secs(seconds),
        });
        Ok(())
    }

    fn disarm(&self, request: &Value) -> Result<(), &'static str> {
        let revision = request["revision"]
            .as_u64()
            .ok_or("invalid_fallback_lease")?;
        let mut routing = self.routing.lock().unwrap();
        if revision != routing.snapshot.revision {
            return Err("routing_revision_conflict");
        }
        routing.fallback = None;
        Ok(())
    }
}

pub struct GenerationLease {
    rollout: Arc<Rollout>,
    generation: Generation,
}

impl Drop for GenerationLease {
    fn drop(&mut self) {
        self.rollout.active[self.generation as usize].fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct Control {
    listener: UnixListener,
    path: PathBuf,
    root: PathBuf,
    uid: u32,
    rollout: Arc<Rollout>,
    uncertain: bool,
}

impl Control {
    pub fn new(root: &Path, workers: usize) -> Result<(Self, Arc<Rollout>), &'static str> {
        // SAFETY: geteuid は引数や呼出し側のメモリを要求しない。
        let uid = unsafe { libc::geteuid() };
        let metadata = root
            .symlink_metadata()
            .map_err(|_| "rollout_root_unavailable")?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
            return Err("rollout_root_permissions");
        }
        let writer =
            writer_lock(&root.join("routing.lock")).map_err(|_| "rollout_writer_unavailable")?;
        let snapshot = restore(root).map_err(|_| "rollout_snapshot_invalid")?;
        let path = root.join("control.sock");
        match path.symlink_metadata() {
            Ok(metadata) if metadata.file_type().is_socket() && metadata.uid() == uid => {
                fs::remove_file(&path).map_err(|_| "rollout_socket_cleanup_failed")?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err("rollout_socket_invalid"),
        }
        let listener = UnixListener::bind(&path).map_err(|_| "rollout_socket_bind_failed")?;
        if fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).is_err() {
            let _ = fs::remove_file(&path);
            return Err("rollout_socket_permissions");
        }
        let rollout = Arc::new(Rollout {
            pools: [
                Pool::new(root.join("a"), workers),
                Pool::new(root.join("b"), workers),
            ],
            active: [AtomicUsize::new(0), AtomicUsize::new(0)],
            routing: Mutex::new(Routing::new(snapshot)),
            random: SystemRandom::new(),
            writer: Arc::new(writer),
        });
        Ok((
            Self {
                listener,
                path,
                root: root.to_owned(),
                uid,
                rollout: rollout.clone(),
                uncertain: false,
            },
            rollout,
        ))
    }

    pub async fn run(mut self, observe: Observe) {
        loop {
            let Ok((mut client, _)) = self.listener.accept().await else {
                observe.event("rollout_control_accept_failed", 0);
                break;
            };
            if !client.peer_cred().is_ok_and(|peer| peer.uid() == self.uid) {
                continue;
            }
            let response = match timeout(FRAME_TIMEOUT, read_frame(&mut client)).await {
                Ok(Ok(request)) => self.handle(&request, &observe).await,
                _ => json!({"error": "invalid_control_frame"}),
            };
            let _ = timeout(FRAME_TIMEOUT, write_frame(&mut client, &response)).await;
        }
    }

    async fn handle(&mut self, request: &Value, observe: &Observe) -> Value {
        if self.uncertain {
            return json!({"error": "routing_persistence_uncertain"});
        }
        let fields = request.as_object().map_or(0, |value| value.len());
        let result = match (request["op"].as_str(), fields) {
            (Some("inspect"), 1) => Ok(()),
            (Some("apply"), 2) => self.apply(&request["payload"], observe).await,
            (Some("arm"), 4) => self.rollout.arm(request),
            (Some("disarm"), 2) => self.rollout.disarm(request),
            _ => Err("invalid_control_request"),
        };
        match result {
            Ok(()) => self.rollout.inspect(),
            Err(error) => json!({"error": error}),
        }
    }

    async fn apply(&mut self, payload: &Value, observe: &Observe) -> Result<(), &'static str> {
        let next = Snapshot::parse(payload).ok_or("invalid_routing_payload")?;
        {
            let routing = self.rollout.routing.lock().unwrap();
            let current = &routing.snapshot;
            if current.revision == next.revision && current.digest == next.digest {
                return Ok(());
            }
            if current.revision.checked_add(1) != Some(next.revision)
                || payload["previous_digest"] != current.digest
            {
                return Err("routing_revision_conflict");
            }
        }
        if (next.percent > 0 && !self.rollout.pools[next.generation as usize].all_ready())
            || (next.percent < 100
                && !self.rollout.pools[next.generation.other() as usize].all_ready())
        {
            return Err("target_not_ready");
        }
        let root = self.root.clone();
        let stored = json!({"payload": payload, "digest": next.digest});
        let writer = self.rollout.writer.clone();
        match tokio::task::spawn_blocking(move || {
            // 非同期の制御処理が停止しても、保存が終わるまで排他を保持する。
            let _writer = writer;
            store(&root, &stored)
        })
        .await
        {
            Ok(Ok(())) => {
                *self.rollout.routing.lock().unwrap() = Routing::new(next);
                observe.event("rollout_snapshot_applied", 0);
                Ok(())
            }
            Ok(Err(StoreError::BeforeRename)) => Err("routing_persistence_failed"),
            Ok(Err(StoreError::Uncertain)) | Err(_) => {
                self.uncertain = true;
                self.rollout.routing.lock().unwrap().fallback = None;
                observe.event("routing_persistence_uncertain", 0);
                Err("routing_persistence_uncertain")
            }
        }
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn writer_lock(path: &Path) -> io::Result<File> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !lock.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: lock が保持する FD に対して非ブロッキングの排他を取る。
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(lock)
}

fn restore(root: &Path) -> io::Result<Snapshot> {
    let path = root.join("routing.json");
    let initial = json!({"payload": null, "digest": ZERO_DIGEST});
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // 台帳のある既存環境を、経路のない初回起動と混同しない。
            if root.join("ledger.sqlite3").try_exists()? {
                return Err(error);
            }
            store(root, &initial).map_err(|_| io::ErrorKind::Other)?;
            return Ok(Snapshot::initial());
        }
        Err(error) => return Err(error),
    };
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(FRAME_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > FRAME_LIMIT {
        return Err(invalid());
    }
    let stored = parse_json(&bytes).map_err(|_| invalid())?;
    // rename 後、親ディレクトリの同期前に停止した場合も、ACK の前に永続化する。
    File::open(root)?.sync_all()?;
    if stored == initial {
        return Ok(Snapshot::initial());
    }
    let snapshot = Snapshot::parse(&stored["payload"]).ok_or_else(invalid)?;
    if stored.as_object().map_or(0, |value| value.len()) != 2 || stored["digest"] != snapshot.digest
    {
        return Err(invalid());
    }
    Ok(snapshot)
}

enum StoreError {
    BeforeRename,
    Uncertain,
}

fn store(root: &Path, snapshot: &Value) -> Result<(), StoreError> {
    let tmp = root.join(".routing.json.tmp");
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(StoreError::BeforeRename),
    }
    let bytes = serde_json::to_vec(snapshot).map_err(|_| StoreError::BeforeRename)?;
    let directory = File::open(root).map_err(|_| StoreError::BeforeRename)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| StoreError::BeforeRename)?;
    file.write_all(&bytes)
        .map_err(|_| StoreError::BeforeRename)?;
    file.sync_all().map_err(|_| StoreError::BeforeRename)?;
    fs::rename(&tmp, root.join("routing.json")).map_err(|_| StoreError::BeforeRename)?;
    directory.sync_all().map_err(|_| StoreError::Uncertain)
}

async fn read_frame(client: &mut UnixStream) -> io::Result<Value> {
    let length = client.read_u32().await? as usize;
    if length == 0 || length > FRAME_LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; length];
    client.read_exact(&mut bytes).await?;
    parse_json(&bytes).map_err(|_| io::ErrorKind::InvalidData.into())
}

async fn write_frame(client: &mut UnixStream, response: &Value) -> io::Result<()> {
    let bytes = serde_json::to_vec(response)?;
    client.write_u32(bytes.len() as u32).await?;
    client.write_all(&bytes).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_requires_full_outage_and_a_ready_authorized_target() {
        let route = |authorized, source_ready, target_ready| {
            route_with_fallback(
                Generation::B,
                authorized,
                |_| source_ready,
                |_| target_ready,
            )
        };
        assert_eq!(route(None, false, true), Generation::B);
        assert_eq!(route(Some(Generation::B), false, true), Generation::B);
        assert_eq!(route(Some(Generation::A), true, true), Generation::B);
        assert_eq!(route(Some(Generation::A), false, false), Generation::B);
        assert_eq!(route(Some(Generation::A), false, true), Generation::A);
    }

    #[test]
    fn fallback_expires_at_the_deadline_and_is_absent_after_snapshot_change() {
        let mut routing = Routing::new(Snapshot::initial());
        let now = Instant::now();
        let expires = now + Duration::from_secs(MAX_FALLBACK_SECONDS);
        routing.fallback = Some(Fallback {
            generation: Generation::A,
            expires,
        });
        assert_eq!(routing.fallback_at(now), Some(Generation::A));
        assert_eq!(routing.fallback_at(expires), None);

        let payload = json!({
            "revision": 1,
            "previous_digest": ZERO_DIGEST,
            "generation": "b",
            "percent": 100,
        });
        routing = Routing::new(Snapshot::parse(&payload).unwrap());
        assert_eq!(routing.fallback_at(now), None);
    }

    #[test]
    fn matches_python_sorted_compact_payload() {
        let mut payload = json!({
            "revision": 1,
            "previous_digest": ZERO_DIGEST,
            "generation": "b",
            "percent": 5,
        });
        let expected = "3fefc4153852366360187ee60d2590481e52e5eb54e37f3b2583347e89b0373a";
        assert_eq!(Snapshot::parse(&payload).unwrap().digest, expected);
        payload["percent"] = json!(5.0);
        assert!(Snapshot::parse(&payload).is_none());
        payload["percent"] = json!(101);
        assert!(Snapshot::parse(&payload).is_none());
        payload["percent"] = json!(5);
        payload["extra"] = json!(true);
        assert!(Snapshot::parse(&payload).is_none());
    }
}
