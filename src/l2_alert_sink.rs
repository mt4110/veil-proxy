//! Local Unix Domain Socket (`AF_UNIX`) receiver for `veil-blackhole` L2 NDJSON alerts (`Lv 42`).
//!
//! Enforces strict fail-closed local IPC hygiene:
//! - Owner-only directory (`0700`) and socket permissions (`0600`), refusing symlinks and
//!   refusing to unlink non-socket files.
//! - Kernel peer UID verification (`getpeereid` on macOS, `SO_PEERCRED` on Linux) rejecting
//!   any client running as a different UID.
//! - Bounded line size (`8 KiB`) enforced at the reader level via `AsyncReadExt::take`, read
//!   timeout (`2 s`), concurrency cap (`16`), and bounded in-memory alert ring buffer (`256`
//!   entries) so noisy peers cannot cause memory exhaustion.

use anyhow::{anyhow, Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Semaphore;

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(unix)]
use tokio::sync::oneshot;

pub const MAX_ALERT_LINE_BYTES: usize = 8 * 1024;
pub const DEFAULT_RING_CAPACITY: usize = 256;
pub const MAX_CONCURRENT_SENDERS: usize = 16;
const READ_TIMEOUT: Duration = Duration::from_secs(2);

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L2StatefulMetrics {
    pub unique_subdomains: usize,
    pub subdomain_bytes: u64,
    pub window_queries: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L2AlertEvent {
    pub schema_version: String,
    pub timestamp_ms: u64,
    pub mode: String,
    pub domain_hash: String,
    pub apex_hash: String,
    pub domain: String,
    pub source_ip: String,
    pub destination_ip: String,
    pub reasons: Vec<String>,
    pub stateful: L2StatefulMetrics,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct L2AlertSnapshot {
    pub schema_version: String,
    pub updated_at_ms: u64,
    pub received_count: u64,
    pub rejected_count: u64,
    #[serde(default)]
    pub io_error_count: u64,
    pub last_alert_ms: Option<u64>,
    pub recent_alerts: Vec<L2AlertEvent>,
}

#[derive(Debug)]
struct SinkInner {
    capacity: usize,
    received_count: u64,
    rejected_count: u64,
    io_error_count: u64,
    last_alert_ms: Option<u64>,
    recent: VecDeque<L2AlertEvent>,
    audit_log_path: Option<PathBuf>,
    status_snapshot_path: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct L2AlertSinkState {
    inner: Arc<Mutex<SinkInner>>,
    io_lock: Arc<Mutex<()>>,
    persist_sem: Arc<Semaphore>,
}

impl L2AlertSinkState {
    pub fn new(
        capacity: usize,
        audit_log_path: Option<PathBuf>,
        status_snapshot_path: Option<PathBuf>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SinkInner {
                capacity: capacity.clamp(1, 4096),
                received_count: 0,
                rejected_count: 0,
                io_error_count: 0,
                last_alert_ms: None,
                recent: VecDeque::new(),
                audit_log_path,
                status_snapshot_path,
            })),
            io_lock: Arc::new(Mutex::new(())),
            persist_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SENDERS)),
        }
    }

    fn record_in_memory(
        &self,
        raw: &str,
    ) -> Result<(L2AlertEvent, String, Option<PathBuf>, Option<PathBuf>)> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_ALERT_LINE_BYTES {
            self.record_rejection();
            return Err(anyhow!(
                "L2 alert line empty or exceeds {MAX_ALERT_LINE_BYTES} bytes"
            ));
        }
        let parsed: L2AlertEvent = match serde_json::from_str(trimmed) {
            Ok(ev) => ev,
            Err(err) => {
                self.record_rejection();
                return Err(anyhow!("invalid L2 alert JSON: {err}"));
            }
        };
        if parsed.schema_version != "veil-blackhole.alert.v1" || parsed.reasons.is_empty() {
            self.record_rejection();
            return Err(anyhow!(
                "unsupported L2 alert schema or empty reasons: {}",
                parsed.schema_version
            ));
        }
        let canonical_line = serde_json::to_string(&parsed)
            .map_err(|err| anyhow!("serialize canonical L2 alert JSON: {err}"))?;

        let (audit_log_path, status_snapshot_path) = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.received_count = guard.received_count.saturating_add(1);
            guard.last_alert_ms = Some(parsed.timestamp_ms);
            if guard.recent.len() >= guard.capacity {
                guard.recent.pop_front();
            }
            guard.recent.push_back(parsed.clone());
            (
                guard.audit_log_path.clone(),
                guard.status_snapshot_path.clone(),
            )
        };

        Ok((parsed, canonical_line, audit_log_path, status_snapshot_path))
    }

    fn persist_outputs(
        &self,
        canonical_line: &str,
        audit_log_path: Option<PathBuf>,
        status_snapshot_path: Option<PathBuf>,
    ) {
        if audit_log_path.is_none() && status_snapshot_path.is_none() {
            return;
        }
        let _io_guard = self.io_lock.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(log_path) = audit_log_path {
            if append_mode_0600(&log_path, &format!("{canonical_line}\n")).is_err() {
                self.record_io_error();
            }
        }
        if let Some(snap_path) = status_snapshot_path {
            let snap = self.snapshot();
            match serde_json::to_vec_pretty(&snap) {
                Ok(bytes) => {
                    if write_atomic_0600(&snap_path, &bytes).is_err() {
                        self.record_io_error();
                    }
                }
                Err(_) => self.record_io_error(),
            }
        }
    }

    pub fn ingest_ndjson_line(&self, raw: &str) -> Result<L2AlertEvent> {
        let (parsed, canonical_line, audit_log_path, status_snapshot_path) =
            self.record_in_memory(raw)?;
        self.persist_outputs(&canonical_line, audit_log_path, status_snapshot_path);
        Ok(parsed)
    }

    pub async fn ingest_ndjson_line_async(&self, raw: &str) -> Result<L2AlertEvent> {
        let (parsed, canonical_line, audit_log_path, status_snapshot_path) =
            self.record_in_memory(raw)?;
        if audit_log_path.is_some() || status_snapshot_path.is_some() {
            // Acquire a bounded persistence permit and move it INTO the blocking task so that
            // even if a caller times out and drops the JoinHandle, concurrency remains strictly
            // bounded until spawn_blocking finishes.
            let Ok(persist_permit) = self.persist_sem.clone().acquire_owned().await else {
                self.record_io_error();
                return Ok(parsed);
            };
            let st = self.clone();
            if tokio::task::spawn_blocking(move || {
                let _persist_permit = persist_permit;
                st.persist_outputs(&canonical_line, audit_log_path, status_snapshot_path);
            })
            .await
            .is_err()
            {
                self.record_io_error();
            }
        }
        Ok(parsed)
    }

    pub fn record_rejection(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.rejected_count = guard.rejected_count.saturating_add(1);
    }

    pub fn record_io_error(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.io_error_count = guard.io_error_count.saturating_add(1);
    }

    pub fn snapshot(&self) -> L2AlertSnapshot {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        build_snapshot(&guard)
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn build_snapshot(inner: &SinkInner) -> L2AlertSnapshot {
    L2AlertSnapshot {
        schema_version: "veil-proxy.l2-alerts.v1".to_owned(),
        updated_at_ms: now_unix_ms(),
        received_count: inner.received_count,
        rejected_count: inner.rejected_count,
        io_error_count: inner.io_error_count,
        last_alert_ms: inner.last_alert_ms,
        recent_alerts: inner.recent.iter().cloned().collect(),
    }
}

fn unique_tmp_suffix() -> String {
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0u8; 8];
    let rng = SystemRandom::new();
    if rng.fill(&mut rnd).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        rnd = nanos.to_le_bytes();
    }
    format!("{}.{}.{}", std::process::id(), seq, hex::encode(rnd))
}

fn ensure_non_symlink_parent(path: &Path) -> Result<&Path> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("path has no parent directory: {}", path.display()))?;
    let meta = fs::symlink_metadata(parent)
        .with_context(|| format!("stat parent directory {}", parent.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(anyhow!(
            "refusing symlink or non-directory parent {}",
            parent.display()
        ));
    }
    Ok(parent)
}

fn append_mode_0600(path: &Path, line: &str) -> Result<()> {
    let _ = ensure_non_symlink_parent(path)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(anyhow!(
                "refusing to append to non-regular or symlink path {}",
                path.display()
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(anyhow!(
            "refusing to append to non-regular file {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    if (meta.permissions().mode() & 0o777) != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(line.as_bytes())?;
    Ok(())
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = ensure_non_symlink_parent(path)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(anyhow!(
                "refusing to overwrite symlink or non-regular path {}",
                path.display()
            ));
        }
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid snapshot filename"))?;
    let tmp = parent.join(format!(".{name}.{}.tmp", unique_tmp_suffix()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut file = opts.open(&tmp)?;
    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

#[cfg(unix)]
fn verify_peer_same_euid(stream: &UnixStream) -> Result<()> {
    let my_uid = unsafe { libc::geteuid() };
    #[cfg(target_os = "macos")]
    {
        let mut peer_uid: libc::uid_t = 0;
        let mut peer_gid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut peer_uid, &mut peer_gid) };
        if rc != 0 {
            return Err(anyhow!(
                "getpeereid failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if peer_uid != my_uid {
            return Err(anyhow!(
                "rejected L2 alert sender uid={peer_uid} (expected {my_uid})"
            ));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(anyhow!(
                "SO_PEERCRED failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if cred.uid != my_uid {
            return Err(anyhow!(
                "rejected L2 alert sender uid={} (expected {my_uid})",
                cred.uid
            ));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (stream, my_uid);
        Err(anyhow!(
            "peer UID verification unsupported on this platform"
        ))
    }
}

#[cfg(unix)]
fn remove_socket_if_owned_socket(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let my_uid = unsafe { libc::geteuid() };
        if !meta.file_type().is_symlink() && meta.file_type().is_socket() && meta.uid() == my_uid {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
pub struct L2AlertSinkHandle {
    socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

#[cfg(unix)]
impl L2AlertSinkHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        remove_socket_if_owned_socket(&self.socket_path);
    }
}

#[cfg(unix)]
impl Drop for L2AlertSinkHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        remove_socket_if_owned_socket(&self.socket_path);
    }
}

/// Bind an owner-only Unix domain socket receiving `veil-blackhole.alert.v1` NDJSON lines.
#[cfg(unix)]
pub fn spawn_l2_alert_sink(
    socket_path: PathBuf,
    state: L2AlertSinkState,
) -> Result<L2AlertSinkHandle> {
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("L2 alert UDS path must have a parent directory"))?;
    let my_uid = unsafe { libc::geteuid() };

    // Inspect parent via symlink_metadata FIRST so symlinks are never followed or created through.
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(anyhow!(
                    "refusing to bind L2 alert UDS in symlink or non-directory {}",
                    parent.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(parent)?;
        }
        Err(e) => return Err(e.into()),
    }
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(anyhow!(
            "refusing to bind L2 alert UDS in symlink or non-directory {}",
            parent.display()
        ));
    }
    if parent_meta.uid() != my_uid {
        return Err(anyhow!(
            "refusing to bind L2 alert UDS in directory owned by uid {} (expected {my_uid})",
            parent_meta.uid()
        ));
    }
    // Enforce 0700 on parent BEFORE bind so other users cannot traverse the directory during the
    // bind -> chmod(0600) window.
    if (parent_meta.permissions().mode() & 0o777) != 0o700 {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }

    if let Ok(meta) = fs::symlink_metadata(&socket_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() || meta.uid() != my_uid {
            return Err(anyhow!(
                "refusing to replace existing non-owned or non-socket path {}",
                socket_path.display()
            ));
        }
        fs::remove_file(&socket_path)?;
    }

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("bind L2 alert UDS {}", socket_path.display()))?;
    if let Err(err) = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)) {
        drop(listener);
        remove_socket_if_owned_socket(&socket_path);
        return Err(err.into());
    }

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SENDERS));
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        state.record_rejection();
                        continue;
                    };
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if verify_peer_same_euid(&stream).is_err() {
                            st.record_rejection();
                            return;
                        }
                        let mut reader = BufReader::new(stream);
                        let mut buf = Vec::with_capacity(512);
                        let deadline = tokio::time::Instant::now() + READ_TIMEOUT;
                        loop {
                            buf.clear();
                            let remaining =
                                deadline.saturating_duration_since(tokio::time::Instant::now());
                            if remaining.is_zero() {
                                st.record_rejection();
                                break;
                            }
                            // Strictly bound each read to MAX_ALERT_LINE_BYTES + 1 and the
                            // connection read deadline; persistence runs after the bounded read
                            // while holding `_permit` so timed-out connections never detach
                            // unbounded blocking tasks.
                            let read_res = tokio::time::timeout(remaining, async {
                                let mut limited =
                                    (&mut reader).take((MAX_ALERT_LINE_BYTES + 1) as u64);
                                limited.read_until(b'\n', &mut buf).await
                            })
                            .await;
                            let n = match read_res {
                                Ok(Ok(n)) => n,
                                Ok(Err(_)) => break,
                                Err(_) => {
                                    st.record_rejection();
                                    break;
                                }
                            };
                            if n == 0 {
                                break;
                            }
                            if buf.len() > MAX_ALERT_LINE_BYTES {
                                st.record_rejection();
                                break;
                            }
                            if let Ok(line) = std::str::from_utf8(&buf) {
                                let _ = st.ingest_ndjson_line_async(line).await;
                            } else {
                                st.record_rejection();
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(L2AlertSinkHandle {
        socket_path,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn uds_sink_ingests_valid_ndjson_and_rejects_malformed_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sockdir");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let sock = dir.join("l2-alerts.sock");
        let log = dir.join("l2-alerts.jsonl");
        let snap = dir.join("l2-status.json");
        let state = L2AlertSinkState::new(16, Some(log.clone()), Some(snap.clone()));
        let handle = spawn_l2_alert_sink(sock.clone(), state.clone()).unwrap();

        // Socket permissions must be strictly 0600.
        assert_eq!(
            fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Valid veil-blackhole.alert.v1 line
        let valid = r#"{"schema_version":"veil-blackhole.alert.v1","timestamp_ms":1700000000000,"mode":"live","domain_hash":"0123456789abcdef","apex_hash":"fedcba9876543210","domain":"[redacted]","source_ip":"[redacted]","destination_ip":"[redacted]","reasons":["UniqueSubdomainBurst { unique_count: 24, max: 24 }"],"stateful":{"unique_subdomains":24,"subdomain_bytes":288,"window_queries":24}}"#;
        let mut s = UnixStream::connect(&sock).await.unwrap();
        s.write_all(format!("{valid}\n").as_bytes()).await.unwrap();
        s.write_all(b"{\"schema_version\":\"wrong\",\"reasons\":[]}\n")
            .await
            .unwrap();
        s.shutdown().await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let snapshot = loop {
            let snap_now = state.snapshot();
            if snap_now.received_count >= 1
                && snap_now.rejected_count >= 1
                && log.exists()
                && snap.exists()
            {
                break snap_now;
            }
            if tokio::time::Instant::now() >= deadline {
                break snap_now;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(snapshot.received_count, 1);
        assert_eq!(snapshot.rejected_count, 1);
        assert_eq!(snapshot.io_error_count, 0);
        assert_eq!(snapshot.recent_alerts.len(), 1);
        assert_eq!(snapshot.recent_alerts[0].domain, "[redacted]");
        assert!(log.exists());
        assert!(snap.exists());
        assert_eq!(
            fs::symlink_metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&snap).unwrap().permissions().mode() & 0o777,
            0o600
        );

        handle.shutdown().await;
        assert!(!sock.exists());

        // Symlink socket path must be rejected fail-closed.
        let target = dir.join("dummy");
        fs::write(&target, b"x").unwrap();
        let bad_link = dir.join("link.sock");
        std::os::unix::fs::symlink(&target, &bad_link).unwrap();
        assert!(spawn_l2_alert_sink(bad_link, state.clone()).is_err());

        // Symlink parent directory must be rejected fail-closed.
        let real_parent = tmp.path().join("real_parent");
        fs::create_dir_all(&real_parent).unwrap();
        let sym_parent = tmp.path().join("sym_parent");
        std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();
        assert!(spawn_l2_alert_sink(sym_parent.join("l2.sock"), state).is_err());
    }

    #[tokio::test]
    async fn uds_sink_immediately_rejects_and_disconnects_16kib_without_newline() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sockdir");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let sock = dir.join("l2-alerts.sock");
        let state = L2AlertSinkState::new(16, None, None);
        let handle = spawn_l2_alert_sink(sock.clone(), state.clone()).unwrap();

        let mut s = UnixStream::connect(&sock).await.unwrap();
        // Send 16 KiB with NO newline and intentionally keep the write side open.
        let payload = vec![b'A'; 16 * 1024];
        let _ = s.write_all(&payload).await;

        // Server must immediately reject and close the connection well before READ_TIMEOUT (2s).
        let mut probe = [0u8; 16];
        let eof_res = tokio::time::timeout(Duration::from_millis(500), s.read(&mut probe)).await;
        assert!(
            eof_res.is_ok(),
            "server did not promptly disconnect peer after exceeding line byte limit"
        );
        assert_eq!(eof_res.unwrap().unwrap(), 0, "expected immediate EOF");

        let snap = state.snapshot();
        assert_eq!(snap.received_count, 0);
        assert_eq!(snap.rejected_count, 1);

        handle.shutdown().await;
    }

    #[test]
    fn append_and_atomic_write_enforce_0600_reject_symlinks_and_count_io_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        fs::create_dir_all(&dir).unwrap();

        // Pre-existing permissive file must be tightened to 0600 on append.
        let log = dir.join("l2-alerts.jsonl");
        fs::write(&log, b"").unwrap();
        fs::set_permissions(&log, fs::Permissions::from_mode(0o644)).unwrap();
        append_mode_0600(&log, "line1\n").unwrap();
        assert_eq!(
            fs::symlink_metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Symlink log/snapshot destinations must be rejected and increment io_error_count.
        let decoy = dir.join("decoy");
        fs::write(&decoy, b"orig").unwrap();
        let sym_log = dir.join("sym.jsonl");
        let sym_snap = dir.join("sym.json");
        std::os::unix::fs::symlink(&decoy, &sym_log).unwrap();
        std::os::unix::fs::symlink(&decoy, &sym_snap).unwrap();

        let state = L2AlertSinkState::new(8, Some(sym_log), Some(sym_snap));
        let valid = r#"{"schema_version":"veil-blackhole.alert.v1","timestamp_ms":1700000000000,"mode":"live","domain_hash":"0123456789abcdef","apex_hash":"fedcba9876543210","domain":"[redacted]","source_ip":"[redacted]","destination_ip":"[redacted]","reasons":["Burst"],"stateful":{"unique_subdomains":1,"subdomain_bytes":10,"window_queries":1}}"#;
        state.ingest_ndjson_line(valid).unwrap();
        let snap = state.snapshot();
        assert_eq!(snap.received_count, 1);
        assert_eq!(snap.io_error_count, 2);
        assert_eq!(fs::read(&decoy).unwrap(), b"orig");
    }

    #[tokio::test]
    async fn drop_does_not_unlink_replaced_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sockdir");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let sock = dir.join("l2-alerts.sock");
        let state = L2AlertSinkState::new(8, None, None);
        let handle = spawn_l2_alert_sink(sock.clone(), state).unwrap();

        // Replace socket path with a regular file before Drop runs.
        fs::remove_file(&sock).unwrap();
        fs::write(&sock, b"regular-file").unwrap();
        drop(handle);

        // Drop must verify symlink_metadata().is_socket() and refuse to delete regular files.
        assert!(sock.is_file());
        assert_eq!(fs::read(&sock).unwrap(), b"regular-file");
    }

    #[tokio::test]
    async fn audit_log_writes_reserialized_canonical_json_without_raw_extra_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("l2-alerts.jsonl");
        let state = L2AlertSinkState::new(8, Some(log.clone()), None);

        // Input includes extra whitespace and an unmodeled extra field that must not pass raw
        // into the audit log.
        let non_canonical = r#"  {  "schema_version": "veil-blackhole.alert.v1", "extra_untrusted": "drop-me", "timestamp_ms": 1700000000001, "mode": "live", "domain_hash": "0123456789abcdef", "apex_hash": "fedcba9876543210", "domain": "[redacted]", "source_ip": "[redacted]", "destination_ip": "[redacted]", "reasons": ["Burst"], "stateful": {"unique_subdomains": 1, "subdomain_bytes": 10, "window_queries": 1} }  "#;
        let parsed = state.ingest_ndjson_line_async(non_canonical).await.unwrap();
        let written = fs::read_to_string(&log).unwrap();
        let expected = format!("{}\n", serde_json::to_string(&parsed).unwrap());
        assert_eq!(written, expected);
        assert!(!written.contains("extra_untrusted"));
        assert_eq!(
            state.persist_sem.available_permits(),
            MAX_CONCURRENT_SENDERS
        );
    }
}
