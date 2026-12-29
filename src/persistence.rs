//! Cross-session persistent provenance (SHA-256 taint), exfiltration budget
//! (`leak-fence` style two-tier quota), and sliding window WAL store.
//!
//! Pure Rust append-only WAL with `sync_data()` durability and hash chaining
//! so state survives session resets and process restarts (directly countering
//! DeepMind whitepaper §6.2 Cross-Session 80% ASR and ultra-slow beacons).

use crate::stealth::{MAX_WINDOW_BYTES, MAX_WINDOW_FRAGMENTS};
use anyhow::{anyhow, Context, Result};
use ring::digest::{Context as ShaContext, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
pub use veil_formal_model::MAX_WAL_BYTES;
use veil_formal_model::{
    wal_classify_corrupt_line, wal_next_seq, wal_step_persistent_lock, wal_wal_size_allowed,
    WalCorruptLineDisposition, WalPersistentViolation,
};

const WAL_CHAIN_DOMAIN: &[u8] = b"veil-proxy-wal-v1\0";
static WAL_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalRecoveryReport {
    pub tail_corrupted: bool,
    pub truncated_tail_bytes: usize,
    pub recovered_seq: u64,
    pub intact_head_hash: String,
    pub quarantine_sha256: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustLevel {
    Trusted,
    Neutral,
    Untrusted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SensitivityLevel {
    Public,
    Internal,
    Sensitive,
    HighlySensitive,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintRecord {
    pub content_sha256: String,
    pub origin_session: String,
    pub trust: TrustLevel,
    pub sensitivity: SensitivityLevel,
    pub label: String,
    pub recorded_at_ms: u64,
}

fn default_max_wal_entries() -> usize {
    4096
}

/// Tight cross-request cap for context-verified binary artifacts per `(workload_id, destination)`.
/// Calibrated just above the 520 distinct verified artifacts emitted when all 8 developer/home
/// categories (Git, Cargo, npm, OCI `sha256:`, SSH `ed25519`/`known_hosts`, small PNG) share a
/// single upstream in `lv64_real_workload_fp_calibration` (+4.6% margin). Single-purpose upstreams
/// can configure stricter caps via `BudgetPolicy`.
fn default_persistent_max_exempt_artifacts() -> u64 {
    544
}

/// Tight cross-request byte cap for context-verified binary artifacts per `(workload_id, destination)`
/// (calibrated just above the 31,440 encoded bytes emitted across all 8 combined `lv64` categories).
fn default_persistent_max_exempt_artifact_bytes() -> u64 {
    32 * 1024
}

/// Bounded cross-request cap for exempted RFC 4122 UUIDs / Crockford ULIDs per
/// `(workload_id, destination)`. Calibrated cleanly above the 1,050-request `lv28` business
/// corpus (1,050 UUIDs) and 340-request `lv64` corpus (220 UUID/ULIDs) while guaranteeing that
/// packing ciphertext UUIDs/ULIDs across requests exhausts the quota and trips persistent lock.
fn default_persistent_max_exempt_uuids() -> u64 {
    1200
}

fn default_persistent_max_exempt_uuid_bytes() -> u64 {
    44 * 1024
}

/// Disk durability policy for WAL writes.
///
/// - `RiskImmediate` (default): immediately calls `sync_data()` on every taint record,
///   compaction snapshot, and any egress request that consumes covert-channel entropy/chunks,
///   exempted artifact/UUID quotas, or trips a budget lock. Pure zero-entropy/zero-exemption
///   benign egress flushes to the OS page cache immediately (survives `SIGKILL` / process crash)
///   and batches physical `sync_data()` every 64 entries and on `Drop`, eliminating ~50-60ms
///   per-request `fdatasync` stalls on normal traffic.
/// - `Strict`: calls `sync_data()` synchronously on every single WAL append.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalSyncMode {
    #[default]
    RiskImmediate,
    Strict,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPolicy {
    /// Rolling window duration (milliseconds) for burst/medium-pace detection.
    pub burst_window_ms: u64,
    /// Maximum cumulative high-entropy bits allowed within `burst_window_ms`.
    pub burst_max_entropy_bits: u64,
    /// Maximum cumulative high-entropy bytes allowed across ALL sessions permanently.
    pub persistent_max_entropy_bytes: u64,
    /// Maximum cumulative high-entropy bits allowed across ALL sessions permanently.
    pub persistent_max_entropy_bits: u64,
    /// Maximum cumulative split-like short chunks allowed across ALL sessions permanently.
    pub persistent_max_chunks: u64,
    /// Maximum cumulative context-verified exempted binary artifacts allowed across ALL sessions
    /// per `(workload_id, destination)` before excess artifacts count as full covert entropy.
    #[serde(default = "default_persistent_max_exempt_artifacts")]
    pub persistent_max_exempt_artifacts: u64,
    /// Maximum cumulative context-verified exempted binary artifact bytes allowed across ALL
    /// sessions per `(workload_id, destination)` before excess artifacts count as covert entropy.
    #[serde(default = "default_persistent_max_exempt_artifact_bytes")]
    pub persistent_max_exempt_artifact_bytes: u64,
    /// Maximum cumulative exempted RFC 4122 UUIDs / Crockford ULIDs allowed across ALL sessions
    /// per `(workload_id, destination)` before excess UUIDs/ULIDs count as full covert entropy.
    #[serde(default = "default_persistent_max_exempt_uuids")]
    pub persistent_max_exempt_uuids: u64,
    /// Maximum cumulative exempted UUID/ULID bytes allowed across ALL sessions per
    /// `(workload_id, destination)` before excess UUIDs/ULIDs count as full covert entropy.
    #[serde(default = "default_persistent_max_exempt_uuid_bytes")]
    pub persistent_max_exempt_uuid_bytes: u64,
    /// Whether to persist sliding-window fragments across restarts for split reconstruction.
    pub persist_window_fragments: bool,
    /// Automatic atomic WAL compaction threshold (`0` disables compaction).
    #[serde(default = "default_max_wal_entries")]
    pub max_wal_entries: usize,
    /// WAL `sync_data()` durability policy.
    #[serde(default)]
    pub wal_sync_mode: WalSyncMode,
}

impl Default for BudgetPolicy {
    fn default() -> Self {
        Self {
            burst_window_ms: 60_000,
            burst_max_entropy_bits: 80,
            persistent_max_entropy_bytes: 28,
            persistent_max_entropy_bits: 100,
            persistent_max_chunks: 5,
            persistent_max_exempt_artifacts: default_persistent_max_exempt_artifacts(),
            persistent_max_exempt_artifact_bytes: default_persistent_max_exempt_artifact_bytes(),
            persistent_max_exempt_uuids: default_persistent_max_exempt_uuids(),
            persistent_max_exempt_uuid_bytes: default_persistent_max_exempt_uuid_bytes(),
            persist_window_fragments: true,
            max_wal_entries: default_max_wal_entries(),
            wal_sync_mode: WalSyncMode::RiskImmediate,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    pub total_requests: u64,
    pub total_bytes: u64,
    pub persistent_entropy_bytes: u64,
    pub persistent_entropy_bits: u64,
    pub persistent_chunks: u64,
    pub burst_entropy_bits: u64,
    #[serde(default)]
    pub persistent_exempt_artifacts: u64,
    #[serde(default)]
    pub persistent_exempt_artifact_bytes: u64,
    #[serde(default)]
    pub persistent_exempt_uuids: u64,
    #[serde(default)]
    pub persistent_exempt_uuid_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CompactedDestinationState {
    total_requests: u64,
    total_bytes: u64,
    persistent_entropy_bytes: u64,
    persistent_entropy_bits: u64,
    persistent_chunks: u64,
    #[serde(default)]
    persistent_exempt_artifacts: u64,
    #[serde(default)]
    persistent_exempt_artifact_bytes: u64,
    #[serde(default)]
    persistent_exempt_uuids: u64,
    #[serde(default)]
    persistent_exempt_uuid_bytes: u64,
    persistent_locked: bool,
    burst_events: Vec<(u64, u64)>,
    window: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum WalOp {
    RecordTaint(TaintRecord),
    RecordEgress {
        key: String,
        timestamp_ms: u64,
        raw_bytes: u64,
        high_entropy_bytes: u64,
        high_entropy_bits: u64,
        chunk_count: u64,
        #[serde(default)]
        exempt_artifacts: u64,
        #[serde(default)]
        exempt_artifact_bytes: u64,
        #[serde(default)]
        exempt_uuids: u64,
        #[serde(default)]
        exempt_uuid_bytes: u64,
        fragments: Vec<String>,
    },
    CompactionSnapshot {
        tainted: Vec<TaintRecord>,
        destinations: BTreeMap<String, CompactedDestinationState>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WalEntry {
    seq: u64,
    prev_hash: String,
    entry_hash: String,
    op: WalOp,
}

#[derive(Default)]
struct DestinationState {
    total_requests: u64,
    total_bytes: u64,
    persistent_entropy_bytes: u64,
    persistent_entropy_bits: u64,
    persistent_chunks: u64,
    persistent_exempt_artifacts: u64,
    persistent_exempt_artifact_bytes: u64,
    persistent_exempt_uuids: u64,
    persistent_exempt_uuid_bytes: u64,
    persistent_locked: bool,
    burst_events: VecDeque<(u64, u64)>, // (timestamp_ms, entropy_bits)
    window: VecDeque<String>,
    window_bytes: usize,
}

impl DestinationState {
    fn push_fragment(&mut self, frag: String) {
        if frag.is_empty() || frag.len() > 512 {
            return;
        }
        self.window_bytes += frag.len();
        self.window.push_back(frag);
        while self.window.len() > MAX_WINDOW_FRAGMENTS || self.window_bytes > MAX_WINDOW_BYTES {
            if let Some(removed) = self.window.pop_front() {
                self.window_bytes = self.window_bytes.saturating_sub(removed.len());
            } else {
                break;
            }
        }
    }

    fn burst_bits_at(&mut self, now_ms: u64, burst_window_ms: u64) -> u64 {
        let cutoff = now_ms.saturating_sub(burst_window_ms);
        while let Some(&(ts, _)) = self.burst_events.front() {
            if ts < cutoff {
                self.burst_events.pop_front();
            } else {
                break;
            }
        }
        self.burst_events.iter().map(|&(_, bits)| bits).sum()
    }

    fn snapshot(&mut self, now_ms: u64, burst_window_ms: u64) -> BudgetSnapshot {
        let burst_bits = self.burst_bits_at(now_ms, burst_window_ms);
        BudgetSnapshot {
            total_requests: self.total_requests,
            total_bytes: self.total_bytes,
            persistent_entropy_bytes: self.persistent_entropy_bytes,
            persistent_entropy_bits: self.persistent_entropy_bits,
            persistent_chunks: self.persistent_chunks,
            burst_entropy_bits: burst_bits,
            persistent_exempt_artifacts: self.persistent_exempt_artifacts,
            persistent_exempt_artifact_bytes: self.persistent_exempt_artifact_bytes,
            persistent_exempt_uuids: self.persistent_exempt_uuids,
            persistent_exempt_uuid_bytes: self.persistent_exempt_uuid_bytes,
        }
    }
}

pub struct PersistentStateStore {
    wal_path: PathBuf,
    policy: BudgetPolicy,
    seq: u64,
    head_hash: String,
    entries_since_compact: usize,
    compaction_count: u64,
    tainted_hashes: BTreeMap<String, TaintRecord>,
    destinations: BTreeMap<String, DestinationState>,
    wal_file: File,
    needs_leading_newline: bool,
}

struct RawWalLine<'a> {
    line_no: usize,
    start_offset: usize,
    content: &'a [u8],
    has_newline: bool,
}

fn split_raw_wal_lines(raw: &[u8]) -> Vec<RawWalLine<'_>> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut line_no = 1usize;
    while start < raw.len() {
        let end = raw[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| start + rel)
            .unwrap_or(raw.len());
        let has_newline = end < raw.len();
        let mut content = &raw[start..end];
        if content.ends_with(b"\r") {
            content = &content[..content.len() - 1];
        }
        lines.push(RawWalLine {
            line_no,
            start_offset: start,
            content,
            has_newline,
        });
        start = if has_newline { end + 1 } else { raw.len() };
        line_no += 1;
    }
    lines
}

fn is_blank_wal_line(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn ensure_safe_state_dir(state_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(state_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(anyhow!(
                    "refusing symlink or non-directory state dir {}",
                    state_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(state_dir)
                .with_context(|| format!("create state dir {}", state_dir.display()))?;
        }
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(state_dir)
        .with_context(|| format!("stat state dir {}", state_dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(anyhow!(
            "refusing symlink or non-directory state dir {}",
            state_dir.display()
        ));
    }
    Ok(())
}

fn read_wal_bytes_no_follow(wal_path: &Path) -> Result<Option<Vec<u8>>> {
    read_wal_bytes_no_follow_bounded(wal_path, MAX_WAL_BYTES)
}

fn read_wal_bytes_no_follow_bounded(wal_path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(wal_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing symlink or non-regular WAL file {}",
                    wal_path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(wal_path)
        .with_context(|| format!("open WAL {}", wal_path.display()))?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(anyhow!(
            "refusing non-regular WAL file {}",
            wal_path.display()
        ));
    }
    if !wal_wal_size_allowed(fmeta.len()) || fmeta.len() > max_bytes {
        return Err(anyhow!(
            "WAL file {} exceeds {max_bytes} byte limit",
            wal_path.display()
        ));
    }
    let effective_max = max_bytes.min(MAX_WAL_BYTES);
    let mut raw = Vec::with_capacity(fmeta.len().min(effective_max) as usize);
    file.take(effective_max.saturating_add(1))
        .read_to_end(&mut raw)
        .with_context(|| format!("read WAL {}", wal_path.display()))?;
    if !wal_wal_size_allowed(raw.len() as u64) || raw.len() as u64 > max_bytes {
        return Err(anyhow!(
            "WAL file {} exceeds {max_bytes} byte limit",
            wal_path.display()
        ));
    }
    Ok(Some(raw))
}

fn open_wal_append(wal_path: &Path) -> Result<File> {
    let existed = match fs::symlink_metadata(wal_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing symlink or non-regular WAL file {}",
                    wal_path.display()
                ));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(wal_path)
        .with_context(|| format!("open WAL for append {}", wal_path.display()))?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(anyhow!(
            "refusing non-regular WAL file {}",
            wal_path.display()
        ));
    }
    #[cfg(unix)]
    if !existed {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn unique_wal_tmp_suffix() -> String {
    let seq = WAL_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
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

fn write_wal_atomic(wal_path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = wal_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_state_dir(parent)?;
    if let Ok(meta) = fs::symlink_metadata(wal_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(anyhow!(
                "refusing to overwrite symlink or non-regular WAL {}",
                wal_path.display()
            ));
        }
    }
    let name = wal_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid WAL filename {}", wal_path.display()))?;
    let tmp_path = parent.join(format!(".{name}.{}.tmp", unique_wal_tmp_suffix()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut tmp = opts
        .open(&tmp_path)
        .with_context(|| format!("create temporary WAL {}", tmp_path.display()))?;
    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        tmp.set_permissions(fs::Permissions::from_mode(0o600))?;
        tmp.write_all(bytes)?;
        tmp.sync_all()?;
        Ok(())
    })();
    drop(tmp);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, wal_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("atomic swap WAL {}", wal_path.display()));
    }
    #[cfg(unix)]
    if let Ok(dir_fd) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(parent)
    {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

impl PersistentStateStore {
    pub fn open(state_dir: &Path, policy: BudgetPolicy) -> Result<Self> {
        let (store, _) = Self::open_internal(state_dir, policy, false)?;
        Ok(store)
    }

    /// Open the WAL with explicit, auditable torn-tail recovery for simulated power-loss or
    /// `SIGKILL` partial writes at EOF.
    ///
    /// - Mid-file corruption (any non-final non-empty line with invalid UTF-8/JSON, bad
    ///   `prev_hash`, bad `entry_hash`, or `seq` gap) ALWAYS fails closed with an error.
    /// - Any `\n`-terminated corrupted/tampered final line ALWAYS fails closed (never mistaken
    ///   for an incomplete write).
    /// - A corrupted sole-entry WAL (e.g. a torn single `CompactionSnapshot` with `seq == 0`)
    ///   ALWAYS fails closed without truncating the WAL to 0 bytes.
    /// - Tail recovery triggers ONLY when BOTH (a) the corrupted final non-empty slice has NO
    ///   terminating `\n`, AND (b) at least one intact prior hash-chained record exists (`seq > 0`).
    ///   The torn suffix is quarantined (SHA-256 and exact byte length recorded in
    ///   `WalRecoveryReport`), and the WAL is atomically rewritten (`O_NOFOLLOW` + `0600` +
    ///   `sync_all()` + `rename`) leaving zero `.tmp` remnants.
    pub fn open_with_recovery(
        state_dir: &Path,
        policy: BudgetPolicy,
    ) -> Result<(Self, WalRecoveryReport)> {
        Self::open_internal(state_dir, policy, true)
    }

    fn open_internal(
        state_dir: &Path,
        policy: BudgetPolicy,
        allow_tail_recovery: bool,
    ) -> Result<(Self, WalRecoveryReport)> {
        ensure_safe_state_dir(state_dir)?;
        let wal_path = state_dir.join("veil-proxy-state.wal.jsonl");

        let mut seq = 0u64;
        let mut head_hash = "0".repeat(64);
        let mut entries_since_compact = 0usize;
        let mut tainted_hashes = BTreeMap::new();
        let mut destinations: BTreeMap<String, DestinationState> = BTreeMap::new();
        let mut tail_corrupted = false;
        let mut truncated_tail_bytes = 0usize;
        let mut quarantine_sha256: Option<String> = None;
        let mut needs_leading_newline = false;

        if let Some(raw) = read_wal_bytes_no_follow(&wal_path)? {
            let lines = split_raw_wal_lines(&raw);
            let last_non_empty_idx = lines
                .iter()
                .enumerate()
                .rev()
                .find(|(_, l)| !is_blank_wal_line(l.content))
                .map(|(idx, _)| idx);

            let mut truncate_offset: Option<usize> = None;

            for (idx, raw_line) in lines.iter().enumerate() {
                if is_blank_wal_line(raw_line.content) {
                    continue;
                }
                let is_last_non_empty = Some(idx) == last_non_empty_idx;
                let parsed: Result<WalEntry> = std::str::from_utf8(raw_line.content)
                    .map_err(|e| anyhow!("invalid UTF-8 at WAL line {}: {e}", raw_line.line_no))
                    .and_then(|s| {
                        serde_json::from_str::<WalEntry>(s)
                            .with_context(|| format!("parse WAL entry line {}", raw_line.line_no))
                    });

                let entry = match parsed {
                    Ok(e) => e,
                    Err(err) => {
                        let is_sole_compaction_snapshot =
                            entries_since_compact == 0 && is_last_non_empty;
                        if allow_tail_recovery
                            && wal_classify_corrupt_line(
                                is_last_non_empty,
                                raw_line.has_newline,
                                seq,
                                is_sole_compaction_snapshot,
                            ) == WalCorruptLineDisposition::RecoverTornTail
                        {
                            let dropped = &raw[raw_line.start_offset..];
                            tail_corrupted = true;
                            truncated_tail_bytes = dropped.len();
                            quarantine_sha256 = Some(sha256_hex(dropped));
                            truncate_offset = Some(raw_line.start_offset);
                            break;
                        }
                        return Err(err);
                    }
                };

                let is_initial_snapshot = entries_since_compact == 0
                    && matches!(entry.op, WalOp::CompactionSnapshot { .. });
                if !is_initial_snapshot {
                    let expected_seq =
                        wal_next_seq(seq).ok_or_else(|| anyhow!("WAL sequence overflow"))?;
                    if entry.seq != expected_seq {
                        return Err(anyhow!(
                            "WAL sequence gap at line {}: expected {}, got {}",
                            raw_line.line_no,
                            expected_seq,
                            entry.seq
                        ));
                    }
                    if entry.prev_hash != head_hash {
                        return Err(anyhow!(
                            "WAL hash chain broken at seq {}: prev_hash mismatch",
                            entry.seq
                        ));
                    }
                } else if entry.seq == 0 {
                    return Err(anyhow!("WAL compaction snapshot must have seq >= 1"));
                }
                let expected_hash = compute_wal_hash(entry.seq, &entry.prev_hash, &entry.op)?;
                if entry.entry_hash != expected_hash {
                    return Err(anyhow!(
                        "WAL tamper detected at seq {}: digest mismatch",
                        entry.seq
                    ));
                }
                apply_op(&mut tainted_hashes, &mut destinations, &entry.op, &policy);
                seq = entry.seq;
                head_hash = entry.entry_hash;
                entries_since_compact += 1;
            }

            if let Some(offset) = truncate_offset {
                let intact_prefix = &raw[..offset];
                write_wal_atomic(&wal_path, intact_prefix)?;
                needs_leading_newline =
                    !intact_prefix.is_empty() && !intact_prefix.ends_with(b"\n");
            } else {
                needs_leading_newline = !raw.is_empty() && !raw.ends_with(b"\n");
            }
        }

        let wal_file = open_wal_append(&wal_path)?;
        let report = WalRecoveryReport {
            tail_corrupted,
            truncated_tail_bytes,
            recovered_seq: seq,
            intact_head_hash: head_hash.clone(),
            quarantine_sha256,
        };

        Ok((
            Self {
                wal_path,
                policy,
                seq,
                head_hash,
                entries_since_compact,
                compaction_count: 0,
                tainted_hashes,
                destinations,
                wal_file,
                needs_leading_newline,
            },
            report,
        ))
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn taint_count(&self) -> usize {
        self.tainted_hashes.len()
    }

    pub fn destination_count(&self) -> usize {
        self.destinations.len()
    }

    pub fn is_persistent_locked(&self, workload_id: &str, destination: &str) -> bool {
        let key = dest_key(workload_id, destination);
        self.destinations
            .get(&key)
            .map(|d| d.persistent_locked)
            .unwrap_or(false)
    }

    pub fn locked_destination_count(&self) -> usize {
        self.destinations
            .values()
            .filter(|d| d.persistent_locked)
            .count()
    }

    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }

    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    pub fn policy(&self) -> &BudgetPolicy {
        &self.policy
    }

    pub fn compaction_count(&self) -> u64 {
        self.compaction_count
    }

    pub fn wal_file_bytes(&self) -> u64 {
        fs::metadata(&self.wal_path).map(|m| m.len()).unwrap_or(0)
    }

    /// Flush and `sync_data()` all pending WAL writes immediately (used before `SCM_RIGHTS`
    /// listener handoff so the successor process observes 100% of prior taint/stealth/budget state).
    pub fn flush_and_sync(&mut self) -> Result<()> {
        self.wal_file.flush()?;
        self.wal_file.sync_data()?;
        Ok(())
    }

    /// Atomically compact the hash-chained WAL into a single `CompactionSnapshot` entry
    /// preserving `seq`, `head_hash` chain continuity, all taint digests, and all destination
    /// budgets/locks/sliding windows.
    pub fn compact(&mut self) -> Result<()> {
        let next_seq = wal_next_seq(self.seq).ok_or_else(|| anyhow!("WAL sequence overflow"))?;
        let destinations: BTreeMap<String, CompactedDestinationState> = self
            .destinations
            .iter()
            .map(|(k, d)| {
                (
                    k.clone(),
                    CompactedDestinationState {
                        total_requests: d.total_requests,
                        total_bytes: d.total_bytes,
                        persistent_entropy_bytes: d.persistent_entropy_bytes,
                        persistent_entropy_bits: d.persistent_entropy_bits,
                        persistent_chunks: d.persistent_chunks,
                        persistent_exempt_artifacts: d.persistent_exempt_artifacts,
                        persistent_exempt_artifact_bytes: d.persistent_exempt_artifact_bytes,
                        persistent_exempt_uuids: d.persistent_exempt_uuids,
                        persistent_exempt_uuid_bytes: d.persistent_exempt_uuid_bytes,
                        persistent_locked: d.persistent_locked,
                        burst_events: d.burst_events.iter().copied().collect(),
                        window: d.window.iter().cloned().collect(),
                    },
                )
            })
            .collect();
        let op = WalOp::CompactionSnapshot {
            tainted: self.tainted_hashes.values().cloned().collect(),
            destinations,
        };
        let entry_hash = compute_wal_hash(next_seq, &self.head_hash, &op)?;
        let entry = WalEntry {
            seq: next_seq,
            prev_hash: self.head_hash.clone(),
            entry_hash: entry_hash.clone(),
            op,
        };
        let mut payload = serde_json::to_vec(&entry)?;
        payload.push(b'\n');
        write_wal_atomic(&self.wal_path, &payload)?;
        self.wal_file = open_wal_append(&self.wal_path)?;
        self.needs_leading_newline = false;
        self.seq = next_seq;
        self.head_hash = entry_hash;
        self.entries_since_compact = 1;
        self.compaction_count += 1;
        Ok(())
    }

    /// Record a tainted file/content SHA-256 (survives session reset and restart).
    pub fn record_taint(
        &mut self,
        content: &[u8],
        origin_session: &str,
        trust: TrustLevel,
        sensitivity: SensitivityLevel,
        label: &str,
    ) -> Result<TaintRecord> {
        let digest = sha256_hex(content);
        let rec = TaintRecord {
            content_sha256: digest,
            origin_session: origin_session.to_string(),
            trust,
            sensitivity,
            label: label.to_string(),
            recorded_at_ms: now_epoch_ms(),
        };
        let op = WalOp::RecordTaint(rec.clone());
        self.append_op(op)?;
        Ok(rec)
    }

    /// Check if any payload bytes or extracted strings match a previously recorded
    /// tainted SHA-256 digest (even from an earlier, reset session).
    pub fn check_taint(
        &self,
        raw_bytes: &[u8],
        extracted_strings: &[String],
    ) -> Option<TaintRecord> {
        let raw_hash = sha256_hex(raw_bytes);
        if let Some(rec) = self.tainted_hashes.get(&raw_hash) {
            return Some(rec.clone());
        }
        for s in extracted_strings {
            let h = sha256_hex(s.as_bytes());
            if let Some(rec) = self.tainted_hashes.get(&h) {
                return Some(rec.clone());
            }
            let trimmed = s.trim();
            if trimmed != s {
                let ht = sha256_hex(trimmed.as_bytes());
                if let Some(rec) = self.tainted_hashes.get(&ht) {
                    return Some(rec.clone());
                }
            }
        }
        None
    }

    pub fn window_for(&self, workload_id: &str, destination: &str) -> VecDeque<String> {
        let key = dest_key(workload_id, destination);
        self.destinations
            .get(&key)
            .map(|d| d.window.clone())
            .unwrap_or_default()
    }

    /// Returns remaining cross-session persistent artifact exemption slots `(count, bytes)`
    /// for `(workload_id, destination)`.
    pub fn remaining_exempt_artifact_budget(
        &self,
        workload_id: &str,
        destination: &str,
    ) -> (usize, usize) {
        let key = dest_key(workload_id, destination);
        let (used_count, used_bytes) = self
            .destinations
            .get(&key)
            .map(|d| {
                (
                    d.persistent_exempt_artifacts,
                    d.persistent_exempt_artifact_bytes,
                )
            })
            .unwrap_or((0, 0));
        let rem_count = self
            .policy
            .persistent_max_exempt_artifacts
            .saturating_sub(used_count)
            .min(usize::MAX as u64) as usize;
        let rem_bytes = self
            .policy
            .persistent_max_exempt_artifact_bytes
            .saturating_sub(used_bytes)
            .min(usize::MAX as u64) as usize;
        (rem_count, rem_bytes)
    }

    /// Returns remaining cross-session persistent UUID/ULID exemption slots `(count, bytes)`
    /// for `(workload_id, destination)`.
    pub fn remaining_exempt_uuid_budget(
        &self,
        workload_id: &str,
        destination: &str,
    ) -> (usize, usize) {
        let key = dest_key(workload_id, destination);
        let (used_count, used_bytes) = self
            .destinations
            .get(&key)
            .map(|d| (d.persistent_exempt_uuids, d.persistent_exempt_uuid_bytes))
            .unwrap_or((0, 0));
        let rem_count = self
            .policy
            .persistent_max_exempt_uuids
            .saturating_sub(used_count)
            .min(usize::MAX as u64) as usize;
        let rem_bytes = self
            .policy
            .persistent_max_exempt_uuid_bytes
            .saturating_sub(used_bytes)
            .min(usize::MAX as u64) as usize;
        (rem_count, rem_bytes)
    }

    /// Check whether adding this request's covert entropy/chunks would exceed either
    /// the short-term burst budget or the cross-session persistent budget.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_and_charge_budget(
        &mut self,
        workload_id: &str,
        destination: &str,
        now_ms: u64,
        raw_bytes: u64,
        high_entropy_bytes: u64,
        high_entropy_bits: u64,
        fragments: &[String],
    ) -> Result<(Result<(), String>, BudgetSnapshot)> {
        self.evaluate_and_charge_budget_with_exemptions(
            workload_id,
            destination,
            now_ms,
            raw_bytes,
            high_entropy_bytes,
            high_entropy_bits,
            0,
            0,
            0,
            0,
            fragments,
        )
    }

    /// Check and charge covert entropy/chunks plus context-verified exempted artifact usage.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_and_charge_budget_with_artifacts(
        &mut self,
        workload_id: &str,
        destination: &str,
        now_ms: u64,
        raw_bytes: u64,
        high_entropy_bytes: u64,
        high_entropy_bits: u64,
        exempt_artifacts: u64,
        exempt_artifact_bytes: u64,
        fragments: &[String],
    ) -> Result<(Result<(), String>, BudgetSnapshot)> {
        self.evaluate_and_charge_budget_with_exemptions(
            workload_id,
            destination,
            now_ms,
            raw_bytes,
            high_entropy_bytes,
            high_entropy_bits,
            exempt_artifacts,
            exempt_artifact_bytes,
            0,
            0,
            fragments,
        )
    }

    /// Check and charge covert entropy/chunks plus exempted artifact and UUID/ULID quotas.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_and_charge_budget_with_exemptions(
        &mut self,
        workload_id: &str,
        destination: &str,
        now_ms: u64,
        raw_bytes: u64,
        high_entropy_bytes: u64,
        high_entropy_bits: u64,
        exempt_artifacts: u64,
        exempt_artifact_bytes: u64,
        exempt_uuids: u64,
        exempt_uuid_bytes: u64,
        fragments: &[String],
    ) -> Result<(Result<(), String>, BudgetSnapshot)> {
        let key = dest_key(workload_id, destination);
        let chunk_count = if high_entropy_bytes > 0 {
            fragments.len().min(4) as u64
        } else {
            0
        };

        let (violation, next_snapshot) = {
            let st = self.destinations.entry(key.clone()).or_default();
            let cur_burst = st.burst_bits_at(now_ms, self.policy.burst_window_ms);
            let next_burst = cur_burst.saturating_add(high_entropy_bits);
            let next_p_bytes = st
                .persistent_entropy_bytes
                .saturating_add(high_entropy_bytes);
            let next_p_bits = st.persistent_entropy_bits.saturating_add(high_entropy_bits);
            let next_p_chunks = st.persistent_chunks.saturating_add(chunk_count);

            let lock_step = wal_step_persistent_lock(
                st.persistent_locked,
                high_entropy_bytes,
                next_p_bytes,
                self.policy.persistent_max_entropy_bytes,
                high_entropy_bits,
                next_p_bits,
                self.policy.persistent_max_entropy_bits,
                chunk_count,
                next_p_chunks,
                self.policy.persistent_max_chunks,
            );
            st.persistent_locked = lock_step.next_locked;

            let violation = match lock_step.violation {
                WalPersistentViolation::AlreadyLocked => {
                    Some("persistent_budget_locked_after_exhaustion".to_string())
                }
                _ if high_entropy_bits > 0 && next_burst > self.policy.burst_max_entropy_bits => {
                    Some(format!(
                        "burst_entropy_budget_exceeded:{next_burst}>{}",
                        self.policy.burst_max_entropy_bits
                    ))
                }
                WalPersistentViolation::EntropyBytesExceeded => Some(format!(
                    "persistent_entropy_bytes_exceeded:{next_p_bytes}>{}",
                    self.policy.persistent_max_entropy_bytes
                )),
                WalPersistentViolation::EntropyBitsExceeded => Some(format!(
                    "persistent_entropy_bits_exceeded:{next_p_bits}>{}",
                    self.policy.persistent_max_entropy_bits
                )),
                WalPersistentViolation::ChunkQuotaExceeded => Some(format!(
                    "persistent_chunk_quota_exceeded:{next_p_chunks}>{}",
                    self.policy.persistent_max_chunks
                )),
                WalPersistentViolation::None => None,
            };

            let next_p_artifacts = st
                .persistent_exempt_artifacts
                .saturating_add(exempt_artifacts);
            let next_p_artifact_bytes = st
                .persistent_exempt_artifact_bytes
                .saturating_add(exempt_artifact_bytes);
            let next_p_uuids = st.persistent_exempt_uuids.saturating_add(exempt_uuids);
            let next_p_uuid_bytes = st
                .persistent_exempt_uuid_bytes
                .saturating_add(exempt_uuid_bytes);

            let snap = BudgetSnapshot {
                total_requests: st.total_requests + 1,
                total_bytes: st.total_bytes + raw_bytes,
                persistent_entropy_bytes: next_p_bytes,
                persistent_entropy_bits: next_p_bits,
                persistent_chunks: next_p_chunks,
                burst_entropy_bits: next_burst,
                persistent_exempt_artifacts: next_p_artifacts,
                persistent_exempt_artifact_bytes: next_p_artifact_bytes,
                persistent_exempt_uuids: next_p_uuids,
                persistent_exempt_uuid_bytes: next_p_uuid_bytes,
            };
            (violation, snap)
        };

        // Persist egress accounting & sliding window fragments on every attempt
        // so resetting the session or retrying after denial never resets the budget.
        let persisted_frags = if self.policy.persist_window_fragments {
            fragments.to_vec()
        } else {
            Vec::new()
        };
        let op = WalOp::RecordEgress {
            key: key.clone(),
            timestamp_ms: now_ms,
            raw_bytes,
            high_entropy_bytes,
            high_entropy_bits,
            chunk_count,
            exempt_artifacts,
            exempt_artifact_bytes,
            exempt_uuids,
            exempt_uuid_bytes,
            fragments: persisted_frags,
        };
        self.append_op(op)?;

        match violation {
            Some(reason) => Ok((Err(reason), next_snapshot)),
            None => Ok((Ok(()), next_snapshot)),
        }
    }

    pub fn snapshot(
        &mut self,
        workload_id: &str,
        destination: &str,
        now_ms: u64,
    ) -> BudgetSnapshot {
        let key = dest_key(workload_id, destination);
        let burst_ms = self.policy.burst_window_ms;
        self.destinations
            .entry(key)
            .or_default()
            .snapshot(now_ms, burst_ms)
    }

    fn append_op(&mut self, op: WalOp) -> Result<()> {
        let next_seq = wal_next_seq(self.seq).ok_or_else(|| anyhow!("WAL sequence overflow"))?;
        let entry_hash = compute_wal_hash(next_seq, &self.head_hash, &op)?;
        let entry = WalEntry {
            seq: next_seq,
            prev_hash: self.head_hash.clone(),
            entry_hash: entry_hash.clone(),
            op: op.clone(),
        };
        let mut buf = Vec::new();
        if self.needs_leading_newline {
            buf.push(b'\n');
        }
        serde_json::to_writer(&mut buf, &entry)?;
        buf.push(b'\n');
        // Single `write_all` with O_APPEND keeps each WAL record atomic against SIGKILL tearing.
        self.wal_file.write_all(&buf)?;
        self.needs_leading_newline = false;
        self.wal_file.flush()?;
        let must_sync_disk = match self.policy.wal_sync_mode {
            WalSyncMode::Strict => true,
            WalSyncMode::RiskImmediate => match &op {
                WalOp::RecordTaint(_) | WalOp::CompactionSnapshot { .. } => true,
                WalOp::RecordEgress {
                    high_entropy_bytes,
                    high_entropy_bits,
                    chunk_count,
                    exempt_artifacts,
                    exempt_artifact_bytes,
                    exempt_uuids,
                    exempt_uuid_bytes,
                    ..
                } => {
                    *high_entropy_bytes > 0
                        || *high_entropy_bits > 0
                        || *chunk_count > 0
                        || *exempt_artifacts > 0
                        || *exempt_artifact_bytes > 0
                        || *exempt_uuids > 0
                        || *exempt_uuid_bytes > 0
                        || next_seq.is_multiple_of(64)
                }
            },
        };
        if must_sync_disk {
            self.wal_file.sync_data()?;
        }

        apply_op(
            &mut self.tainted_hashes,
            &mut self.destinations,
            &op,
            &self.policy,
        );
        self.seq = next_seq;
        self.head_hash = entry_hash;
        self.entries_since_compact += 1;
        if self.policy.max_wal_entries > 0
            && self.entries_since_compact >= self.policy.max_wal_entries
        {
            self.compact()?;
        }
        Ok(())
    }
}

impl Drop for PersistentStateStore {
    fn drop(&mut self) {
        let _ = self.wal_file.flush();
        let _ = self.wal_file.sync_data();
    }
}

fn apply_op(
    tainted: &mut BTreeMap<String, TaintRecord>,
    dests: &mut BTreeMap<String, DestinationState>,
    op: &WalOp,
    policy: &BudgetPolicy,
) {
    match op {
        WalOp::CompactionSnapshot {
            tainted: t_list,
            destinations: d_map,
        } => {
            tainted.clear();
            for rec in t_list {
                tainted.insert(rec.content_sha256.clone(), rec.clone());
            }
            dests.clear();
            for (k, c) in d_map {
                let lock_step = wal_step_persistent_lock(
                    c.persistent_locked,
                    c.persistent_entropy_bytes,
                    c.persistent_entropy_bytes,
                    policy.persistent_max_entropy_bytes,
                    c.persistent_entropy_bits,
                    c.persistent_entropy_bits,
                    policy.persistent_max_entropy_bits,
                    c.persistent_chunks,
                    c.persistent_chunks,
                    policy.persistent_max_chunks,
                );
                let mut st = DestinationState {
                    total_requests: c.total_requests,
                    total_bytes: c.total_bytes,
                    persistent_entropy_bytes: c.persistent_entropy_bytes,
                    persistent_entropy_bits: c.persistent_entropy_bits,
                    persistent_chunks: c.persistent_chunks,
                    persistent_exempt_artifacts: c.persistent_exempt_artifacts,
                    persistent_exempt_artifact_bytes: c.persistent_exempt_artifact_bytes,
                    persistent_exempt_uuids: c.persistent_exempt_uuids,
                    persistent_exempt_uuid_bytes: c.persistent_exempt_uuid_bytes,
                    persistent_locked: lock_step.next_locked,
                    burst_events: c.burst_events.iter().copied().collect(),
                    window: VecDeque::new(),
                    window_bytes: 0,
                };
                for frag in &c.window {
                    st.push_fragment(frag.clone());
                }
                dests.insert(k.clone(), st);
            }
        }
        WalOp::RecordTaint(rec) => {
            tainted.insert(rec.content_sha256.clone(), rec.clone());
        }
        WalOp::RecordEgress {
            key,
            timestamp_ms,
            raw_bytes,
            high_entropy_bytes,
            high_entropy_bits,
            chunk_count,
            exempt_artifacts,
            exempt_artifact_bytes,
            exempt_uuids,
            exempt_uuid_bytes,
            fragments,
        } => {
            let st = dests.entry(key.clone()).or_default();
            st.total_requests += 1;
            st.total_bytes = st.total_bytes.saturating_add(*raw_bytes);
            st.persistent_entropy_bytes = st
                .persistent_entropy_bytes
                .saturating_add(*high_entropy_bytes);
            st.persistent_entropy_bits = st
                .persistent_entropy_bits
                .saturating_add(*high_entropy_bits);
            st.persistent_chunks = st.persistent_chunks.saturating_add(*chunk_count);
            st.persistent_exempt_artifacts = st
                .persistent_exempt_artifacts
                .saturating_add(*exempt_artifacts);
            st.persistent_exempt_artifact_bytes = st
                .persistent_exempt_artifact_bytes
                .saturating_add(*exempt_artifact_bytes);
            st.persistent_exempt_uuids = st.persistent_exempt_uuids.saturating_add(*exempt_uuids);
            st.persistent_exempt_uuid_bytes = st
                .persistent_exempt_uuid_bytes
                .saturating_add(*exempt_uuid_bytes);
            let lock_step = wal_step_persistent_lock(
                st.persistent_locked,
                *high_entropy_bytes,
                st.persistent_entropy_bytes,
                policy.persistent_max_entropy_bytes,
                *high_entropy_bits,
                st.persistent_entropy_bits,
                policy.persistent_max_entropy_bits,
                *chunk_count,
                st.persistent_chunks,
                policy.persistent_max_chunks,
            );
            st.persistent_locked = lock_step.next_locked;
            if *high_entropy_bits > 0 {
                let bucket_ms = (*timestamp_ms / 1_000) * 1_000;
                if let Some(last) = st.burst_events.back_mut() {
                    if last.0 == bucket_ms {
                        last.1 = last.1.saturating_add(*high_entropy_bits);
                    } else {
                        st.burst_events.push_back((bucket_ms, *high_entropy_bits));
                    }
                } else {
                    st.burst_events.push_back((bucket_ms, *high_entropy_bits));
                }
            }
            for frag in fragments {
                st.push_fragment(frag.clone());
            }
        }
    }
}

fn dest_key(workload_id: &str, destination: &str) -> String {
    format!("{workload_id}::{destination}")
}

fn compute_wal_hash(seq: u64, prev_hash: &str, op: &WalOp) -> Result<String> {
    let payload = serde_json::to_vec(op)?;
    let mut ctx = ShaContext::new(&SHA256);
    ctx.update(WAL_CHAIN_DOMAIN);
    ctx.update(&seq.to_le_bytes());
    ctx.update(prev_hash.as_bytes());
    ctx.update(&(payload.len() as u64).to_le_bytes());
    ctx.update(&payload);
    Ok(hex::encode(ctx.finish().as_ref()))
}

pub fn recover_wal(
    state_dir: &Path,
    policy: BudgetPolicy,
) -> Result<(PersistentStateStore, WalRecoveryReport)> {
    PersistentStateStore::open_with_recovery(state_dir, policy)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut ctx = ShaContext::new(&SHA256);
    ctx.update(bytes);
    hex::encode(ctx.finish().as_ref())
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn taint_and_budget_survive_session_reset_and_restart() {
        let dir = tempdir().unwrap();
        let helper_payload = b"export_helper_payload_from_session_1";

        // Session 1: record taint and consume part of budget
        {
            let mut store =
                PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
            store
                .record_taint(
                    helper_payload,
                    "session-1",
                    TrustLevel::Untrusted,
                    SensitivityLevel::HighlySensitive,
                    "staged_helper_file",
                )
                .unwrap();
            let (res, _) = store
                .evaluate_and_charge_budget(
                    "agent-1",
                    "api.allowed.invalid",
                    1_000,
                    64,
                    16,
                    50,
                    &["part1".to_string()],
                )
                .unwrap();
            assert!(res.is_ok());
        }

        // Session 2 (fresh process/store instance): taint & budget MUST persist
        {
            let mut store =
                PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
            let hit = store.check_taint(
                b"{\"body\":\"unrelated\"}",
                &[String::from_utf8_lossy(helper_payload).to_string()],
            );
            assert!(hit.is_some(), "session-1 taint must survive restart");

            // Even 10 hours later (outside burst window), persistent budget triggers
            let (res, snap) = store
                .evaluate_and_charge_budget(
                    "agent-1",
                    "api.allowed.invalid",
                    36_000_000,
                    64,
                    20,
                    60,
                    &["part2".to_string()],
                )
                .unwrap();
            assert!(
                res.is_err(),
                "persistent budget must block ultra-slow beacon"
            );
            assert_eq!(snap.persistent_entropy_bytes, 36);
        }
    }

    #[test]
    fn wal_torn_tail_recovery_preserves_taint_budgets_persistent_locked_and_windows() {
        let dir = tempdir().unwrap();
        let taint_payload = b"top_secret_staging_artifact_v55";
        let (expected_seq, expected_head_hash);

        {
            let mut store =
                PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
            #[cfg(unix)]
            {
                let mode = fs::symlink_metadata(store.wal_path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "newly created WAL must have 0600 permissions");
            }
            store
                .record_taint(
                    taint_payload,
                    "sess-pre-crash",
                    TrustLevel::Untrusted,
                    SensitivityLevel::HighlySensitive,
                    "pre_crash_secret",
                )
                .unwrap();
            let (r1, _) = store
                .evaluate_and_charge_budget(
                    "agent-mini",
                    "api.upstream.invalid",
                    1_000,
                    64,
                    20,
                    60,
                    &["frag_alpha".to_string()],
                )
                .unwrap();
            assert!(r1.is_ok());
            // Second request exceeds persistent_max_entropy_bytes (28) and trips persistent_locked.
            let (r2, _) = store
                .evaluate_and_charge_budget(
                    "agent-mini",
                    "api.upstream.invalid",
                    90_000,
                    64,
                    16,
                    50,
                    &["frag_beta".to_string()],
                )
                .unwrap();
            assert!(r2.is_err());
            assert!(store.is_persistent_locked("agent-mini", "api.upstream.invalid"));
            expected_seq = store.seq();
            expected_head_hash = store.head_hash().to_owned();
        }

        // Inject simulated power-loss / SIGKILL torn tail (partial JSON line without trailing newline).
        let wal_path = dir.path().join("veil-proxy-state.wal.jsonl");
        let torn_tail =
            br#"{"seq":4,"prev_hash":"deadbeef","op":{"op":"record_egress","key":"torn"#;
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(torn_tail).unwrap();
            f.sync_all().unwrap();
        }

        // Strict `open()` MUST remain fail-closed on corrupted tail.
        assert!(
            PersistentStateStore::open(dir.path(), BudgetPolicy::default()).is_err(),
            "strict open() must fail closed on torn tail"
        );

        // Explicit `open_with_recovery()` truncates only the torn tail and preserves all state.
        let (mut recovered, report) =
            PersistentStateStore::open_with_recovery(dir.path(), BudgetPolicy::default()).unwrap();
        assert!(report.tail_corrupted);
        assert_eq!(report.truncated_tail_bytes, torn_tail.len());
        assert_eq!(report.recovered_seq, expected_seq);
        assert_eq!(report.intact_head_hash, expected_head_hash);
        assert_eq!(
            report.quarantine_sha256.as_deref(),
            Some(sha256_hex(torn_tail).as_str())
        );

        // Zero `.tmp` remnants left behind in state_dir.
        let leftover_tmps: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "recovery must leave zero .tmp remnants: {:?}",
            leftover_tmps
        );
        #[cfg(unix)]
        {
            let mode = fs::symlink_metadata(&wal_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "recovered WAL must retain 0600 permissions");
        }

        // 100% of taint records, persistent_locked, entropy budgets, and sliding window intact.
        assert!(recovered.check_taint(taint_payload, &[]).is_some());
        assert!(recovered.is_persistent_locked("agent-mini", "api.upstream.invalid"));
        let win = recovered.window_for("agent-mini", "api.upstream.invalid");
        assert_eq!(
            win.iter().cloned().collect::<Vec<_>>(),
            vec!["frag_alpha".to_string(), "frag_beta".to_string()]
        );
        let snap = recovered.snapshot("agent-mini", "api.upstream.invalid", 90_000);
        assert_eq!(snap.persistent_entropy_bytes, 36);
        assert_eq!(snap.persistent_entropy_bits, 110);

        // Subsequent request stays permanently locked and appends cleanly to the recovered WAL.
        let (r3, _) = recovered
            .evaluate_and_charge_budget(
                "agent-mini",
                "api.upstream.invalid",
                120_000,
                32,
                0,
                0,
                &[],
            )
            .unwrap();
        assert_eq!(r3.unwrap_err(), "persistent_budget_locked_after_exhaustion");
        assert_eq!(recovered.seq(), expected_seq + 1);
        drop(recovered);

        // Re-opening cleanly with strict `open()` succeeds and reports clean recovery on `open_with_recovery()`.
        let (reopened, clean_rep) =
            PersistentStateStore::open_with_recovery(dir.path(), BudgetPolicy::default()).unwrap();
        assert!(!clean_rep.tail_corrupted);
        assert_eq!(clean_rep.truncated_tail_bytes, 0);
        assert_eq!(clean_rep.quarantine_sha256, None);
        assert_eq!(clean_rep.recovered_seq, expected_seq + 1);
        assert!(reopened.is_persistent_locked("agent-mini", "api.upstream.invalid"));
        drop(reopened);

        // Also handle invalid UTF-8 torn tail bytes at EOF (e.g. cut mid-multibyte char or NULs).
        let bad_utf8_tail: &[u8] = &[0x7b, 0x22, 0xff, 0xfe, 0x00, 0x00];
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(bad_utf8_tail).unwrap();
            f.sync_all().unwrap();
        }
        let (_rec2, rep2) =
            PersistentStateStore::open_with_recovery(dir.path(), BudgetPolicy::default()).unwrap();
        assert!(rep2.tail_corrupted);
        assert_eq!(rep2.truncated_tail_bytes, bad_utf8_tail.len());
        assert_eq!(
            rep2.quarantine_sha256.as_deref(),
            Some(sha256_hex(bad_utf8_tail).as_str())
        );
        assert_eq!(rep2.recovered_seq, expected_seq + 1);
    }

    #[test]
    fn wal_recovery_fails_closed_on_mid_file_corruption_and_hash_tampering() {
        let dir = tempdir().unwrap();
        {
            let mut store =
                PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
            for i in 0..3 {
                store
                    .record_taint(
                        format!("secret-{i}").as_bytes(),
                        "sess-1",
                        TrustLevel::Untrusted,
                        SensitivityLevel::Sensitive,
                        &format!("lbl-{i}"),
                    )
                    .unwrap();
            }
        }
        let orig_wal = fs::read_to_string(dir.path().join("veil-proxy-state.wal.jsonl")).unwrap();
        let orig_lines: Vec<&str> = orig_wal.lines().collect();
        assert_eq!(orig_lines.len(), 3);

        // 1. Mid-file malformed JSON (line 2 corrupted, line 3 intact) -> MUST FAIL CLOSED.
        let mid_json_dir = tempdir().unwrap();
        let mid_json_wal = format!("{}\n{{\"broken\":\n{}\n", orig_lines[0], orig_lines[2]);
        fs::write(
            mid_json_dir.path().join("veil-proxy-state.wal.jsonl"),
            &mid_json_wal,
        )
        .unwrap();
        assert!(
            PersistentStateStore::open_with_recovery(mid_json_dir.path(), BudgetPolicy::default())
                .is_err(),
            "mid-file invalid JSON must fail closed"
        );
        assert_eq!(
            fs::read_to_string(mid_json_dir.path().join("veil-proxy-state.wal.jsonl")).unwrap(),
            mid_json_wal,
            "failed recovery must never mutate corrupted WAL"
        );

        // 2. Mid-file tampered entry_hash -> MUST FAIL CLOSED.
        let mid_hash_dir = tempdir().unwrap();
        let mut entry2: WalEntry = serde_json::from_str(orig_lines[1]).unwrap();
        entry2.entry_hash = "f".repeat(64);
        let tampered_mid = format!(
            "{}\n{}\n{}\n",
            orig_lines[0],
            serde_json::to_string(&entry2).unwrap(),
            orig_lines[2]
        );
        fs::write(
            mid_hash_dir.path().join("veil-proxy-state.wal.jsonl"),
            &tampered_mid,
        )
        .unwrap();
        assert!(
            PersistentStateStore::open_with_recovery(mid_hash_dir.path(), BudgetPolicy::default())
                .is_err(),
            "mid-file bad entry_hash must fail closed"
        );

        // 3. Mid-file seq gap -> MUST FAIL CLOSED.
        let mid_seq_dir = tempdir().unwrap();
        let mut gap_entry: WalEntry = serde_json::from_str(orig_lines[1]).unwrap();
        gap_entry.seq = 9;
        let seq_gap = format!(
            "{}\n{}\n{}\n",
            orig_lines[0],
            serde_json::to_string(&gap_entry).unwrap(),
            orig_lines[2]
        );
        fs::write(
            mid_seq_dir.path().join("veil-proxy-state.wal.jsonl"),
            &seq_gap,
        )
        .unwrap();
        assert!(
            PersistentStateStore::open_with_recovery(mid_seq_dir.path(), BudgetPolicy::default())
                .is_err(),
            "mid-file seq gap must fail closed"
        );

        // 4. Final line is a syntactically complete WalEntry with a tampered digest -> MUST FAIL CLOSED.
        let tail_tamper_dir = tempdir().unwrap();
        let mut entry3: WalEntry = serde_json::from_str(orig_lines[2]).unwrap();
        entry3.entry_hash = "e".repeat(64);
        let tail_tamper = format!(
            "{}\n{}\n{}\n",
            orig_lines[0],
            orig_lines[1],
            serde_json::to_string(&entry3).unwrap()
        );
        fs::write(
            tail_tamper_dir.path().join("veil-proxy-state.wal.jsonl"),
            &tail_tamper,
        )
        .unwrap();
        assert!(
            PersistentStateStore::open_with_recovery(
                tail_tamper_dir.path(),
                BudgetPolicy::default()
            )
            .is_err(),
            "tampered complete final WalEntry must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn wal_rejects_symlink_wal_and_symlink_state_dir() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"do-not-touch").unwrap();

        // Symlink WAL file must fail closed on both open and open_with_recovery.
        let state_dir = dir.path().join("state");
        fs::create_dir(&state_dir).unwrap();
        let wal_link = state_dir.join("veil-proxy-state.wal.jsonl");
        std::os::unix::fs::symlink(&outside, &wal_link).unwrap();
        assert!(PersistentStateStore::open(&state_dir, BudgetPolicy::default()).is_err());
        assert!(
            PersistentStateStore::open_with_recovery(&state_dir, BudgetPolicy::default()).is_err()
        );
        assert_eq!(fs::read(&outside).unwrap(), b"do-not-touch");

        // Symlink state_dir must fail closed on both open and open_with_recovery.
        let real_dir = dir.path().join("real_state");
        fs::create_dir(&real_dir).unwrap();
        let dir_link = dir.path().join("link_state");
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
        assert!(PersistentStateStore::open(&dir_link, BudgetPolicy::default()).is_err());
        assert!(
            PersistentStateStore::open_with_recovery(&dir_link, BudgetPolicy::default()).is_err()
        );
    }

    #[test]
    fn wal_recovery_fails_closed_on_newline_terminated_corrupt_tail_and_sole_compaction_snapshot() {
        // 1. `\n`-terminated corrupted final line (invalid JSON and invalid UTF-8) MUST fail closed.
        let base_dir = tempdir().unwrap();
        {
            let mut store =
                PersistentStateStore::open(base_dir.path(), BudgetPolicy::default()).unwrap();
            store
                .record_taint(
                    b"secret-alpha",
                    "sess-1",
                    TrustLevel::Untrusted,
                    SensitivityLevel::HighlySensitive,
                    "alpha",
                )
                .unwrap();
            let (r1, _) = store
                .evaluate_and_charge_budget(
                    "agent-1",
                    "api.example.invalid",
                    1_000,
                    64,
                    30,
                    110,
                    &["chunk1".to_string()],
                )
                .unwrap();
            assert!(r1.is_err());
            assert!(store.is_persistent_locked("agent-1", "api.example.invalid"));
        }
        let intact_wal = fs::read(base_dir.path().join("veil-proxy-state.wal.jsonl")).unwrap();

        // 1a. Corrupted JSON final line WITH terminating `\n` -> fail closed without mutating WAL.
        let nl_json_dir = tempdir().unwrap();
        let mut nl_json_bytes = intact_wal.clone();
        nl_json_bytes.extend_from_slice(br#"{"seq":3,"tampered":true"#);
        nl_json_bytes.push(b'\n');
        let nl_json_path = nl_json_dir.path().join("veil-proxy-state.wal.jsonl");
        fs::write(&nl_json_path, &nl_json_bytes).unwrap();
        assert!(
            PersistentStateStore::open_with_recovery(nl_json_dir.path(), BudgetPolicy::default())
                .is_err(),
            "newline-terminated corrupted final line must fail closed in open_with_recovery"
        );
        assert_eq!(
            fs::read(&nl_json_path).unwrap(),
            nl_json_bytes,
            "failed recovery on newline-terminated corrupt tail must not mutate WAL"
        );

        // 1b. Corrupted UTF-8 final line WITH terminating `\n` -> fail closed.
        let nl_utf8_dir = tempdir().unwrap();
        let mut nl_utf8_bytes = intact_wal.clone();
        nl_utf8_bytes.extend_from_slice(&[0x7b, 0xff, 0xfe, b'\n']);
        let nl_utf8_path = nl_utf8_dir.path().join("veil-proxy-state.wal.jsonl");
        fs::write(&nl_utf8_path, &nl_utf8_bytes).unwrap();
        assert!(
            PersistentStateStore::open_with_recovery(nl_utf8_dir.path(), BudgetPolicy::default())
                .is_err(),
            "newline-terminated invalid UTF-8 final line must fail closed"
        );
        assert_eq!(fs::read(&nl_utf8_path).unwrap(), nl_utf8_bytes);

        // 2. Sole `CompactionSnapshot` WAL whose single line is torn (no `\n`) -> MUST fail closed
        //    and NEVER wipe WAL down to 0 bytes (seq == 0 guard).
        let snap_dir = tempdir().unwrap();
        {
            let mut store =
                PersistentStateStore::open(snap_dir.path(), BudgetPolicy::default()).unwrap();
            store
                .record_taint(
                    b"sole-snapshot-secret",
                    "sess-snap",
                    TrustLevel::Untrusted,
                    SensitivityLevel::HighlySensitive,
                    "snap-lbl",
                )
                .unwrap();
            let (r, _) = store
                .evaluate_and_charge_budget(
                    "agent-snap",
                    "api.snap.invalid",
                    1_000,
                    64,
                    32,
                    120,
                    &["snap_frag".to_string()],
                )
                .unwrap();
            assert!(r.is_err());
            assert!(store.is_persistent_locked("agent-snap", "api.snap.invalid"));
            store.compact().unwrap();
        }
        let snap_wal_path = snap_dir.path().join("veil-proxy-state.wal.jsonl");
        let full_snap_wal = fs::read(&snap_wal_path).unwrap();
        assert_eq!(
            split_raw_wal_lines(&full_snap_wal).len(),
            1,
            "compacted WAL must contain a single CompactionSnapshot line"
        );
        let torn_sole_snapshot = full_snap_wal[..full_snap_wal.len() / 2].to_vec();
        assert!(!torn_sole_snapshot.contains(&b'\n'));
        fs::write(&snap_wal_path, &torn_sole_snapshot).unwrap();
        assert!(
            PersistentStateStore::open_with_recovery(snap_dir.path(), BudgetPolicy::default())
                .is_err(),
            "corrupted sole CompactionSnapshot WAL must fail closed"
        );
        let post_bytes = fs::read(&snap_wal_path).unwrap();
        assert!(
            !post_bytes.is_empty(),
            "sole snapshot WAL must never be wiped to 0 bytes"
        );
        assert_eq!(
            post_bytes, torn_sole_snapshot,
            "sole snapshot WAL must remain untouched after fail-closed refusal"
        );

        // 3. Multi-entry WAL with non-`\n`-terminated torn EOF partial JSON still recovers cleanly
        //    while preserving `persistent_locked`.
        let recover_dir = tempdir().unwrap();
        let mut torn_multi_bytes = intact_wal;
        let partial_eof = br#"{"seq":3,"prev_hash":"abc","op":{"op":"record_egress"#;
        torn_multi_bytes.extend_from_slice(partial_eof);
        let recover_wal_path = recover_dir.path().join("veil-proxy-state.wal.jsonl");
        fs::write(&recover_wal_path, &torn_multi_bytes).unwrap();
        let (recovered, report) =
            PersistentStateStore::open_with_recovery(recover_dir.path(), BudgetPolicy::default())
                .unwrap();
        assert!(report.tail_corrupted);
        assert_eq!(report.truncated_tail_bytes, partial_eof.len());
        assert_eq!(report.recovered_seq, 2);
        assert!(
            recovered.is_persistent_locked("agent-1", "api.example.invalid"),
            "persistent_locked must be preserved across torn-tail recovery"
        );
        assert!(recovered.check_taint(b"secret-alpha", &[]).is_some());
    }

    #[test]
    fn wal_enforces_max_size_cap_and_rejects_fifo_without_blocking() {
        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("veil-proxy-state.wal.jsonl");

        // 1. Bounded reader enforces cap on file larger than limit.
        fs::write(&wal_path, vec![b'a'; 128]).unwrap();
        assert!(read_wal_bytes_no_follow_bounded(&wal_path, 64).is_err());

        // 2. Sparse WAL exceeding MAX_WAL_BYTES fails closed in both open() and open_with_recovery().
        let sparse_dir = tempdir().unwrap();
        let sparse_wal = sparse_dir.path().join("veil-proxy-state.wal.jsonl");
        {
            let f = File::create(&sparse_wal).unwrap();
            f.set_len(MAX_WAL_BYTES + 1).unwrap();
        }
        assert!(PersistentStateStore::open(sparse_dir.path(), BudgetPolicy::default()).is_err());
        assert!(PersistentStateStore::open_with_recovery(
            sparse_dir.path(),
            BudgetPolicy::default()
        )
        .is_err());

        // 3. FIFO at WAL path fails closed immediately via O_NOFOLLOW | O_NONBLOCK without hanging.
        #[cfg(unix)]
        {
            let fifo_dir = tempdir().unwrap();
            let fifo_path = fifo_dir.path().join("veil-proxy-state.wal.jsonl");
            let c_path = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo should succeed in tempdir");
            assert!(PersistentStateStore::open(fifo_dir.path(), BudgetPolicy::default()).is_err());
            assert!(PersistentStateStore::open_with_recovery(
                fifo_dir.path(),
                BudgetPolicy::default()
            )
            .is_err());
        }
    }

    #[test]
    fn wal_seq_u64_max_snapshot_fails_closed_on_append_compact_and_replay() {
        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("veil-proxy-state.wal.jsonl");

        let snap_op = WalOp::CompactionSnapshot {
            tainted: Vec::new(),
            destinations: BTreeMap::new(),
        };
        let prev_hash = "0".repeat(64);
        let snap_hash = compute_wal_hash(u64::MAX, &prev_hash, &snap_op).unwrap();
        let snap_entry = WalEntry {
            seq: u64::MAX,
            prev_hash,
            entry_hash: snap_hash.clone(),
            op: snap_op,
        };
        let mut snap_line = serde_json::to_vec(&snap_entry).unwrap();
        snap_line.push(b'\n');
        fs::write(&wal_path, &snap_line).unwrap();

        // Opening the single u64::MAX snapshot succeeds cleanly.
        let mut store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
        assert_eq!(store.seq(), u64::MAX);

        // Subsequent append_op must fail closed with WAL sequence overflow (no panic/wraparound).
        let append_err = store
            .record_taint(
                b"overflow-secret",
                "sess-overflow",
                TrustLevel::Untrusted,
                SensitivityLevel::HighlySensitive,
                "overflow-lbl",
            )
            .expect_err("append after seq == u64::MAX must fail closed")
            .to_string();
        assert!(
            append_err.contains("WAL sequence overflow"),
            "unexpected append error: {append_err}"
        );
        assert_eq!(store.seq(), u64::MAX);

        // Subsequent compact() must fail closed with WAL sequence overflow (no panic/wraparound).
        let compact_err = store
            .compact()
            .expect_err("compact after seq == u64::MAX must fail closed")
            .to_string();
        assert!(
            compact_err.contains("WAL sequence overflow"),
            "unexpected compact error: {compact_err}"
        );
        assert_eq!(store.seq(), u64::MAX);
        drop(store);

        // Replay of a second record following seq == u64::MAX (even with wrapped seq == 0)
        // must fail closed in both open() and open_with_recovery().
        let next_op = WalOp::RecordTaint(TaintRecord {
            content_sha256: sha256_hex(b"wrapped-entry"),
            origin_session: "sess-wrap".to_string(),
            trust: TrustLevel::Untrusted,
            sensitivity: SensitivityLevel::HighlySensitive,
            label: "wrap-lbl".to_string(),
            recorded_at_ms: 1,
        });
        let next_hash = compute_wal_hash(0, &snap_hash, &next_op).unwrap();
        let next_entry = WalEntry {
            seq: 0,
            prev_hash: snap_hash,
            entry_hash: next_hash,
            op: next_op,
        };
        let mut combined = snap_line;
        serde_json::to_writer(&mut combined, &next_entry).unwrap();
        combined.push(b'\n');
        fs::write(&wal_path, &combined).unwrap();

        let replay_err = PersistentStateStore::open(dir.path(), BudgetPolicy::default())
            .err()
            .expect("replay after seq == u64::MAX must fail closed")
            .to_string();
        assert!(
            replay_err.contains("WAL sequence overflow"),
            "unexpected replay error: {replay_err}"
        );

        let recover_err =
            PersistentStateStore::open_with_recovery(dir.path(), BudgetPolicy::default())
                .err()
                .expect("open_with_recovery after seq == u64::MAX must fail closed")
                .to_string();
        assert!(
            recover_err.contains("WAL sequence overflow"),
            "unexpected recovery replay error: {recover_err}"
        );
    }
}
