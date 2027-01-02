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
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use veil_formal_model::{
    authorize_unlock_destination_with_clock_guard, evaluate_clock_step,
    evaluate_wal_compaction_and_warning, slab_lru_head_key, slab_lru_insert_at_front,
    slab_lru_len_bounded, slab_lru_touch_front, slab_lru_trim_to_capacity, slab_lru_walk_mru,
    wal_classify_corrupt_line, wal_next_seq, wal_step_persistent_lock, wal_wal_size_allowed,
    LruSlabSlot, PersistenceBudgetLimits, SlabInsertOutcome, SlabLruState, UnlockAuthInput,
    WalCorruptLineDisposition, WalPersistentViolation, DEFAULT_MAX_CLOCK_BACKWARD_JITTER_MS,
    DEFAULT_SLEEP_WAKE_THRESHOLD_MS, DEFAULT_WAL_COMPACT_BYTES, DEFAULT_WAL_WARN_BYTES,
    MAX_UNLOCK_GRANT_TTL_SECS,
};
pub use veil_formal_model::{ClockStepKind, ClockStepOutcome, WalSizeDecision, MAX_WAL_BYTES};
use zeroize::Zeroizing;

const WAL_CHAIN_DOMAIN: &[u8] = b"veil-proxy-wal-v1\0";
pub const EXEMPT_LRU_DOMAIN: &[u8] = b"veil-proxy-exempt-lru-v1\0";
pub const EXEMPT_KIND_ARTIFACT: u8 = b'A';
pub const EXEMPT_KIND_UUID: u8 = b'U';
pub const DEFAULT_EXEMPT_DEDUP_LRU_CAP: usize =
    PersistenceBudgetLimits::EXEMPT_DEDUP_LRU_CAP_DEFAULT as usize;
pub const UNLOCK_GRANT_SCHEMA_VERSION: &str = "veil-proxy-unlock-grant-v1";
pub const UNLOCK_AUDIT_SCHEMA_VERSION: &str = "veil-proxy-unlock-audit-v1";
const UNLOCK_GRANT_SIGNING_DOMAIN: &[u8] = b"VEIL_PROXY_UNLOCK_GRANT_V1\0";
const UNLOCK_AUDIT_CHAIN_DOMAIN: &[u8] = b"veil-proxy-unlock-audit-v1\0";
const MAX_KEY_FILE_BYTES: u64 = 8 * 1024;
const MAX_GRANT_FILE_BYTES: u64 = 16 * 1024;
const MAX_UNLOCK_AUDIT_BYTES: u64 = 16 * 1024 * 1024;
static WAL_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Compute a domain-separated SHA-256 digest for an exempted binary artifact (`b'A'`)
/// or RFC 4122 UUID / Crockford ULID (`b'U'`). Plaintext tokens are never stored in the LRU.
pub fn compute_exempt_token_digest(kind: u8, token_bytes: &[u8]) -> [u8; 32] {
    let mut ctx = ShaContext::new(&SHA256);
    ctx.update(EXEMPT_LRU_DOMAIN);
    ctx.update(&[kind]);
    ctx.update(token_bytes);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Zero-dependency, safe (`unsafe`-free) O(1) bounded LRU cache storing ONLY 32-byte
/// domain-separated SHA-256 digests per `(workload_id, destination)`.
///
/// Backed by a `HashMap<[u8; 32], usize>` index delegating ALL doubly-linked list,
/// eviction, capacity-bound, and MRU-walk transitions directly to `veil_formal_model`'s
/// Kani-verified production slab core (`SlabLruState`, `LruSlabSlot`, `slab_lru_*`).
#[derive(Clone, Debug)]
pub struct BoundedDigestLru {
    index: HashMap<[u8; 32], usize>,
    slots: Vec<LruSlabSlot<[u8; 32]>>,
    slab: SlabLruState,
}

impl Default for BoundedDigestLru {
    fn default() -> Self {
        Self::new(DEFAULT_EXEMPT_DEDUP_LRU_CAP)
    }
}

impl BoundedDigestLru {
    pub fn new(capacity: usize) -> Self {
        let slab = SlabLruState::new(capacity);
        debug_assert!(slab_lru_len_bounded(&slab));
        Self {
            index: HashMap::new(),
            slots: Vec::new(),
            slab,
        }
    }

    pub fn capacity(&self) -> usize {
        self.slab.capacity
    }

    pub fn len(&self) -> usize {
        self.slab.len
    }

    pub fn is_empty(&self) -> bool {
        self.slab.is_empty()
    }

    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        self.slab.capacity > 0 && self.index.contains_key(digest)
    }

    pub fn is_mru_head(&self, digest: &[u8; 32]) -> bool {
        slab_lru_head_key(&self.slab, &self.slots).as_ref() == Some(digest)
    }

    pub fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.slab.clear();
    }

    /// Promotes an existing digest to MRU in O(1). Returns `true` if present.
    pub fn touch(&mut self, digest: &[u8; 32]) -> bool {
        if self.slab.capacity == 0 {
            return false;
        }
        let hit = if let Some(&idx) = self.index.get(digest) {
            slab_lru_touch_front(&mut self.slab, &mut self.slots, idx)
        } else {
            false
        };
        debug_assert!(slab_lru_len_bounded(&self.slab));
        hit
    }

    /// Promotes `digest` to MRU if present (returning `true`), or inserts it at MRU
    /// (evicting the LRU tail in O(1) when full) and returns `false`.
    /// When `capacity == 0`, deduplication is disabled and this always returns `false`.
    pub fn insert_or_touch(&mut self, digest: [u8; 32]) -> bool {
        if self.slab.capacity == 0 {
            return false;
        }
        if let Some(&idx) = self.index.get(&digest) {
            slab_lru_touch_front(&mut self.slab, &mut self.slots, idx);
            debug_assert!(slab_lru_len_bounded(&self.slab));
            return true;
        }
        if self.slab.needs_new_slot() && self.slots.len() <= self.slab.len {
            self.slots.push(LruSlabSlot::empty([0u8; 32]));
        }
        match slab_lru_insert_at_front(&mut self.slab, &mut self.slots, digest) {
            SlabInsertOutcome::Disabled => false,
            SlabInsertOutcome::InsertedAt { idx } => {
                self.index.insert(digest, idx);
                debug_assert!(slab_lru_len_bounded(&self.slab));
                false
            }
            SlabInsertOutcome::EvictedTailAndInserted { idx, evicted_key } => {
                self.index.remove(&evicted_key);
                self.index.insert(digest, idx);
                debug_assert!(slab_lru_len_bounded(&self.slab));
                false
            }
        }
    }

    pub fn set_capacity(&mut self, new_capacity: usize) {
        let evicted =
            slab_lru_trim_to_capacity(&mut self.slab, &mut self.slots, new_capacity, |_| {});
        if self.slab.capacity == 0 {
            self.index.clear();
            self.slots.clear();
        } else if evicted > 0 {
            // `slab_lru_evict_tail` compacts active slots strictly into `0..self.slab.len` by
            // relocating `slots[last_idx]` into vacated tail slots (`R2B-01`). Truncate trailing
            // unoccupied slots and rebuild the O(1) lookup index from `0..self.slab.len` so
            // subsequent O(1) `touch`/`insert_or_touch` calls always resolve the exact slab slot.
            self.slots.truncate(self.slab.len);
            self.index.clear();
            self.index.reserve(self.slab.len);
            for (idx, slot) in self.slots.iter().enumerate() {
                if slot.occupied {
                    self.index.insert(slot.key, idx);
                }
            }
        }
        debug_assert!(slab_lru_len_bounded(&self.slab));
        debug_assert_eq!(self.index.len(), self.slab.len);
    }

    /// Returns all cached digests in MRU-to-LRU order.
    pub fn iter_mru(&self) -> Vec<[u8; 32]> {
        let mut out = Vec::with_capacity(self.slab.len);
        slab_lru_walk_mru(&self.slab, &self.slots, |d| out.push(d));
        out
    }

    pub fn to_mru_hex(&self) -> Vec<String> {
        self.iter_mru().into_iter().map(hex::encode).collect()
    }

    pub fn from_mru_hex_slice(capacity: usize, mru_hex: &[String]) -> Self {
        let mut lru = Self::new(capacity);
        let cap = lru.capacity();
        if cap == 0 || mru_hex.is_empty() {
            return lru;
        }
        let mut seen = HashMap::new();
        let mut unique_mru = Vec::with_capacity(cap.min(mru_hex.len()));
        for h in mru_hex {
            if unique_mru.len() >= cap {
                break;
            }
            if let Some(d) = decode_hex_32(h) {
                if seen.insert(d, ()).is_none() {
                    unique_mru.push(d);
                }
            }
        }
        for d in unique_mru.into_iter().rev() {
            lru.insert_or_touch(d);
        }
        lru
    }
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes = hex::decode(s).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(arr)
}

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

fn default_exempt_dedup_lru_capacity() -> usize {
    DEFAULT_EXEMPT_DEDUP_LRU_CAP
}

fn default_wal_compact_bytes() -> u64 {
    DEFAULT_WAL_COMPACT_BYTES
}

fn default_wal_warn_bytes() -> u64 {
    DEFAULT_WAL_WARN_BYTES
}

fn default_max_clock_backward_jitter_ms() -> u64 {
    DEFAULT_MAX_CLOCK_BACKWARD_JITTER_MS
}

fn default_sleep_wake_threshold_ms() -> u64 {
    DEFAULT_SLEEP_WAKE_THRESHOLD_MS
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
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
    /// Per-destination bounded O(1) LRU capacity for deduplicating repeated exempted artifacts
    /// and UUID/ULID digests (`0..=4096`; `0` disables dedup).
    #[serde(default = "default_exempt_dedup_lru_capacity")]
    pub exempt_dedup_lru_capacity: usize,
    /// Whether to persist sliding-window fragments across restarts for split reconstruction.
    pub persist_window_fragments: bool,
    /// Automatic atomic WAL compaction threshold (`0` disables compaction).
    #[serde(default = "default_max_wal_entries")]
    pub max_wal_entries: usize,
    /// Automatic atomic WAL compaction byte-size threshold (`0` disables byte-triggered compaction).
    #[serde(default = "default_wal_compact_bytes")]
    pub wal_compact_bytes: u64,
    /// High-watermark WAL byte-size warning threshold (`0` disables warning).
    #[serde(default = "default_wal_warn_bytes")]
    pub wal_warn_bytes: u64,
    /// Maximum tolerated backward wall-clock NTP jitter in milliseconds before fail-closed rejection.
    #[serde(default = "default_max_clock_backward_jitter_ms")]
    pub max_clock_backward_jitter_ms: u64,
    /// Forward wall-vs-monotonic divergence threshold (ms) classifying legitimate sleep-wake jumps.
    #[serde(default = "default_sleep_wake_threshold_ms")]
    pub sleep_wake_threshold_ms: u64,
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
            exempt_dedup_lru_capacity: default_exempt_dedup_lru_capacity(),
            persist_window_fragments: true,
            max_wal_entries: default_max_wal_entries(),
            wal_compact_bytes: default_wal_compact_bytes(),
            wal_warn_bytes: default_wal_warn_bytes(),
            max_clock_backward_jitter_ms: default_max_clock_backward_jitter_ms(),
            sleep_wake_threshold_ms: default_sleep_wake_threshold_ms(),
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    exempt_dedup_lru_mru: Vec<String>,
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
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exempt_dedup_new_digests: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exempt_dedup_hit_digests: Vec<String>,
    },
    UnlockDestination {
        key: String,
        grant_id: String,
        key_id: String,
        reason: String,
        unlocked_at_unix: u64,
        grant_sha256: String,
        prior_wal_head_hash: String,
    },
    CompactionSnapshot {
        tainted: Vec<TaintRecord>,
        destinations: BTreeMap<String, CompactedDestinationState>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        used_unlock_grant_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        high_water_wall_ms: u64,
    },
}

/// Signed, single-use, WAL-head-bound administrative grant authorizing an audited unlock
/// of a persistently locked `(workload_id, destination)` entry (Lv 71).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockDestinationGrantV1 {
    pub schema_version: String,
    pub grant_id: String,
    pub workload_id: String,
    pub destination: String,
    pub wal_head_hash: String,
    pub wal_seq: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub reason: String,
    pub key_id: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockDestinationReceipt {
    pub schema_version: String,
    pub grant_id: String,
    pub key_id: String,
    pub workload_id: String,
    pub destination: String,
    pub reason: String,
    pub unlocked_at_unix: u64,
    pub grant_sha256: String,
    pub prior_wal_head_hash: String,
    pub prior_wal_seq: u64,
    pub new_wal_head_hash: String,
    pub new_wal_seq: u64,
    pub audit_ledger_path: String,
    pub audit_entry_seq: u64,
    pub audit_entry_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockAuditRecord {
    pub schema_version: String,
    pub seq: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub grant_id: String,
    pub key_id: String,
    pub workload_id: String,
    pub destination: String,
    pub reason: String,
    pub unlocked_at_unix: u64,
    pub grant_sha256: String,
    pub prior_wal_head_hash: String,
    pub prior_wal_seq: u64,
    pub new_wal_head_hash: String,
    pub new_wal_seq: u64,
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
    exempt_dedup_lru: BoundedDigestLru,
}

impl DestinationState {
    fn with_lru_capacity(cap: usize) -> Self {
        Self {
            exempt_dedup_lru: BoundedDigestLru::new(cap),
            ..Self::default()
        }
    }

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
    mono_epoch: Instant,
    last_mono_instant: Instant,
    last_wall_ms: u64,
    high_water_wall_ms: u64,
    clock_rollback_events: u64,
    sleep_wake_events: u64,
    wal_size_warnings: u64,
    wal_bytes_approx: u64,
    last_compacted_bytes: u64,
    tainted_hashes: BTreeMap<String, TaintRecord>,
    destinations: BTreeMap<String, DestinationState>,
    used_unlock_grant_ids: BTreeSet<String>,
    wal_file: File,
    #[cfg(unix)]
    wal_lock: Option<File>,
    needs_leading_newline: bool,
    handed_off: bool,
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

#[cfg(unix)]
fn acquire_wal_lock(state_dir: &Path) -> Result<File> {
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    let lock_path = state_dir.join(".veil-proxy-wal.lock");
    let existed = match fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing symlink or non-regular WAL lock file {}",
                    lock_path.display()
                ));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };

    let mut opts = OpenOptions::new();
    opts.create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(&lock_path)
        .with_context(|| format!("open WAL lock file {}", lock_path.display()))?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(anyhow!(
            "refusing non-regular WAL lock file {}",
            lock_path.display()
        ));
    }
    if !existed || (fmeta.permissions().mode() & 0o777) != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(file);
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(code) if code == libc::EINTR => continue,
            Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => {
                if Instant::now() >= deadline {
                    return Err(anyhow!(
                        "WAL lock {} is held by another active veil-proxy process (fail-closed)",
                        lock_path.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                return Err(err).with_context(|| {
                    format!("acquire exclusive flock on {}", lock_path.display())
                });
            }
        }
    }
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
        #[cfg(unix)]
        let wal_lock = Some(acquire_wal_lock(state_dir)?);
        let wal_path = state_dir.join("veil-proxy-state.wal.jsonl");

        let mut seq = 0u64;
        let mut head_hash = "0".repeat(64);
        let mut entries_since_compact = 0usize;
        let mut high_water_wall_ms = 0u64;
        let mut tainted_hashes = BTreeMap::new();
        let mut destinations: BTreeMap<String, DestinationState> = BTreeMap::new();
        let mut used_unlock_grant_ids: BTreeSet<String> = BTreeSet::new();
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
                apply_op(
                    &mut tainted_hashes,
                    &mut destinations,
                    &mut used_unlock_grant_ids,
                    &mut high_water_wall_ms,
                    &entry.op,
                    &policy,
                );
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
        let wal_bytes_approx = wal_file.metadata().map(|m| m.len()).unwrap_or(0);
        let last_compacted_bytes = wal_bytes_approx;
        let init_mono = Instant::now();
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
                mono_epoch: init_mono,
                last_mono_instant: init_mono,
                last_wall_ms: 0,
                high_water_wall_ms,
                clock_rollback_events: 0,
                sleep_wake_events: 0,
                wal_size_warnings: 0,
                wal_bytes_approx,
                last_compacted_bytes,
                tainted_hashes,
                destinations,
                used_unlock_grant_ids,
                wal_file,
                #[cfg(unix)]
                wal_lock,
                needs_leading_newline,
                handed_off: false,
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

    pub fn high_water_wall_ms(&self) -> u64 {
        self.high_water_wall_ms
    }

    pub fn clock_rollback_events(&self) -> u64 {
        self.clock_rollback_events
    }

    pub fn sleep_wake_events(&self) -> u64 {
        self.sleep_wake_events
    }

    pub fn wal_size_warnings(&self) -> u64 {
        self.wal_size_warnings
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

    /// Release the advisory exclusive WAL flock after draining connections and calling
    /// `flush_and_sync()` immediately before handing off the listening FD to a replacement process.
    /// Latches `handed_off = true` on all platforms so any subsequent WAL mutation fails closed.
    pub fn release_lock_for_handoff(&mut self) {
        self.handed_off = true;
        #[cfg(unix)]
        {
            self.wal_lock.take();
        }
    }

    /// Atomically compact the hash-chained WAL into a single `CompactionSnapshot` entry
    /// preserving `seq`, `head_hash` chain continuity, all taint digests, and all destination
    /// budgets/locks/sliding windows.
    pub fn compact(&mut self) -> Result<()> {
        if self.handed_off {
            return Err(anyhow!("WAL store handed off to successor"));
        }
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
                        exempt_dedup_lru_mru: d.exempt_dedup_lru.to_mru_hex(),
                    },
                )
            })
            .collect();
        let op = WalOp::CompactionSnapshot {
            tainted: self.tainted_hashes.values().cloned().collect(),
            destinations,
            used_unlock_grant_ids: self.used_unlock_grant_ids.iter().cloned().collect(),
            high_water_wall_ms: self.high_water_wall_ms,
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
        if !wal_wal_size_allowed(payload.len() as u64) {
            return Err(anyhow!(
                "WAL compaction snapshot ({} bytes) exceeds {} byte hard limit (fail-closed)",
                payload.len(),
                MAX_WAL_BYTES
            ));
        }
        write_wal_atomic(&self.wal_path, &payload)?;
        self.wal_file = open_wal_append(&self.wal_path)?;
        self.wal_bytes_approx = payload.len() as u64;
        self.last_compacted_bytes = self.wal_bytes_approx;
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

    /// Returns a read-only clone of the destination's bounded digest LRU cache when dedup is
    /// enabled and non-empty (`None` when `exempt_dedup_lru_capacity == 0` or empty).
    pub fn exempt_dedup_lru_for(
        &self,
        workload_id: &str,
        destination: &str,
    ) -> Option<BoundedDigestLru> {
        if self.policy.exempt_dedup_lru_capacity == 0 {
            return None;
        }
        let key = dest_key(workload_id, destination);
        self.destinations
            .get(&key)
            .filter(|d| !d.exempt_dedup_lru.is_empty())
            .map(|d| d.exempt_dedup_lru.clone())
    }

    pub fn exempt_dedup_lru_len(&self, workload_id: &str, destination: &str) -> usize {
        let key = dest_key(workload_id, destination);
        self.destinations
            .get(&key)
            .map(|d| d.exempt_dedup_lru.len())
            .unwrap_or(0)
    }

    pub fn used_unlock_grant_count(&self) -> usize {
        self.used_unlock_grant_ids.len()
    }

    pub fn is_unlock_grant_used(&self, grant_id: &str) -> bool {
        self.used_unlock_grant_ids.contains(grant_id)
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
        self.evaluate_and_charge_budget_with_dedup(
            workload_id,
            destination,
            now_ms,
            raw_bytes,
            high_entropy_bytes,
            high_entropy_bits,
            exempt_artifacts,
            exempt_artifact_bytes,
            exempt_uuids,
            exempt_uuid_bytes,
            fragments,
            &[],
            &[],
        )
    }

    /// Check and charge covert entropy/chunks, exempted artifact/UUID quotas, and bounded
    /// digest-LRU deduplication updates (preserving MRU order and newly exempted digests in WAL).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_and_charge_budget_with_dedup(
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
        newly_exempt_digests: &[[u8; 32]],
        dedup_hit_digests: &[[u8; 32]],
    ) -> Result<(Result<(), String>, BudgetSnapshot)> {
        let (verdict, snap, _) = self.evaluate_and_charge_budget_with_clock_and_dedup(
            workload_id,
            destination,
            now_ms,
            raw_bytes,
            high_entropy_bytes,
            high_entropy_bits,
            exempt_artifacts,
            exempt_artifact_bytes,
            exempt_uuids,
            exempt_uuid_bytes,
            fragments,
            newly_exempt_digests,
            dedup_hit_digests,
        )?;
        Ok((verdict, snap))
    }

    /// Validate wall-clock monotonicity and sleep-wake steps via `evaluate_clock_step`
    /// under the store mutex without mutating WAL entries.
    ///
    /// Intended for gateway request ingress BEFORE step 1b capability verification so
    /// clock-rollback attacks are blocked fail-closed even when `enable_stealth_and_budget == false`,
    /// and expired capability tokens can never be resurrected by NTP jitter or rollback.
    pub fn advance_and_validate_clock(&mut self, now_ms: u64) -> Result<ClockStepOutcome> {
        if self.handed_off {
            return Err(anyhow!("WAL store handed off to successor"));
        }
        if now_ms == 0 {
            let baseline_wall = self.last_wall_ms.max(self.high_water_wall_ms);
            self.clock_rollback_events = self.clock_rollback_events.saturating_add(1);
            return Ok(ClockStepOutcome {
                kind: ClockStepKind::ClockRollbackAttack,
                effective_wall_ms: baseline_wall,
                next_high_water_wall_ms: baseline_wall,
                evict_upstream_pool: true,
                reject_fail_closed: true,
            });
        }

        let now_mono_instant = Instant::now();
        let now_mono_ms = now_mono_instant
            .saturating_duration_since(self.mono_epoch)
            .as_millis() as u64;
        let (prev_wall_ms, prev_mono_ms) = if self.last_wall_ms > 0 {
            let pm = self
                .last_mono_instant
                .saturating_duration_since(self.mono_epoch)
                .as_millis() as u64;
            (self.last_wall_ms, pm)
        } else if self.high_water_wall_ms > 0 && now_ms < self.high_water_wall_ms {
            (self.high_water_wall_ms, now_mono_ms)
        } else {
            (now_ms, now_mono_ms)
        };

        let clock_outcome = evaluate_clock_step(
            prev_wall_ms,
            prev_mono_ms,
            self.high_water_wall_ms,
            now_ms,
            now_mono_ms,
            self.policy.max_clock_backward_jitter_ms,
            self.policy.sleep_wake_threshold_ms,
        );

        if clock_outcome.reject_fail_closed {
            self.clock_rollback_events = self.clock_rollback_events.saturating_add(1);
            return Ok(clock_outcome);
        }

        let effective_now_ms = clock_outcome.effective_wall_ms;
        if clock_outcome.kind == ClockStepKind::SleepWakeForward {
            self.sleep_wake_events = self.sleep_wake_events.saturating_add(1);
            let burst_ms = self.policy.burst_window_ms;
            for d in self.destinations.values_mut() {
                let _ = d.burst_bits_at(effective_now_ms, burst_ms);
            }
        }
        self.high_water_wall_ms = clock_outcome.next_high_water_wall_ms;
        self.last_wall_ms = effective_now_ms;
        self.last_mono_instant = now_mono_instant;

        Ok(clock_outcome)
    }

    /// Evaluate clock monotonicity / sleep-wake step via `evaluate_clock_step`, then check and
    /// charge covert entropy/chunks, exempted artifact/UUID quotas, and bounded digest-LRU updates.
    ///
    /// Returns `(budget_verdict, snapshot, clock_step_outcome)` so callers such as the gateway
    /// can evict stale pooled upstream sockets on `SleepWakeForward` and fail closed immediately
    /// on `ClockRollbackAttack` without corrupting WAL or destination state.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_and_charge_budget_with_clock_and_dedup(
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
        newly_exempt_digests: &[[u8; 32]],
        dedup_hit_digests: &[[u8; 32]],
    ) -> Result<(Result<(), String>, BudgetSnapshot, ClockStepOutcome)> {
        if self.handed_off {
            return Err(anyhow!("WAL store handed off to successor"));
        }
        if wal_next_seq(self.seq).is_none() {
            return Err(anyhow!("WAL sequence overflow"));
        }

        let clock_outcome = self.advance_and_validate_clock(now_ms)?;

        let key = dest_key(workload_id, destination);
        if clock_outcome.reject_fail_closed {
            let burst_ms = self.policy.burst_window_ms;
            let snap = self
                .destinations
                .get_mut(&key)
                .map(|d| d.snapshot(clock_outcome.effective_wall_ms, burst_ms))
                .unwrap_or_default();
            return Ok((
                Err("clock_rollback_detected".to_string()),
                snap,
                clock_outcome,
            ));
        }

        let (verdict, snap) = self.charge_budget_with_validated_clock_and_dedup(
            workload_id,
            destination,
            clock_outcome.effective_wall_ms,
            raw_bytes,
            high_entropy_bytes,
            high_entropy_bits,
            exempt_artifacts,
            exempt_artifact_bytes,
            exempt_uuids,
            exempt_uuid_bytes,
            fragments,
            newly_exempt_digests,
            dedup_hit_digests,
        )?;
        Ok((verdict, snap, clock_outcome))
    }

    /// Charge covert entropy/chunks, exempted artifact/UUID quotas, and bounded digest-LRU updates
    /// using an already-validated monotonic `effective_now_ms` returned by
    /// `advance_and_validate_clock` (avoiding double-evaluating `evaluate_clock_step`).
    #[allow(clippy::too_many_arguments)]
    pub fn charge_budget_with_validated_clock_and_dedup(
        &mut self,
        workload_id: &str,
        destination: &str,
        effective_now_ms: u64,
        raw_bytes: u64,
        high_entropy_bytes: u64,
        high_entropy_bits: u64,
        exempt_artifacts: u64,
        exempt_artifact_bytes: u64,
        exempt_uuids: u64,
        exempt_uuid_bytes: u64,
        fragments: &[String],
        newly_exempt_digests: &[[u8; 32]],
        dedup_hit_digests: &[[u8; 32]],
    ) -> Result<(Result<(), String>, BudgetSnapshot)> {
        if self.handed_off {
            return Err(anyhow!("WAL store handed off to successor"));
        }
        if wal_next_seq(self.seq).is_none() {
            return Err(anyhow!("WAL sequence overflow"));
        }

        let effective_now_ms = effective_now_ms.max(self.high_water_wall_ms);
        let key = dest_key(workload_id, destination);

        let chunk_count = if high_entropy_bytes > 0 {
            fragments.len().min(4) as u64
        } else {
            0
        };
        let lru_cap = self.policy.exempt_dedup_lru_capacity;

        let (
            violation,
            next_snapshot,
            effective_he_bytes,
            effective_he_bits,
            effective_exempt_artifacts,
            effective_exempt_artifact_bytes,
            effective_exempt_uuids,
            effective_exempt_uuid_bytes,
            persist_new_digests,
            persist_hit_digests,
        ) = {
            let st = self
                .destinations
                .entry(key.clone())
                .or_insert_with(|| DestinationState::with_lru_capacity(lru_cap));
            let was_locked = st.persistent_locked;

            // R1-02: Re-check persistent artifact/UUID exemption quotas under the store mutex so
            // concurrent requests racing past pre-lock remaining budget checks NEVER exceed caps.
            let cand_p_artifacts = st
                .persistent_exempt_artifacts
                .saturating_add(exempt_artifacts);
            let cand_p_artifact_bytes = st
                .persistent_exempt_artifact_bytes
                .saturating_add(exempt_artifact_bytes);
            let cand_p_uuids = st.persistent_exempt_uuids.saturating_add(exempt_uuids);
            let cand_p_uuid_bytes = st
                .persistent_exempt_uuid_bytes
                .saturating_add(exempt_uuid_bytes);

            let exempt_quota_overflow = (exempt_artifacts > 0
                && cand_p_artifacts > self.policy.persistent_max_exempt_artifacts)
                || (exempt_artifact_bytes > 0
                    && cand_p_artifact_bytes > self.policy.persistent_max_exempt_artifact_bytes)
                || (exempt_uuids > 0 && cand_p_uuids > self.policy.persistent_max_exempt_uuids)
                || (exempt_uuid_bytes > 0
                    && cand_p_uuid_bytes > self.policy.persistent_max_exempt_uuid_bytes);

            let (
                eff_he_bytes,
                eff_he_bits,
                eff_exempt_artifacts,
                eff_exempt_artifact_bytes,
                eff_exempt_uuids,
                eff_exempt_uuid_bytes,
            ) = if exempt_quota_overflow && !was_locked {
                // Fail closed: convert concurrent exemption overflow into covert entropy exhaustion
                // sufficient to trip `persistent_locked` both now and across WAL replay, while
                // never incrementing `persistent_exempt_*` above policy caps.
                let overflow_bytes = exempt_artifact_bytes
                    .saturating_add(exempt_uuid_bytes)
                    .max(1);
                let min_bytes_to_lock = self
                    .policy
                    .persistent_max_entropy_bytes
                    .saturating_add(1)
                    .saturating_sub(st.persistent_entropy_bytes);
                let charged_bytes = high_entropy_bytes
                    .saturating_add(overflow_bytes)
                    .max(min_bytes_to_lock)
                    .max(1);
                let min_bits_to_lock = self
                    .policy
                    .persistent_max_entropy_bits
                    .saturating_add(1)
                    .saturating_sub(st.persistent_entropy_bits);
                let charged_bits = high_entropy_bits
                    .saturating_add(overflow_bytes.saturating_mul(4))
                    .max(min_bits_to_lock)
                    .max(1);
                (charged_bytes, charged_bits, 0, 0, 0, 0)
            } else if was_locked {
                (high_entropy_bytes, high_entropy_bits, 0, 0, 0, 0)
            } else {
                (
                    high_entropy_bytes,
                    high_entropy_bits,
                    exempt_artifacts,
                    exempt_artifact_bytes,
                    exempt_uuids,
                    exempt_uuid_bytes,
                )
            };

            let cur_burst = st.burst_bits_at(effective_now_ms, self.policy.burst_window_ms);
            let next_burst = cur_burst.saturating_add(eff_he_bits);
            let next_p_bytes = st.persistent_entropy_bytes.saturating_add(eff_he_bytes);
            let next_p_bits = st.persistent_entropy_bits.saturating_add(eff_he_bits);
            let next_p_chunks = st.persistent_chunks.saturating_add(chunk_count);

            let lock_step = wal_step_persistent_lock(
                st.persistent_locked,
                eff_he_bytes,
                next_p_bytes,
                self.policy.persistent_max_entropy_bytes,
                eff_he_bits,
                next_p_bits,
                self.policy.persistent_max_entropy_bits,
                chunk_count,
                next_p_chunks,
                self.policy.persistent_max_chunks,
            );
            st.persistent_locked = lock_step.next_locked || exempt_quota_overflow;

            let violation = if was_locked {
                Some("persistent_budget_locked_after_exhaustion".to_string())
            } else if exempt_quota_overflow {
                Some("persistent_exempt_quota_exceeded_concurrent".to_string())
            } else {
                match lock_step.violation {
                    WalPersistentViolation::AlreadyLocked => {
                        Some("persistent_budget_locked_after_exhaustion".to_string())
                    }
                    _ if eff_he_bits > 0 && next_burst > self.policy.burst_max_entropy_bits => {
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
                }
            };

            let next_p_artifacts = st
                .persistent_exempt_artifacts
                .saturating_add(eff_exempt_artifacts);
            let next_p_artifact_bytes = st
                .persistent_exempt_artifact_bytes
                .saturating_add(eff_exempt_artifact_bytes);
            let next_p_uuids = st.persistent_exempt_uuids.saturating_add(eff_exempt_uuids);
            let next_p_uuid_bytes = st
                .persistent_exempt_uuid_bytes
                .saturating_add(eff_exempt_uuid_bytes);

            // R1-03: Gate WAL digest persistence & LRU mutation strictly on `violation.is_none()`
            // so burst-denied HTTP 429 requests and locked/overflow requests NEVER mutate the LRU.
            let (new_hex, hit_hex) = if lru_cap == 0 || violation.is_some() {
                (Vec::new(), Vec::new())
            } else {
                let new_h: Vec<String> = newly_exempt_digests.iter().map(hex::encode).collect();
                // Omit pure no-op single MRU-head touch from WAL to keep repeated identical
                // hits compact while preserving exact MRU order on every order-changing touch.
                let noop_head_hit = new_h.is_empty()
                    && dedup_hit_digests.len() == 1
                    && st.exempt_dedup_lru.is_mru_head(&dedup_hit_digests[0]);
                let hit_h = if noop_head_hit {
                    Vec::new()
                } else {
                    dedup_hit_digests.iter().map(hex::encode).collect()
                };
                (new_h, hit_h)
            };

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
            (
                violation,
                snap,
                eff_he_bytes,
                eff_he_bits,
                eff_exempt_artifacts,
                eff_exempt_artifact_bytes,
                eff_exempt_uuids,
                eff_exempt_uuid_bytes,
                new_hex,
                hit_hex,
            )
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
            timestamp_ms: effective_now_ms,
            raw_bytes,
            high_entropy_bytes: effective_he_bytes,
            high_entropy_bits: effective_he_bits,
            chunk_count,
            exempt_artifacts: effective_exempt_artifacts,
            exempt_artifact_bytes: effective_exempt_artifact_bytes,
            exempt_uuids: effective_exempt_uuids,
            exempt_uuid_bytes: effective_exempt_uuid_bytes,
            fragments: persisted_frags,
            exempt_dedup_new_digests: persist_new_digests,
            exempt_dedup_hit_digests: persist_hit_digests,
        };
        self.append_op(op)?;

        match violation {
            Some(reason) => Ok((Err(reason), next_snapshot)),
            None => Ok((Ok(()), next_snapshot)),
        }
    }

    /// Execute an Ed25519-signed, single-use, WAL-head-bound audited destination unlock (Lv 71).
    ///
    /// Strictly fail-closed: validates grant syntax, optional public-key `key_id` cross-check,
    /// Ed25519 signature, TTL (`1..=900s`), validity window, `(workload_id, destination)` target,
    /// current WAL `head_hash` & `seq`, single-use `grant_id` anti-replay, and current lock status
    /// via `veil_formal_model::authorize_unlock_destination`. Commits the hash-chained audit record
    /// (`sync_data()`) FIRST, and ONLY THEN commits `WalOp::UnlockDestination` to the WAL so any
    /// audit ledger write/symlink/permission failure leaves the destination LOCKED (`R1-08`).
    pub fn unlock_destination(
        &mut self,
        grant: &UnlockDestinationGrantV1,
        public_key_bytes: &[u8],
        expected_key_id: Option<&str>,
        now_unix: u64,
        audit_ledger_path: Option<&Path>,
    ) -> Result<UnlockDestinationReceipt> {
        if self.handed_off {
            return Err(anyhow!("WAL store handed off to successor"));
        }
        if let Some(expected) = expected_key_id {
            if grant.key_id != expected {
                return Err(anyhow!(
                    "unlock_destination rejected (fail-closed): grant key_id `{}` does not match public key file key_id `{expected}`",
                    grant.key_id
                ));
            }
        }
        let format_valid = grant.validate_fields().is_ok();
        let sig_valid = grant.verify_signature(public_key_bytes);
        let key = dest_key(&grant.workload_id, &grant.destination);
        let target_matches = validate_target_workload_id(&grant.workload_id).is_ok()
            && !grant.destination.is_empty()
            && self.destinations.contains_key(&key);
        let currently_locked = self
            .destinations
            .get(&key)
            .map(|d| d.persistent_locked)
            .unwrap_or(false);
        let head_hash_matches = grant.wal_head_hash == self.head_hash;
        let wal_seq_matches = grant.wal_seq == self.seq;
        let grant_already_used = self.used_unlock_grant_ids.contains(&grant.grant_id);

        let wal_high_water_unix = self.high_water_wall_ms / 1_000;
        let max_backward_jitter_secs = self.policy.max_clock_backward_jitter_ms / 1_000;
        let auth = match authorize_unlock_destination_with_clock_guard(
            UnlockAuthInput {
                sig_valid,
                format_valid,
                issued_at_unix: grant.issued_at_unix,
                expires_at_unix: grant.expires_at_unix,
                now_unix,
                target_matches,
                head_hash_matches,
                wal_seq_matches,
                grant_already_used,
                currently_locked,
            },
            wal_high_water_unix,
            max_backward_jitter_secs,
        ) {
            Ok(outcome) => outcome,
            Err(clock_err) => {
                self.clock_rollback_events = self.clock_rollback_events.saturating_add(1);
                return Err(anyhow!(
                    "unlock_destination rejected (fail-closed): {clock_err}"
                ));
            }
        };
        if !auth.authorized {
            return Err(anyhow!(
                "unlock_destination rejected (fail-closed): {:?}",
                auth.error
            ));
        }
        let effective_now_unix = now_unix.max(wal_high_water_unix);

        let ledger_path = audit_ledger_path.map(Path::to_path_buf).unwrap_or_else(|| {
            self.wal_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("unlock-audit.jsonl")
        });
        // Validate audit ledger path, existing hash chain, and trailing newline BEFORE mutating WAL.
        let (prev_audit_seq, prev_audit_hash, audit_needs_leading_newline) =
            inspect_unlock_audit_ledger_tail(&ledger_path)?;

        let prior_wal_head_hash = self.head_hash.clone();
        let prior_wal_seq = self.seq;
        let grant_sha256 = sha256_hex(&serde_json::to_vec(grant)?);
        let op = WalOp::UnlockDestination {
            key,
            grant_id: grant.grant_id.clone(),
            key_id: grant.key_id.clone(),
            reason: grant.reason.clone(),
            unlocked_at_unix: effective_now_unix,
            grant_sha256: grant_sha256.clone(),
            prior_wal_head_hash: prior_wal_head_hash.clone(),
        };

        // Deterministically pre-compute the exact post-unlock WAL seq, entry hash, and serialized
        // WAL entry bytes BEFORE writing any audit record so both WAL sequence overflow and the
        // 64 MiB hard cap fail closed with zero audit record written (`R1-08`, `R2A-05`).
        let new_wal_seq = wal_next_seq(self.seq).ok_or_else(|| anyhow!("WAL sequence overflow"))?;
        let new_wal_head_hash = compute_wal_hash(new_wal_seq, &self.head_hash, &op)?;
        let preflight_entry = WalEntry {
            seq: new_wal_seq,
            prev_hash: self.head_hash.clone(),
            entry_hash: new_wal_head_hash.clone(),
            op: op.clone(),
        };
        let mut preflight_buf = Vec::new();
        if self.needs_leading_newline {
            preflight_buf.push(b'\n');
        }
        serde_json::to_writer(&mut preflight_buf, &preflight_entry)?;
        preflight_buf.push(b'\n');
        if !wal_wal_size_allowed(
            self.wal_bytes_approx
                .saturating_add(preflight_buf.len() as u64),
        ) {
            return Err(anyhow!(
                "WAL would exceed 64 MiB limit; compact WAL and re-sign unlock grant against the new WAL head"
            ));
        }

        let audit_seq = prev_audit_seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("unlock audit ledger sequence overflow"))?;
        let mut audit_rec = UnlockAuditRecord {
            schema_version: UNLOCK_AUDIT_SCHEMA_VERSION.to_string(),
            seq: audit_seq,
            prev_hash: prev_audit_hash,
            entry_hash: String::new(),
            grant_id: grant.grant_id.clone(),
            key_id: grant.key_id.clone(),
            workload_id: grant.workload_id.clone(),
            destination: grant.destination.clone(),
            reason: grant.reason.clone(),
            unlocked_at_unix: effective_now_unix,
            grant_sha256: grant_sha256.clone(),
            prior_wal_head_hash: prior_wal_head_hash.clone(),
            prior_wal_seq,
            new_wal_head_hash: new_wal_head_hash.clone(),
            new_wal_seq,
        };
        audit_rec.entry_hash = compute_unlock_audit_hash(&audit_rec);

        // Commit audit record durably FIRST; if opening/writing/syncing fails, return Err and
        // leave the WAL untouched and the destination LOCKED.
        append_unlock_audit_record(&ledger_path, &audit_rec, audit_needs_leading_newline)?;

        // ONLY AFTER durable audit commit succeeds, append `WalOp::UnlockDestination` to the WAL.
        self.append_op(op)?;

        Ok(UnlockDestinationReceipt {
            schema_version: UNLOCK_AUDIT_SCHEMA_VERSION.to_string(),
            grant_id: grant.grant_id.clone(),
            key_id: grant.key_id.clone(),
            workload_id: grant.workload_id.clone(),
            destination: grant.destination.clone(),
            reason: grant.reason.clone(),
            unlocked_at_unix: effective_now_unix,
            grant_sha256,
            prior_wal_head_hash,
            prior_wal_seq,
            new_wal_head_hash,
            new_wal_seq,
            audit_ledger_path: ledger_path.display().to_string(),
            audit_entry_seq: audit_rec.seq,
            audit_entry_hash: audit_rec.entry_hash,
        })
    }

    pub fn snapshot(
        &mut self,
        workload_id: &str,
        destination: &str,
        now_ms: u64,
    ) -> BudgetSnapshot {
        let key = dest_key(workload_id, destination);
        let burst_ms = self.policy.burst_window_ms;
        let lru_cap = self.policy.exempt_dedup_lru_capacity;
        self.destinations
            .entry(key)
            .or_insert_with(|| DestinationState::with_lru_capacity(lru_cap))
            .snapshot(now_ms, burst_ms)
    }

    fn append_op(&mut self, op: WalOp) -> Result<()> {
        if self.handed_off {
            return Err(anyhow!("WAL store handed off to successor"));
        }
        let encode_entry = |cur_seq: u64,
                            cur_head_hash: &str,
                            needs_leading_newline: bool,
                            op: &WalOp|
         -> Result<(u64, String, Vec<u8>)> {
            let next_seq = wal_next_seq(cur_seq).ok_or_else(|| anyhow!("WAL sequence overflow"))?;
            let entry_hash = compute_wal_hash(next_seq, cur_head_hash, op)?;
            let entry = WalEntry {
                seq: next_seq,
                prev_hash: cur_head_hash.to_string(),
                entry_hash: entry_hash.clone(),
                op: op.clone(),
            };
            let mut buf = Vec::new();
            if needs_leading_newline {
                buf.push(b'\n');
            }
            serde_json::to_writer(&mut buf, &entry)?;
            buf.push(b'\n');
            Ok((next_seq, entry_hash, buf))
        };

        let (mut next_seq, mut entry_hash, mut buf) =
            encode_entry(self.seq, &self.head_hash, self.needs_leading_newline, &op)?;

        // Pre-write 64 MiB hard-cap guard: compact BEFORE writing if appending `buf` would
        // exceed `MAX_WAL_BYTES`, then re-encode against the compacted WAL head and fail closed
        // if even after compaction the write would exceed `MAX_WAL_BYTES`.
        // Silent pre-write compaction is forbidden for `WalOp::UnlockDestination` because it
        // would shift `seq`/`prev_hash` out from under the already-fsynced audit record (`R2A-05`).
        if !wal_wal_size_allowed(self.wal_bytes_approx.saturating_add(buf.len() as u64)) {
            if matches!(op, WalOp::UnlockDestination { .. }) {
                return Err(anyhow!(
                    "WAL would exceed 64 MiB limit; compact WAL and re-sign unlock grant against the new WAL head"
                ));
            }
            self.compact()?;
            let rebuilt = encode_entry(self.seq, &self.head_hash, self.needs_leading_newline, &op)?;
            next_seq = rebuilt.0;
            entry_hash = rebuilt.1;
            buf = rebuilt.2;
            if !wal_wal_size_allowed(self.wal_bytes_approx.saturating_add(buf.len() as u64)) {
                return Err(anyhow!(
                    "WAL append would exceed {} byte hard limit even after compaction (current={} + entry={})",
                    MAX_WAL_BYTES,
                    self.wal_bytes_approx,
                    buf.len()
                ));
            }
        }

        // Single `write_all` with O_APPEND keeps each WAL record atomic against SIGKILL tearing.
        self.wal_file.write_all(&buf)?;
        self.needs_leading_newline = false;
        self.wal_file.flush()?;
        let must_sync_disk = match self.policy.wal_sync_mode {
            WalSyncMode::Strict => true,
            WalSyncMode::RiskImmediate => match &op {
                WalOp::RecordTaint(_)
                | WalOp::CompactionSnapshot { .. }
                | WalOp::UnlockDestination { .. } => true,
                WalOp::RecordEgress {
                    high_entropy_bytes,
                    high_entropy_bits,
                    chunk_count,
                    exempt_artifacts,
                    exempt_artifact_bytes,
                    exempt_uuids,
                    exempt_uuid_bytes,
                    exempt_dedup_new_digests,
                    ..
                } => {
                    *high_entropy_bytes > 0
                        || *high_entropy_bits > 0
                        || *chunk_count > 0
                        || *exempt_artifacts > 0
                        || *exempt_artifact_bytes > 0
                        || *exempt_uuids > 0
                        || *exempt_uuid_bytes > 0
                        || !exempt_dedup_new_digests.is_empty()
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
            &mut self.used_unlock_grant_ids,
            &mut self.high_water_wall_ms,
            &op,
            &self.policy,
        );
        self.seq = next_seq;
        self.head_hash = entry_hash;
        self.entries_since_compact += 1;
        self.wal_bytes_approx = self.wal_bytes_approx.saturating_add(buf.len() as u64);

        // Post-write auto-compaction uses bytes added SINCE the last compaction so a large
        // compacted snapshot never triggers thrashing compaction on every subsequent append.
        let bytes_since_compact = self
            .wal_bytes_approx
            .saturating_sub(self.last_compacted_bytes);
        let wal_dec = evaluate_wal_compaction_and_warning(
            self.entries_since_compact,
            self.policy.max_wal_entries,
            bytes_since_compact,
            self.policy.wal_compact_bytes,
            0,
            MAX_WAL_BYTES,
        );
        if wal_dec.should_compact {
            self.compact()?;
        }
        let post_dec = evaluate_wal_compaction_and_warning(
            self.entries_since_compact,
            self.policy.max_wal_entries,
            self.wal_bytes_approx,
            self.policy.wal_compact_bytes,
            self.policy.wal_warn_bytes,
            MAX_WAL_BYTES,
        );
        if post_dec.warn_high_watermark {
            self.wal_size_warnings = self.wal_size_warnings.saturating_add(1);
            eprintln!(
                "WARN veil-proxy: WAL size {} bytes reached warning threshold {} bytes (hard limit {} bytes)",
                self.wal_bytes_approx, self.policy.wal_warn_bytes, MAX_WAL_BYTES
            );
        }
        Ok(())
    }
}

impl Drop for PersistentStateStore {
    fn drop(&mut self) {
        if !self.handed_off {
            let _ = self.wal_file.flush();
            let _ = self.wal_file.sync_data();
        }
    }
}

fn apply_op(
    tainted: &mut BTreeMap<String, TaintRecord>,
    dests: &mut BTreeMap<String, DestinationState>,
    used_unlock_grant_ids: &mut BTreeSet<String>,
    high_water_wall_ms: &mut u64,
    op: &WalOp,
    policy: &BudgetPolicy,
) {
    match op {
        WalOp::CompactionSnapshot {
            tainted: t_list,
            destinations: d_map,
            used_unlock_grant_ids: used_ids,
            high_water_wall_ms: snap_hw_ms,
        } => {
            *high_water_wall_ms = (*high_water_wall_ms).max(*snap_hw_ms);
            tainted.clear();
            for rec in t_list {
                *high_water_wall_ms = (*high_water_wall_ms).max(rec.recorded_at_ms);
                tainted.insert(rec.content_sha256.clone(), rec.clone());
            }
            used_unlock_grant_ids.clear();
            for id in used_ids {
                used_unlock_grant_ids.insert(id.clone());
            }
            dests.clear();
            for (k, c) in d_map {
                for &(ts, _) in &c.burst_events {
                    *high_water_wall_ms = (*high_water_wall_ms).max(ts);
                }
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
                    exempt_dedup_lru: BoundedDigestLru::from_mru_hex_slice(
                        policy.exempt_dedup_lru_capacity,
                        &c.exempt_dedup_lru_mru,
                    ),
                };
                for frag in &c.window {
                    st.push_fragment(frag.clone());
                }
                dests.insert(k.clone(), st);
            }
        }
        WalOp::RecordTaint(rec) => {
            *high_water_wall_ms = (*high_water_wall_ms).max(rec.recorded_at_ms);
            tainted.insert(rec.content_sha256.clone(), rec.clone());
        }
        WalOp::UnlockDestination {
            key,
            grant_id,
            unlocked_at_unix,
            ..
        } => {
            *high_water_wall_ms = (*high_water_wall_ms).max(unlocked_at_unix.saturating_mul(1_000));
            used_unlock_grant_ids.insert(grant_id.clone());
            if let Some(st) = dests.get_mut(key) {
                st.persistent_locked = false;
                st.persistent_entropy_bytes = 0;
                st.persistent_entropy_bits = 0;
                st.persistent_chunks = 0;
                st.persistent_exempt_artifacts = 0;
                st.persistent_exempt_artifact_bytes = 0;
                st.persistent_exempt_uuids = 0;
                st.persistent_exempt_uuid_bytes = 0;
                st.burst_events.clear();
                st.exempt_dedup_lru.clear();
            }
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
            exempt_dedup_new_digests,
            exempt_dedup_hit_digests,
        } => {
            *high_water_wall_ms = (*high_water_wall_ms).max(*timestamp_ms);
            let st = dests.entry(key.clone()).or_insert_with(|| {
                DestinationState::with_lru_capacity(policy.exempt_dedup_lru_capacity)
            });
            st.exempt_dedup_lru
                .set_capacity(policy.exempt_dedup_lru_capacity);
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
            if !st.persistent_locked && policy.exempt_dedup_lru_capacity > 0 {
                for h in exempt_dedup_hit_digests {
                    if let Some(d) = decode_hex_32(h) {
                        st.exempt_dedup_lru.touch(&d);
                    }
                }
                for h in exempt_dedup_new_digests {
                    if let Some(d) = decode_hex_32(h) {
                        st.exempt_dedup_lru.insert_or_touch(d);
                    }
                }
            }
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

fn is_valid_safe_id(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_target_field(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

/// Validates a `workload_id` used in `dest_key = "{workload_id}::{destination}"`.
/// Strictly rejects any `':'` inside `workload_id` so `dest_key` is strictly injective
/// (e.g. `("foo:", "bar")` cannot collide with `("foo", ":bar")`) while preserving IPv6
/// `[::1]` destinations (`R1-08`, `R2A-01`).
pub fn validate_target_workload_id(workload_id: &str) -> Result<()> {
    if !is_valid_target_field(workload_id, 128) || workload_id.contains(':') {
        return Err(anyhow!(
            "invalid workload_id (must be 1..=128 printable non-whitespace ASCII chars and must not contain `:`)"
        ));
    }
    Ok(())
}

fn is_lower_hex_exact(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_unlock_reason(reason: &str) -> bool {
    if !(8..=200).contains(&reason.len()) {
        return false;
    }
    if !reason.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return false;
    }
    let lc = reason.to_ascii_lowercase();
    const FORBIDDEN_PATH_SUBSTRS: &[&str] = &[
        "/users/",
        "/home/",
        "/etc/",
        "/var/",
        "/tmp/",
        "/library/",
        "/private/",
        "c:\\",
        "\\\\",
        "~/",
    ];
    if FORBIDDEN_PATH_SUBSTRS.iter().any(|p| lc.contains(p)) {
        return false;
    }
    const FORBIDDEN_SECRET_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "github_pat_",
        "sk-",
        "sk_",
        "pk_live_",
        "pk_test_",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "AIza",
        "eyJ",
        "npm_",
        "pypi-",
        "hf_",
        "glpat-",
        "VEIL_",
        "SG.",
    ];
    if FORBIDDEN_SECRET_PREFIXES.iter().any(|p| reason.contains(p)) {
        return false;
    }
    if lc.contains("private key") || lc.contains("begin rsa") || lc.contains("begin openssh") {
        return false;
    }
    true
}

impl UnlockDestinationGrantV1 {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(UNLOCK_GRANT_SIGNING_DOMAIN);
        let push_str = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        push_str(&mut buf, &self.schema_version);
        push_str(&mut buf, &self.grant_id);
        push_str(&mut buf, &self.workload_id);
        push_str(&mut buf, &self.destination);
        push_str(&mut buf, &self.wal_head_hash);
        buf.extend_from_slice(&self.wal_seq.to_be_bytes());
        buf.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        push_str(&mut buf, &self.reason);
        push_str(&mut buf, &self.key_id);
        buf
    }

    pub fn validate_fields(&self) -> Result<()> {
        if self.schema_version != UNLOCK_GRANT_SCHEMA_VERSION {
            return Err(anyhow!(
                "unsupported unlock grant schema_version `{}`",
                self.schema_version
            ));
        }
        if !is_valid_safe_id(&self.grant_id, 64) {
            return Err(anyhow!(
                "invalid grant_id (must be 1..=64 ASCII [A-Za-z0-9._-] without `..`)"
            ));
        }
        if !is_valid_safe_id(&self.key_id, 64) {
            return Err(anyhow!(
                "invalid key_id (must be 1..=64 ASCII [A-Za-z0-9._-] without `..`)"
            ));
        }
        validate_target_workload_id(&self.workload_id)?;
        if !is_valid_target_field(&self.destination, 256) {
            return Err(anyhow!("invalid destination"));
        }
        if !is_lower_hex_exact(&self.wal_head_hash, 64) {
            return Err(anyhow!("wal_head_hash must be 64 lowercase hex characters"));
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(anyhow!("expires_at_unix must be > issued_at_unix"));
        }
        let ttl = self.expires_at_unix - self.issued_at_unix;
        if ttl == 0 || ttl > MAX_UNLOCK_GRANT_TTL_SECS {
            return Err(anyhow!(
                "grant TTL {ttl}s out of allowed range 1..={MAX_UNLOCK_GRANT_TTL_SECS}s"
            ));
        }
        if !is_valid_unlock_reason(&self.reason) {
            return Err(anyhow!(
                "reason must be 8..=200 printable ASCII characters with no host paths or secret tokens"
            ));
        }
        if !is_lower_hex_exact(&self.signature_hex, 128) {
            return Err(anyhow!(
                "signature_hex must be 128 lowercase hex characters"
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        grant_id: String,
        workload_id: String,
        destination: String,
        wal_head_hash: String,
        wal_seq: u64,
        issued_at_unix: u64,
        ttl_secs: u64,
        reason: String,
        key_id: String,
        keypair: &Ed25519KeyPair,
    ) -> Result<Self> {
        if ttl_secs == 0 || ttl_secs > MAX_UNLOCK_GRANT_TTL_SECS {
            return Err(anyhow!(
                "ttl_secs must be in 1..={MAX_UNLOCK_GRANT_TTL_SECS} (got {ttl_secs})"
            ));
        }
        let expires_at_unix = issued_at_unix
            .checked_add(ttl_secs)
            .ok_or_else(|| anyhow!("expires_at_unix overflow"))?;
        let mut grant = Self {
            schema_version: UNLOCK_GRANT_SCHEMA_VERSION.to_string(),
            grant_id,
            workload_id,
            destination,
            wal_head_hash,
            wal_seq,
            issued_at_unix,
            expires_at_unix,
            reason,
            key_id,
            signature_hex: "0".repeat(128),
        };
        grant.validate_fields()?;
        let sig = keypair.sign(&grant.canonical_signing_bytes());
        grant.signature_hex = hex::encode(sig.as_ref());
        Ok(grant)
    }

    pub fn verify_signature(&self, public_key_bytes: &[u8]) -> bool {
        if public_key_bytes.len() != 32 || !is_lower_hex_exact(&self.signature_hex, 128) {
            return false;
        }
        let Ok(sig_bytes) = hex::decode(&self.signature_hex) else {
            return false;
        };
        if sig_bytes.len() != 64 {
            return false;
        }
        let msg = self.canonical_signing_bytes();
        UnparsedPublicKey::new(&ED25519, public_key_bytes)
            .verify(&msg, &sig_bytes)
            .is_ok()
    }
}

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    require_0600: bool,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("stat {label} {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(anyhow!(
            "refusing symlink or non-regular {label} {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .with_context(|| format!("open {label} {}", path.display()))?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(anyhow!("refusing non-regular {label} {}", path.display()));
    }
    #[cfg(unix)]
    if require_0600 {
        let mode = fmeta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(anyhow!(
                "{label} {} must have strict 0600 permissions (got {mode:04o})",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = require_0600;
    if fmeta.len() > max_bytes {
        return Err(anyhow!(
            "{label} {} exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(fmeta.len().min(max_bytes) as usize));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("read {label} {}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(anyhow!(
            "{label} {} exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    Ok(buf)
}

/// Load a 32-byte Ed25519 public key (and optional `key_id` when present in `veil-presign` JSON)
/// from either `veil-presign` JSON (`public_key_hex` or `verifying_key_hex`) or a 64-char raw hex
/// file (`O_NOFOLLOW`, bounded size) (`R1-16`).
pub fn load_ed25519_public_key_file(path: &Path) -> Result<(Vec<u8>, Option<String>)> {
    let raw = read_regular_file_bounded(path, MAX_KEY_FILE_BYTES, false, "public key")?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow!("public key {} is not valid UTF-8", path.display()))?
        .trim();
    let (hex_str, key_id) = if text.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(text)
            .with_context(|| format!("parse public key JSON {}", path.display()))?;
        let key_hex = val
            .get("public_key_hex")
            .or_else(|| val.get("verifying_key_hex"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .ok_or_else(|| {
                anyhow!(
                    "public key JSON {} missing `public_key_hex` or `verifying_key_hex`",
                    path.display()
                )
            })?
            .to_string();
        let extracted_key_id = match val.get("key_id") {
            Some(v) => {
                let s = v.as_str().map(str::trim).ok_or_else(|| {
                    anyhow!("public key JSON {} has non-string `key_id`", path.display())
                })?;
                if s.is_empty() {
                    return Err(anyhow!(
                        "public key JSON {} has empty `key_id`",
                        path.display()
                    ));
                }
                Some(s.to_string())
            }
            None => None,
        };
        (key_hex, extracted_key_id)
    } else {
        (text.to_string(), None)
    };
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(anyhow!(
            "public key {} must be 64 hex characters (32 bytes)",
            path.display()
        ));
    }
    let bytes = hex::decode(&hex_str)?;
    if bytes.len() != 32 {
        return Err(anyhow!("public key must decode to 32 bytes"));
    }
    Ok((bytes, key_id))
}

/// Load an Ed25519 signing keypair from either `veil-presign` JSON (`secret_key_hex`/`seed_hex`),
/// a 64-char raw hex seed file, or a PKCS#8 Ed25519 file (`0600` required on Unix, `O_NOFOLLOW`,
/// bounded size, zeroized read buffer).
pub fn load_ed25519_secret_key_file(path: &Path) -> Result<Ed25519KeyPair> {
    let raw = read_regular_file_bounded(path, MAX_KEY_FILE_BYTES, true, "secret key")?;
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if trimmed.starts_with('{') {
            let val: serde_json::Value = serde_json::from_str(trimmed)
                .map_err(|_| anyhow!("invalid secret key JSON in {}", path.display()))?;
            let hex_val = val
                .get("secret_key_hex")
                .or_else(|| val.get("seed_hex"))
                .or_else(|| val.get("signing_key_hex"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .ok_or_else(|| {
                    anyhow!(
                        "secret key JSON {} missing `secret_key_hex` or `seed_hex`",
                        path.display()
                    )
                })?;
            return parse_ed25519_secret_hex(hex_val);
        }
        if (trimmed.len() == 64 || trimmed.len() == 128)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return parse_ed25519_secret_hex(trimmed);
        }
    }
    Ed25519KeyPair::from_pkcs8(&raw)
        .map_err(|_| anyhow!("failed to parse Ed25519 secret key from {}", path.display()))
}

fn parse_ed25519_secret_hex(hex_str: &str) -> Result<Ed25519KeyPair> {
    let decoded = Zeroizing::new(
        hex::decode(hex_str).map_err(|_| anyhow!("invalid hex in Ed25519 secret key"))?,
    );
    match decoded.len() {
        32 => Ed25519KeyPair::from_seed_unchecked(&decoded)
            .map_err(|_| anyhow!("invalid 32-byte Ed25519 seed")),
        64 => {
            let kp = Ed25519KeyPair::from_seed_unchecked(&decoded[..32])
                .map_err(|_| anyhow!("invalid Ed25519 seed in 64-byte key"))?;
            if kp.public_key().as_ref() != &decoded[32..64] {
                return Err(anyhow!("64-byte Ed25519 secret key public suffix mismatch"));
            }
            Ok(kp)
        }
        _ => Err(anyhow!(
            "Ed25519 secret key hex must decode to 32 or 64 bytes"
        )),
    }
}

pub fn load_unlock_grant_file(path: &Path) -> Result<UnlockDestinationGrantV1> {
    let raw = read_regular_file_bounded(path, MAX_GRANT_FILE_BYTES, false, "unlock grant")?;
    let grant: UnlockDestinationGrantV1 = serde_json::from_slice(&raw)
        .with_context(|| format!("parse unlock grant JSON {}", path.display()))?;
    Ok(grant)
}

fn compute_unlock_audit_hash(rec: &UnlockAuditRecord) -> String {
    let mut ctx = ShaContext::new(&SHA256);
    ctx.update(UNLOCK_AUDIT_CHAIN_DOMAIN);
    let push_str = |c: &mut ShaContext, s: &str| {
        c.update(&(s.len() as u32).to_be_bytes());
        c.update(s.as_bytes());
    };
    push_str(&mut ctx, &rec.schema_version);
    ctx.update(&rec.seq.to_be_bytes());
    push_str(&mut ctx, &rec.prev_hash);
    push_str(&mut ctx, &rec.grant_id);
    push_str(&mut ctx, &rec.key_id);
    push_str(&mut ctx, &rec.workload_id);
    push_str(&mut ctx, &rec.destination);
    push_str(&mut ctx, &rec.reason);
    ctx.update(&rec.unlocked_at_unix.to_be_bytes());
    push_str(&mut ctx, &rec.grant_sha256);
    push_str(&mut ctx, &rec.prior_wal_head_hash);
    ctx.update(&rec.prior_wal_seq.to_be_bytes());
    push_str(&mut ctx, &rec.new_wal_head_hash);
    ctx.update(&rec.new_wal_seq.to_be_bytes());
    hex::encode(ctx.finish().as_ref())
}

fn inspect_unlock_audit_ledger_tail(ledger_path: &Path) -> Result<(u64, String, bool)> {
    let parent = ledger_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_state_dir(parent)?;
    match fs::symlink_metadata(ledger_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing symlink or non-regular unlock audit ledger {}",
                    ledger_path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((0, "0".repeat(64), false));
        }
        Err(e) => return Err(e.into()),
    }
    let Some(raw) = read_wal_bytes_no_follow_bounded(ledger_path, MAX_UNLOCK_AUDIT_BYTES)? else {
        return Ok((0, "0".repeat(64), false));
    };
    let needs_leading_newline = !raw.is_empty() && !raw.ends_with(b"\n");
    let records = verify_unlock_audit_ledger_bytes(&raw)?;
    match records.last() {
        Some(last) => Ok((last.seq, last.entry_hash.clone(), needs_leading_newline)),
        None => Ok((0, "0".repeat(64), needs_leading_newline)),
    }
}

/// Verify every entry and hash-chain link in an `unlock-audit.jsonl` ledger file fail-closed.
pub fn verify_unlock_audit_ledger(ledger_path: &Path) -> Result<Vec<UnlockAuditRecord>> {
    let Some(raw) = read_wal_bytes_no_follow_bounded(ledger_path, MAX_UNLOCK_AUDIT_BYTES)? else {
        return Ok(Vec::new());
    };
    verify_unlock_audit_ledger_bytes(&raw)
}

fn verify_unlock_audit_ledger_bytes(raw: &[u8]) -> Result<Vec<UnlockAuditRecord>> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| anyhow!("invalid UTF-8 in unlock audit ledger: {e}"))?;
    let mut seq = 0u64;
    let mut head = "0".repeat(64);
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let rec: UnlockAuditRecord = serde_json::from_str(line)
            .with_context(|| format!("parse unlock audit record line {}", idx + 1))?;
        if rec.schema_version != UNLOCK_AUDIT_SCHEMA_VERSION {
            return Err(anyhow!(
                "unlock audit ledger line {} has invalid schema_version",
                idx + 1
            ));
        }
        let expected_seq = seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("unlock audit sequence overflow"))?;
        if rec.seq != expected_seq {
            return Err(anyhow!(
                "unlock audit ledger sequence mismatch at line {}: expected {}, got {}",
                idx + 1,
                expected_seq,
                rec.seq
            ));
        }
        if rec.prev_hash != head {
            return Err(anyhow!(
                "unlock audit ledger hash chain broken at seq {}",
                rec.seq
            ));
        }
        let expected_hash = compute_unlock_audit_hash(&rec);
        if rec.entry_hash != expected_hash {
            return Err(anyhow!(
                "unlock audit ledger tamper detected at seq {}",
                rec.seq
            ));
        }
        seq = rec.seq;
        head = rec.entry_hash.clone();
        out.push(rec);
    }
    Ok(out)
}

fn append_unlock_audit_record(
    ledger_path: &Path,
    rec: &UnlockAuditRecord,
    needs_leading_newline: bool,
) -> Result<()> {
    let existed = match fs::symlink_metadata(ledger_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing symlink or non-regular unlock audit ledger {}",
                    ledger_path.display()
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
    let mut file = opts
        .open(ledger_path)
        .with_context(|| format!("open unlock audit ledger {}", ledger_path.display()))?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(anyhow!(
            "refusing non-regular unlock audit ledger {}",
            ledger_path.display()
        ));
    }
    #[cfg(unix)]
    if !existed || (fmeta.permissions().mode() & 0o777) != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    let mut buf = Vec::new();
    if needs_leading_newline {
        buf.push(b'\n');
    }
    serde_json::to_writer(&mut buf, rec)?;
    buf.push(b'\n');
    file.write_all(&buf)?;
    file.flush()?;
    file.sync_data()?;
    Ok(())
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
        let base_ms = now_epoch_ms();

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
                    base_ms + 1_000,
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
                    base_ms + 36_000_000,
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
        let base_ms = now_epoch_ms();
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
                    base_ms + 1_000,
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
                    base_ms + 90_000,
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
        let snap = recovered.snapshot("agent-mini", "api.upstream.invalid", base_ms + 90_000);
        assert_eq!(snap.persistent_entropy_bytes, 36);
        assert_eq!(snap.persistent_entropy_bits, 110);

        // Subsequent request stays permanently locked and appends cleanly to the recovered WAL.
        let (r3, _) = recovered
            .evaluate_and_charge_budget(
                "agent-mini",
                "api.upstream.invalid",
                base_ms + 120_000,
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
        let base_ms = now_epoch_ms();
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
                    base_ms + 1_000,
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
                    base_ms + 1_000,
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
            used_unlock_grant_ids: Vec::new(),
            high_water_wall_ms: 0,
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

    #[test]
    fn r2a_01_single_colon_workload_id_rejected_for_strict_dest_key_injectivity() {
        // ("foo:", "bar") vs ("foo", ":bar") would both format to "foo:::bar" unless any `:`
        // is rejected in `workload_id`.
        assert!(
            validate_target_workload_id("foo:").is_err(),
            "single trailing colon in workload_id must be rejected"
        );
        assert!(
            validate_target_workload_id("foo:bar").is_err(),
            "single interior colon in workload_id must be rejected"
        );
        assert!(
            validate_target_workload_id("foo").is_ok(),
            "valid workload_id without colons must succeed"
        );

        // ProxyConfigFile::validate rejects `workload_id = "foo:"` while permitting IPv6 `[::1]` upstream.
        let mut cfg = crate::config::ProxyConfigFile::parse_toml(
            r#"
[server]
listen_addr = "127.0.0.1:18080"
workload_id = "foo"
[upstream]
base_url = "https://[::1]:19443"
"#,
        )
        .expect("valid workload_id with IPv6 [::1] upstream must parse and validate");
        assert!(cfg.validate().is_ok());

        cfg.server.workload_id = "foo:".to_string();
        assert!(
            cfg.validate().is_err(),
            "ProxyConfigFile::validate must reject workload_id containing `:`"
        );

        // UnlockDestinationGrantV1::validate_fields rejects ("foo:", "bar") while allowing ("foo", "[::1]").
        let grant_bad = UnlockDestinationGrantV1 {
            schema_version: UNLOCK_GRANT_SCHEMA_VERSION.to_string(),
            grant_id: "grant-r2a01-bad".to_string(),
            workload_id: "foo:".to_string(),
            destination: "bar".to_string(),
            wal_head_hash: "a".repeat(64),
            wal_seq: 1,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_000_300,
            reason: "Testing strict dest_key injectivity".to_string(),
            key_id: "ops-key-1".to_string(),
            signature_hex: "b".repeat(128),
        };
        assert!(
            grant_bad.validate_fields().is_err(),
            "UnlockDestinationGrantV1::validate_fields must reject workload_id `foo:`"
        );

        let grant_ipv6 = UnlockDestinationGrantV1 {
            workload_id: "foo".to_string(),
            destination: "https://[::1]:19443".to_string(),
            ..grant_bad
        };
        assert!(
            grant_ipv6.validate_fields().is_ok(),
            "UnlockDestinationGrantV1::validate_fields must preserve IPv6 [::1] destinations"
        );
    }

    #[test]
    fn r2a_02_post_handoff_wal_write_latch_fails_closed() {
        let dir = tempdir().unwrap();
        let mut store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();

        let workload = "handoff-agent";
        let dest = "https://api.example.invalid";
        let (lock_res, _) = store
            .evaluate_and_charge_budget(workload, dest, 1_000, 64, 40, 160, &["blob".to_string()])
            .unwrap();
        assert!(lock_res.is_err());
        assert!(store.is_persistent_locked(workload, dest));

        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed).unwrap();
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let now_unix = 1_700_000_200u64;
        let grant = UnlockDestinationGrantV1::sign_new(
            "grant-handoff-01".to_string(),
            workload.to_string(),
            dest.to_string(),
            store.head_hash().to_string(),
            store.seq(),
            now_unix - 10,
            300,
            "Verified incident for post-handoff latch test".to_string(),
            "ops-key-1".to_string(),
            &kp,
        )
        .unwrap();

        store.flush_and_sync().unwrap();
        let wal_before = fs::read(store.wal_path()).unwrap();
        let seq_before = store.seq();
        let head_before = store.head_hash().to_string();

        // Latch store as handed off to successor.
        store.release_lock_for_handoff();

        // 1. evaluate_and_charge_budget_with_dedup fails closed without writing WAL.
        let eval_err = store
            .evaluate_and_charge_budget_with_dedup(
                workload,
                "https://other.example.invalid",
                2_000,
                32,
                0,
                0,
                0,
                0,
                0,
                0,
                &[],
                &[],
                &[],
            )
            .expect_err("evaluate_and_charge_budget_with_dedup must fail closed after handoff");
        assert!(
            eval_err
                .to_string()
                .contains("WAL store handed off to successor"),
            "unexpected error: {eval_err}"
        );

        // 2. Direct append_op fails closed without writing WAL.
        let append_err = store
            .append_op(WalOp::RecordTaint(TaintRecord {
                content_sha256: sha256_hex(b"post-handoff-secret"),
                origin_session: "sess-post".to_string(),
                trust: TrustLevel::Untrusted,
                sensitivity: SensitivityLevel::HighlySensitive,
                label: "post-handoff".to_string(),
                recorded_at_ms: 2_001,
            }))
            .expect_err("append_op must fail closed after handoff");
        assert!(
            append_err
                .to_string()
                .contains("WAL store handed off to successor"),
            "unexpected error: {append_err}"
        );

        // 3. compact fails closed without writing WAL.
        let compact_err = store
            .compact()
            .expect_err("compact must fail closed after handoff");
        assert!(
            compact_err
                .to_string()
                .contains("WAL store handed off to successor"),
            "unexpected error: {compact_err}"
        );

        // 4. unlock_destination fails closed without writing audit ledger or WAL.
        let audit_path = dir.path().join("post-handoff-audit.jsonl");
        let unlock_err = store
            .unlock_destination(
                &grant,
                kp.public_key().as_ref(),
                Some("ops-key-1"),
                now_unix,
                Some(&audit_path),
            )
            .expect_err("unlock_destination must fail closed after handoff");
        assert!(
            unlock_err
                .to_string()
                .contains("WAL store handed off to successor"),
            "unexpected error: {unlock_err}"
        );
        assert!(
            !audit_path.exists(),
            "post-handoff unlock_destination must not create or append to audit ledger"
        );
        assert!(store.is_persistent_locked(workload, dest));

        // WAL bytes and store metadata must remain untouched.
        assert_eq!(store.seq(), seq_before);
        assert_eq!(store.head_hash(), head_before);
        assert_eq!(fs::read(store.wal_path()).unwrap(), wal_before);
    }

    #[test]
    fn r1_04_wal_anti_thrashing_and_prewrite_compact_64mib_guards() {
        // Part A: Anti-thrashing — a compacted snapshot larger than `wal_compact_bytes` MUST NOT
        // trigger compaction on every subsequent append; compaction fires only once delta bytes
        // since the last compaction reach `wal_compact_bytes`.
        {
            let dir = tempdir().unwrap();
            let policy = BudgetPolicy {
                max_wal_entries: 100_000,
                wal_compact_bytes: 2_048,
                wal_warn_bytes: 64 * 1024,
                ..BudgetPolicy::default()
            };
            let mut store = PersistentStateStore::open(dir.path(), policy).unwrap();
            for i in 0..30u64 {
                store
                    .record_taint(
                        format!("taint-secret-payload-{i:04}-padding").as_bytes(),
                        "sess-thrash",
                        TrustLevel::Untrusted,
                        SensitivityLevel::Sensitive,
                        &format!("label-{i:04}-{}", "p".repeat(120)),
                    )
                    .unwrap();
            }
            store.compact().unwrap();
            let snapshot_bytes = store.wal_file_bytes();
            assert!(
                snapshot_bytes > 2_048,
                "compacted snapshot must exceed wal_compact_bytes to test anti-thrashing (got {snapshot_bytes})"
            );
            let compactions_before = store.compaction_count();

            // Append 4 small benign egress records (~1 KiB total < 2_048 delta threshold).
            let t0 = now_epoch_ms();
            for i in 0..4u64 {
                let (verdict, _) = store
                    .evaluate_and_charge_budget(
                        "anti-thrash-agent",
                        "https://api.example.invalid",
                        t0 + i * 100,
                        32,
                        0,
                        0,
                        &[],
                    )
                    .unwrap();
                assert!(verdict.is_ok());
            }
            assert_eq!(
                store.compaction_count(),
                compactions_before,
                "large compacted snapshot must NOT trigger thrashing compaction on every append"
            );

            // Continue appending until delta bytes exceed 2_048 -> exactly one new compaction fires.
            let mut step = 4u64;
            while store.compaction_count() == compactions_before && step < 40 {
                let (verdict, _) = store
                    .evaluate_and_charge_budget(
                        "anti-thrash-agent",
                        "https://api.example.invalid",
                        t0 + step * 100,
                        32,
                        0,
                        0,
                        &[],
                    )
                    .unwrap();
                assert!(verdict.is_ok());
                step += 1;
            }
            assert_eq!(
                store.compaction_count(),
                compactions_before + 1,
                "delta-based compaction should trigger cleanly once bytes_since_compact >= wal_compact_bytes"
            );
        }

        // Part B: Pre-write 64 MiB guard triggers compaction BEFORE writing and preserves chain continuity.
        {
            let dir = tempdir().unwrap();
            let policy = BudgetPolicy {
                max_wal_entries: 100_000,
                wal_compact_bytes: 32 * 1024 * 1024,
                wal_warn_bytes: 56 * 1024 * 1024,
                ..BudgetPolicy::default()
            };
            let mut store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
            let t0 = 1_750_000_000_000u64;
            let (r1, _) = store
                .evaluate_and_charge_budget(
                    "prewrite-agent",
                    "https://api.example.invalid",
                    t0,
                    32,
                    0,
                    0,
                    &[],
                )
                .unwrap();
            assert!(r1.is_ok());
            let compactions_before = store.compaction_count();

            // Simulate WAL right at the 64 MiB hard ceiling before appending the next record.
            store.wal_bytes_approx = MAX_WAL_BYTES - 16;
            let (r2, _) = store
                .evaluate_and_charge_budget(
                    "prewrite-agent",
                    "https://api.example.invalid",
                    t0 + 1_000,
                    32,
                    0,
                    0,
                    &[],
                )
                .unwrap();
            assert!(r2.is_ok());
            assert_eq!(
                store.compaction_count(),
                compactions_before + 1,
                "pre-write 64 MiB guard must trigger compaction before writing"
            );
            assert!(store.wal_file_bytes() <= MAX_WAL_BYTES);
            drop(store);

            // Reopen proves the hash chain remained 100% valid across pre-write compaction + append.
            let mut reopened = PersistentStateStore::open(dir.path(), policy).unwrap();
            assert_eq!(
                reopened
                    .snapshot("prewrite-agent", "https://api.example.invalid", t0 + 2_000)
                    .total_requests,
                2
            );
        }

        // Part C: `compact()` and `append_op()` fail closed when snapshot/append would exceed MAX_WAL_BYTES
        // without ever writing an oversized (>64 MiB) WAL to disk.
        {
            let dir = tempdir().unwrap();
            let policy = BudgetPolicy {
                max_wal_entries: 100_000,
                wal_compact_bytes: 32 * 1024 * 1024,
                wal_warn_bytes: 56 * 1024 * 1024,
                ..BudgetPolicy::default()
            };
            let mut store = PersistentStateStore::open(dir.path(), policy).unwrap();
            let t0 = 1_750_000_000_000u64;
            let (r1, _) = store
                .evaluate_and_charge_budget(
                    "cap-agent",
                    "https://api.example.invalid",
                    t0,
                    32,
                    0,
                    0,
                    &[],
                )
                .unwrap();
            assert!(r1.is_ok());
            let wal_bytes_before = store.wal_file_bytes();
            let seq_before = store.seq();

            // Inject two 33 MiB in-memory taint records so the compacted snapshot itself exceeds 64 MiB.
            let big_label = "x".repeat(33 * 1024 * 1024);
            store.tainted_hashes.insert(
                "a".repeat(64),
                TaintRecord {
                    content_sha256: "a".repeat(64),
                    origin_session: "s1".to_string(),
                    trust: TrustLevel::Untrusted,
                    sensitivity: SensitivityLevel::HighlySensitive,
                    label: big_label.clone(),
                    recorded_at_ms: t0,
                },
            );
            store.tainted_hashes.insert(
                "b".repeat(64),
                TaintRecord {
                    content_sha256: "b".repeat(64),
                    origin_session: "s2".to_string(),
                    trust: TrustLevel::Untrusted,
                    sensitivity: SensitivityLevel::HighlySensitive,
                    label: big_label,
                    recorded_at_ms: t0,
                },
            );

            // 1. `compact()` must fail closed BEFORE calling `write_wal_atomic`.
            let compact_err = store
                .compact()
                .expect_err("compact() must reject snapshot exceeding MAX_WAL_BYTES");
            assert!(compact_err.to_string().contains("exceeds"));
            assert_eq!(store.wal_file_bytes(), wal_bytes_before);
            assert_eq!(store.seq(), seq_before);

            // 2. Even if `compact()` succeeds right near 64 MiB, `append_op()` must fail closed
            //    if `wal_bytes_approx + buf.len() > MAX_WAL_BYTES` after compaction.
            store.tainted_hashes.remove(&"b".repeat(64));
            if let Some(rec) = store.tainted_hashes.get_mut(&"a".repeat(64)) {
                rec.label = "y".repeat((MAX_WAL_BYTES as usize) - 1_024);
            }
            store.wal_bytes_approx = MAX_WAL_BYTES - 16;
            let append_err = store
                .evaluate_and_charge_budget(
                    "cap-agent",
                    "https://api.example.invalid",
                    t0 + 1_000,
                    64,
                    0,
                    0,
                    &["z".repeat(400)],
                )
                .expect_err(
                    "append_op must fail closed when post-compaction append exceeds MAX_WAL_BYTES",
                );
            assert!(append_err.to_string().contains("hard limit"));
            assert!(
                store.wal_file_bytes() <= MAX_WAL_BYTES,
                "on-disk WAL must NEVER exceed MAX_WAL_BYTES (got {})",
                store.wal_file_bytes()
            );
        }
    }

    #[test]
    fn r2a_05_unlock_destination_fails_closed_near_max_wal_bytes_without_audit_write() {
        let dir = tempdir().unwrap();
        let policy = BudgetPolicy {
            persistent_max_entropy_bytes: 16,
            persistent_max_entropy_bits: 64,
            persistent_max_chunks: 1,
            max_wal_entries: 100_000,
            wal_compact_bytes: 32 * 1024 * 1024,
            wal_warn_bytes: 56 * 1024 * 1024,
            ..BudgetPolicy::default()
        };
        let mut store = PersistentStateStore::open(dir.path(), policy).unwrap();
        let workload = "r2a-05-agent";
        let dest = "https://api.example.invalid";
        let t0 = 1_750_000_000_000u64;
        let (verdict, _) = store
            .evaluate_and_charge_budget(workload, dest, t0, 64, 40, 160, &["blob".to_string()])
            .unwrap();
        assert!(verdict.is_err());
        assert!(store.is_persistent_locked(workload, dest));

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let now_unix = (t0 / 1_000) + 10;
        let grant = UnlockDestinationGrantV1::sign_new(
            "grant-r2a-05-near-cap".to_string(),
            workload.to_string(),
            dest.to_string(),
            store.head_hash().to_string(),
            store.seq(),
            now_unix,
            300,
            "r2a-05 near-cap test".to_string(),
            "ops-key-r2a05".to_string(),
            &kp,
        )
        .unwrap();

        let seq_before = store.seq();
        let head_before = store.head_hash().to_string();
        let compactions_before = store.compaction_count();
        let audit_path = dir.path().join("r2a05-unlock-audit.jsonl");

        // Push `wal_bytes_approx` right below `MAX_WAL_BYTES` so appending `WalOp::UnlockDestination`
        // would cross `MAX_WAL_BYTES`.
        store.wal_bytes_approx = MAX_WAL_BYTES - 32;

        // 1. `unlock_destination` must fail closed BEFORE writing any audit record.
        let err = store
            .unlock_destination(
                &grant,
                kp.public_key().as_ref(),
                Some("ops-key-r2a05"),
                now_unix,
                Some(&audit_path),
            )
            .expect_err("unlock_destination must fail closed when WAL would exceed 64 MiB");
        assert!(
            err.to_string().contains(
                "WAL would exceed 64 MiB limit; compact WAL and re-sign unlock grant against the new WAL head"
            ),
            "unexpected error: {err}"
        );
        assert!(
            !audit_path.exists(),
            "zero audit record must be written when unlock_destination fails near MAX_WAL_BYTES"
        );
        assert!(store.is_persistent_locked(workload, dest));
        assert_eq!(store.seq(), seq_before);
        assert_eq!(store.head_hash(), head_before);
        assert_eq!(store.compaction_count(), compactions_before);

        // 2. Direct `append_op(WalOp::UnlockDestination { .. })` must ALSO forbid silent
        //    pre-write compaction and fail closed without shifting `seq`/`head_hash`.
        let direct_err = store
            .append_op(WalOp::UnlockDestination {
                key: dest_key(workload, dest),
                grant_id: grant.grant_id.clone(),
                key_id: grant.key_id.clone(),
                reason: grant.reason.clone(),
                unlocked_at_unix: now_unix,
                grant_sha256: sha256_hex(b"grant"),
                prior_wal_head_hash: head_before.clone(),
            })
            .expect_err("append_op(UnlockDestination) must forbid silent pre-write compaction");
        assert!(
            direct_err.to_string().contains(
                "WAL would exceed 64 MiB limit; compact WAL and re-sign unlock grant against the new WAL head"
            ),
            "unexpected direct append_op error: {direct_err}"
        );
        assert_eq!(store.seq(), seq_before);
        assert_eq!(store.head_hash(), head_before);
        assert_eq!(store.compaction_count(), compactions_before);
    }

    #[test]
    fn r2a_11_clock_zero_on_fresh_wal_fails_closed_as_rollback_attack() {
        let dir = tempdir().unwrap();
        let mut store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
        assert_eq!(store.clock_rollback_events(), 0);

        let outcome = store.advance_and_validate_clock(0).unwrap();
        assert_eq!(outcome.kind, ClockStepKind::ClockRollbackAttack);
        assert!(outcome.reject_fail_closed);
        assert!(outcome.evict_upstream_pool);
        assert_eq!(store.clock_rollback_events(), 1);

        // Subsequent valid timestamp still works cleanly after rejecting epoch 0.
        let ok_outcome = store.advance_and_validate_clock(1_750_000_000_000).unwrap();
        assert_eq!(ok_outcome.kind, ClockStepKind::Normal);
        assert!(!ok_outcome.reject_fail_closed);
        assert_eq!(ok_outcome.effective_wall_ms, 1_750_000_000_000);
    }

    #[test]
    fn r2b_05_bounded_digest_lru_set_capacity_shrink_grow_compaction_index_consistency() {
        let k = |b: u8| [b; 32];
        let mut lru = BoundedDigestLru::new(5);
        for b in 1..=5u8 {
            assert!(!lru.insert_or_touch(k(b)));
        }
        // Promote k(2) to MRU so order is [2, 5, 4, 3, 1].
        assert!(lru.touch(&k(2)));
        assert_eq!(lru.iter_mru(), vec![k(2), k(5), k(4), k(3), k(1)]);

        // Shrink 5 -> 3 via `slab_lru_trim_to_capacity`: evicts 1 and 3, keeping [2, 5, 4].
        lru.set_capacity(3);
        assert_eq!(lru.capacity(), 3);
        assert_eq!(lru.len(), 3);
        assert_eq!(lru.iter_mru(), vec![k(2), k(5), k(4)]);
        assert!(!lru.contains(&k(1)));
        assert!(!lru.contains(&k(3)));
        assert!(lru.contains(&k(4)));

        // O(1) touch on a relocated slot must resolve accurately and move k(4) to MRU.
        assert!(lru.touch(&k(4)));
        assert_eq!(lru.iter_mru(), vec![k(4), k(2), k(5)]);

        // Grow 3 -> 5 and insert new keys without index/slot corruption.
        lru.set_capacity(5);
        assert_eq!(lru.capacity(), 5);
        assert!(!lru.insert_or_touch(k(6)));
        assert!(!lru.insert_or_touch(k(7)));
        assert_eq!(lru.len(), 5);
        assert!(lru.touch(&k(5)));
        assert_eq!(lru.iter_mru(), vec![k(5), k(7), k(6), k(4), k(2)]);

        // Shrink to 0 disables deduplication and clears all state.
        lru.set_capacity(0);
        assert_eq!(lru.capacity(), 0);
        assert!(lru.is_empty());
        assert!(!lru.contains(&k(5)));
        assert!(!lru.insert_or_touch(k(8)));
    }
}
