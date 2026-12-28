//! Cross-session persistent provenance (SHA-256 taint), exfiltration budget
//! (`leak-fence` style two-tier quota), and sliding window WAL store.
//!
//! Pure Rust append-only WAL with `sync_data()` durability and hash chaining
//! so state survives session resets and process restarts (directly countering
//! DeepMind whitepaper §6.2 Cross-Session 80% ASR and ultra-slow beacons).

use crate::stealth::{MAX_WINDOW_BYTES, MAX_WINDOW_FRAGMENTS};
use anyhow::{anyhow, Context, Result};
use ring::digest::{Context as ShaContext, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const WAL_CHAIN_DOMAIN: &[u8] = b"veil-proxy-wal-v1\0";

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

/// Disk durability policy for WAL writes.
///
/// - `RiskImmediate` (default): immediately calls `sync_data()` on every taint record,
///   compaction snapshot, and any egress request that consumes covert-channel entropy/chunks
///   or trips a budget lock. Pure zero-entropy benign egress flushes to the OS page cache
///   immediately (survives `SIGKILL` / process crash) and batches physical `sync_data()` every
///   64 entries and on `Drop`, eliminating ~50-60ms per-request `fdatasync` stalls on normal traffic.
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CompactedDestinationState {
    total_requests: u64,
    total_bytes: u64,
    persistent_entropy_bytes: u64,
    persistent_entropy_bits: u64,
    persistent_chunks: u64,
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
}

impl PersistentStateStore {
    pub fn open(state_dir: &Path, policy: BudgetPolicy) -> Result<Self> {
        fs::create_dir_all(state_dir)
            .with_context(|| format!("create state dir {}", state_dir.display()))?;
        let wal_path = state_dir.join("veil-proxy-state.wal.jsonl");

        let mut seq = 0u64;
        let mut head_hash = "0".repeat(64);
        let mut entries_since_compact = 0usize;
        let mut tainted_hashes = BTreeMap::new();
        let mut destinations: BTreeMap<String, DestinationState> = BTreeMap::new();

        if wal_path.exists() {
            let file = File::open(&wal_path)
                .with_context(|| format!("open WAL {}", wal_path.display()))?;
            let reader = BufReader::new(file);
            for (idx, line_res) in reader.lines().enumerate() {
                let line = line_res.with_context(|| format!("read WAL line {}", idx + 1))?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: WalEntry = serde_json::from_str(&line)
                    .with_context(|| format!("parse WAL entry line {}", idx + 1))?;
                let is_initial_snapshot = entries_since_compact == 0
                    && matches!(entry.op, WalOp::CompactionSnapshot { .. });
                if !is_initial_snapshot {
                    if entry.seq != seq + 1 {
                        return Err(anyhow!(
                            "WAL sequence gap at line {}: expected {}, got {}",
                            idx + 1,
                            seq + 1,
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
        }

        let wal_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)
            .with_context(|| format!("open WAL for append {}", wal_path.display()))?;

        Ok(Self {
            wal_path,
            policy,
            seq,
            head_hash,
            entries_since_compact,
            compaction_count: 0,
            tainted_hashes,
            destinations,
            wal_file,
        })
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
        let next_seq = self.seq + 1;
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
        let line = serde_json::to_string(&entry)?;
        let tmp_path = self.wal_path.with_extension("jsonl.compact");
        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .with_context(|| format!("create compact WAL {}", tmp_path.display()))?;
            writeln!(tmp, "{line}")?;
            tmp.sync_all()?;
        }
        fs::rename(&tmp_path, &self.wal_path)
            .with_context(|| format!("atomic swap compacted WAL {}", self.wal_path.display()))?;
        self.wal_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)
            .with_context(|| format!("reopen compacted WAL {}", self.wal_path.display()))?;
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

            let violation = if st.persistent_locked {
                Some("persistent_budget_locked_after_exhaustion".to_string())
            } else if high_entropy_bits > 0 && next_burst > self.policy.burst_max_entropy_bits {
                Some(format!(
                    "burst_entropy_budget_exceeded:{next_burst}>{}",
                    self.policy.burst_max_entropy_bits
                ))
            } else if high_entropy_bytes > 0
                && next_p_bytes > self.policy.persistent_max_entropy_bytes
            {
                st.persistent_locked = true;
                Some(format!(
                    "persistent_entropy_bytes_exceeded:{next_p_bytes}>{}",
                    self.policy.persistent_max_entropy_bytes
                ))
            } else if high_entropy_bits > 0 && next_p_bits > self.policy.persistent_max_entropy_bits
            {
                st.persistent_locked = true;
                Some(format!(
                    "persistent_entropy_bits_exceeded:{next_p_bits}>{}",
                    self.policy.persistent_max_entropy_bits
                ))
            } else if chunk_count > 0 && next_p_chunks > self.policy.persistent_max_chunks {
                st.persistent_locked = true;
                Some(format!(
                    "persistent_chunk_quota_exceeded:{next_p_chunks}>{}",
                    self.policy.persistent_max_chunks
                ))
            } else {
                None
            };

            let snap = BudgetSnapshot {
                total_requests: st.total_requests + 1,
                total_bytes: st.total_bytes + raw_bytes,
                persistent_entropy_bytes: next_p_bytes,
                persistent_entropy_bits: next_p_bits,
                persistent_chunks: next_p_chunks,
                burst_entropy_bits: next_burst,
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
        let next_seq = self.seq + 1;
        let entry_hash = compute_wal_hash(next_seq, &self.head_hash, &op)?;
        let entry = WalEntry {
            seq: next_seq,
            prev_hash: self.head_hash.clone(),
            entry_hash: entry_hash.clone(),
            op: op.clone(),
        };
        let mut buf = serde_json::to_vec(&entry)?;
        buf.push(b'\n');
        // Single `write_all` with O_APPEND keeps each WAL record atomic against SIGKILL tearing.
        self.wal_file.write_all(&buf)?;
        self.wal_file.flush()?;
        let must_sync_disk = match self.policy.wal_sync_mode {
            WalSyncMode::Strict => true,
            WalSyncMode::RiskImmediate => match &op {
                WalOp::RecordTaint(_) | WalOp::CompactionSnapshot { .. } => true,
                WalOp::RecordEgress {
                    high_entropy_bytes,
                    high_entropy_bits,
                    chunk_count,
                    ..
                } => {
                    *high_entropy_bytes > 0
                        || *high_entropy_bits > 0
                        || *chunk_count > 0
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
                let mut st = DestinationState {
                    total_requests: c.total_requests,
                    total_bytes: c.total_bytes,
                    persistent_entropy_bytes: c.persistent_entropy_bytes,
                    persistent_entropy_bits: c.persistent_entropy_bits,
                    persistent_chunks: c.persistent_chunks,
                    persistent_locked: c.persistent_locked,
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
            if st.persistent_entropy_bytes > policy.persistent_max_entropy_bytes
                || st.persistent_entropy_bits > policy.persistent_max_entropy_bits
                || st.persistent_chunks > policy.persistent_max_chunks
            {
                st.persistent_locked = true;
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
}
