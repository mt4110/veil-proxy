//! Lv 61 Zero-Dependency Deterministic Property & Differential Fuzzing Suite for WAL Recovery,
//! `persistent_locked` Irreversibility, and `u64::MAX` Sequence Saturation.
//!
//! Uses a deterministic `SplitMix64` PRNG across >= 5,000 generated cases (6,400 cases by default)
//! exercising real `PersistentStateStore` and `recover_wal` against the `veil_formal_model`
//! Tier A production decision core with 0 panics and 0 invariant violations.

use std::collections::BTreeMap;
use std::fs::{self, File};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use veil_proxy::formal_model::{
    wal_classify_corrupt_line, wal_next_seq, wal_step_persistent_lock, wal_wal_size_allowed,
    WalCorruptLineDisposition, WalPersistentViolation, MAX_WAL_BYTES,
};
use veil_proxy::persistence::{
    now_epoch_ms, recover_wal, sha256_hex, BudgetPolicy, PersistentStateStore, SensitivityLevel,
    TrustLevel, WalSyncMode,
};

const SPLITMIX_BASE_SEED: u64 = 0x6161_5741_4C5F_F022;
static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

/// Deterministic SplitMix64 PRNG (zero external crate dependencies).
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

/// Private RAII temporary directory using only `std` (zero third-party dev-dependencies).
struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let id = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir();
        let path = base.join(format!(
            "veil-lv61-wal-fuzz-{}-{}-{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create lv61 scratch dir");
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 lv61 scratch dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn wal_path(&self) -> PathBuf {
        self.path.join("veil-proxy-state.wal.jsonl")
    }

    fn reset_wal(&self, bytes: &[u8]) {
        let wal = self.wal_path();
        fs::write(&wal, bytes).expect("write scratch WAL");
        #[cfg(unix)]
        fs::set_permissions(&wal, fs::Permissions::from_mode(0o600)).expect("chmod 0600 WAL");
    }

    fn assert_no_tmp_remnants(&self) {
        for entry in fs::read_dir(&self.path).expect("read scratch dir") {
            let entry = entry.expect("dir entry");
            let name = entry.file_name();
            let s = name.to_string_lossy();
            assert!(
                !s.contains(".tmp"),
                "leftover temporary WAL file in {}: {}",
                self.path.display(),
                s
            );
        }
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Debug)]
struct PrefixOracle {
    byte_end: usize,
    seq: u64,
    head_hash: String,
    taints: Vec<Vec<u8>>,
    locked_dests: Vec<(String, String, bool)>,
    entropy_bytes: Vec<(String, String, u64)>,
}

#[derive(Clone)]
struct SeedCorpus {
    raw: Vec<u8>,
    policy: BudgetPolicy,
    is_sole_snapshot: bool,
    prefixes: Vec<PrefixOracle>,
}

fn fast_test_policy() -> BudgetPolicy {
    BudgetPolicy {
        burst_window_ms: 60_000,
        burst_max_entropy_bits: 80,
        persistent_max_entropy_bytes: 28,
        persistent_max_entropy_bits: 100,
        persistent_max_chunks: 5,
        persist_window_fragments: true,
        max_wal_entries: 0,
        wal_sync_mode: WalSyncMode::RiskImmediate,
        ..BudgetPolicy::default()
    }
}

fn is_ascii_blank_slice(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn build_seed_corpora() -> Vec<SeedCorpus> {
    let policy = fast_test_policy();
    let mut corpora = Vec::new();

    // Corpus A: 5-entry hash-chained WAL with taints, benign egress, and locked destinations.
    {
        let dir = ScratchDir::new("seed-multi");
        let mut store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
        let mut prefixes = Vec::new();
        let mut taints: Vec<Vec<u8>> = Vec::new();
        let dests = [
            ("agent-a", "api.alpha.invalid"),
            ("agent-b", "api.beta.invalid"),
        ];

        let record_prefix = |store: &mut PersistentStateStore,
                             dir: &ScratchDir,
                             taints: &[Vec<u8>],
                             prefixes: &mut Vec<PrefixOracle>| {
            store.flush_and_sync().unwrap();
            let cur_raw = fs::read(dir.wal_path()).unwrap();
            let locked_dests = dests
                .iter()
                .map(|(w, d)| {
                    (
                        w.to_string(),
                        d.to_string(),
                        store.is_persistent_locked(w, d),
                    )
                })
                .collect();
            let entropy_bytes = dests
                .iter()
                .map(|(w, d)| {
                    let snap = store.snapshot(w, d, 200_000);
                    (w.to_string(), d.to_string(), snap.persistent_entropy_bytes)
                })
                .collect();
            prefixes.push(PrefixOracle {
                byte_end: cur_raw.len(),
                seq: store.seq(),
                head_hash: store.head_hash().to_string(),
                taints: taints.to_vec(),
                locked_dests,
                entropy_bytes,
            });
        };

        let base_ms = now_epoch_ms();
        let t1 = b"lv61-taint-secret-01".to_vec();
        store
            .record_taint(
                &t1,
                "sess-1",
                TrustLevel::Untrusted,
                SensitivityLevel::HighlySensitive,
                "lbl-1",
            )
            .unwrap();
        taints.push(t1);
        record_prefix(&mut store, &dir, &taints, &mut prefixes);

        let (res_a1, _) = store
            .evaluate_and_charge_budget(
                "agent-a",
                "api.alpha.invalid",
                base_ms + 1_000,
                64,
                16,
                48,
                &["frag1".to_string()],
            )
            .unwrap();
        assert!(res_a1.is_ok());
        record_prefix(&mut store, &dir, &taints, &mut prefixes);

        // Trips persistent_locked on agent-a (16 + 18 = 34 > 28).
        let (res, _) = store
            .evaluate_and_charge_budget(
                "agent-a",
                "api.alpha.invalid",
                base_ms + 90_000,
                64,
                18,
                56,
                &["frag2".to_string()],
            )
            .unwrap();
        assert!(res.is_err());
        assert!(store.is_persistent_locked("agent-a", "api.alpha.invalid"));
        record_prefix(&mut store, &dir, &taints, &mut prefixes);

        // agent-b stays unlocked.
        let (res_b, _) = store
            .evaluate_and_charge_budget(
                "agent-b",
                "api.beta.invalid",
                base_ms + 95_000,
                40,
                8,
                20,
                &["ok_b".to_string()],
            )
            .unwrap();
        assert!(res_b.is_ok());
        record_prefix(&mut store, &dir, &taints, &mut prefixes);

        let t2 = b"lv61-taint-secret-02".to_vec();
        store
            .record_taint(
                &t2,
                "sess-2",
                TrustLevel::Untrusted,
                SensitivityLevel::Sensitive,
                "lbl-2",
            )
            .unwrap();
        taints.push(t2);
        record_prefix(&mut store, &dir, &taints, &mut prefixes);

        let raw = fs::read(dir.wal_path()).unwrap();
        corpora.push(SeedCorpus {
            raw,
            policy: policy.clone(),
            is_sole_snapshot: false,
            prefixes,
        });
    }

    // Corpus B: Sole CompactionSnapshot WAL (single line with locked destination + taint).
    {
        let dir = ScratchDir::new("seed-sole-snap");
        let base_ms = now_epoch_ms();
        let mut store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
        let t1 = b"lv61-sole-snap-secret".to_vec();
        store
            .record_taint(
                &t1,
                "sess-snap",
                TrustLevel::Untrusted,
                SensitivityLevel::HighlySensitive,
                "snap-lbl",
            )
            .unwrap();
        let _ = store
            .evaluate_and_charge_budget(
                "agent-a",
                "api.alpha.invalid",
                base_ms + 1_000,
                64,
                32,
                120,
                &["snap_frag".to_string()],
            )
            .unwrap();
        assert!(store.is_persistent_locked("agent-a", "api.alpha.invalid"));
        store.compact().unwrap();
        store.flush_and_sync().unwrap();
        let raw = fs::read(dir.wal_path()).unwrap();
        let prefixes = vec![PrefixOracle {
            byte_end: raw.len(),
            seq: store.seq(),
            head_hash: store.head_hash().to_string(),
            taints: vec![t1],
            locked_dests: vec![("agent-a".to_string(), "api.alpha.invalid".to_string(), true)],
            entropy_bytes: vec![("agent-a".to_string(), "api.alpha.invalid".to_string(), 32)],
        }];
        corpora.push(SeedCorpus {
            raw,
            policy: policy.clone(),
            is_sole_snapshot: true,
            prefixes,
        });
    }

    // Corpus C: Compacted snapshot followed by post-compaction records.
    {
        let dir = ScratchDir::new("seed-post-compact");
        let base_ms = now_epoch_ms();
        let mut store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
        let t1 = b"lv61-post-compact-secret-1".to_vec();
        store
            .record_taint(
                &t1,
                "sess-c1",
                TrustLevel::Untrusted,
                SensitivityLevel::HighlySensitive,
                "c1",
            )
            .unwrap();
        let _ = store
            .evaluate_and_charge_budget(
                "agent-c",
                "api.gamma.invalid",
                base_ms + 1_000,
                64,
                30,
                110,
                &["c_frag1".to_string()],
            )
            .unwrap();
        assert!(store.is_persistent_locked("agent-c", "api.gamma.invalid"));
        store.compact().unwrap();
        store.flush_and_sync().unwrap();

        let mut prefixes = Vec::new();
        let raw1 = fs::read(dir.wal_path()).unwrap();
        prefixes.push(PrefixOracle {
            byte_end: raw1.len(),
            seq: store.seq(),
            head_hash: store.head_hash().to_string(),
            taints: vec![t1.clone()],
            locked_dests: vec![("agent-c".to_string(), "api.gamma.invalid".to_string(), true)],
            entropy_bytes: vec![("agent-c".to_string(), "api.gamma.invalid".to_string(), 30)],
        });

        let t2 = b"lv61-post-compact-secret-2".to_vec();
        store
            .record_taint(
                &t2,
                "sess-c2",
                TrustLevel::Untrusted,
                SensitivityLevel::Sensitive,
                "c2",
            )
            .unwrap();
        store.flush_and_sync().unwrap();
        let raw2 = fs::read(dir.wal_path()).unwrap();
        prefixes.push(PrefixOracle {
            byte_end: raw2.len(),
            seq: store.seq(),
            head_hash: store.head_hash().to_string(),
            taints: vec![t1.clone(), t2.clone()],
            locked_dests: vec![("agent-c".to_string(), "api.gamma.invalid".to_string(), true)],
            entropy_bytes: vec![("agent-c".to_string(), "api.gamma.invalid".to_string(), 30)],
        });

        let (post_locked_res, _) = store
            .evaluate_and_charge_budget(
                "agent-c",
                "api.gamma.invalid",
                base_ms + 50_000,
                16,
                0,
                0,
                &[],
            )
            .unwrap();
        assert_eq!(
            post_locked_res.unwrap_err(),
            "persistent_budget_locked_after_exhaustion"
        );
        store.flush_and_sync().unwrap();
        let raw3 = fs::read(dir.wal_path()).unwrap();
        prefixes.push(PrefixOracle {
            byte_end: raw3.len(),
            seq: store.seq(),
            head_hash: store.head_hash().to_string(),
            taints: vec![t1, t2],
            locked_dests: vec![("agent-c".to_string(), "api.gamma.invalid".to_string(), true)],
            entropy_bytes: vec![("agent-c".to_string(), "api.gamma.invalid".to_string(), 30)],
        });

        corpora.push(SeedCorpus {
            raw: raw3,
            policy,
            is_sole_snapshot: false,
            prefixes,
        });
    }

    corpora
}

fn verify_store_matches_oracle(store: &mut PersistentStateStore, oracle: &PrefixOracle) {
    assert_eq!(store.seq(), oracle.seq);
    assert_eq!(store.head_hash(), oracle.head_hash);
    for t in &oracle.taints {
        assert!(
            store.check_taint(t, &[]).is_some(),
            "expected taint digest missing after recovery at seq {}",
            oracle.seq
        );
    }
    for (w, d, expected_locked) in &oracle.locked_dests {
        assert_eq!(
            store.is_persistent_locked(w, d),
            *expected_locked,
            "persistent_locked mismatch for {w}::{d} at seq {}",
            oracle.seq
        );
    }
    for (w, d, expected_bytes) in &oracle.entropy_bytes {
        let snap = store.snapshot(w, d, 200_000);
        assert_eq!(
            snap.persistent_entropy_bytes, *expected_bytes,
            "persistent_entropy_bytes mismatch for {w}::{d} at seq {}",
            oracle.seq
        );
    }
}

/// Campaign 1 (1,600 generated cases): Random byte truncations & torn EOF writes across
/// multi-entry WALs, sole `CompactionSnapshot` WALs, and post-compaction WALs, plus
/// differential verification against `wal_classify_corrupt_line`.
#[test]
fn prop_fuzz_wal_random_byte_truncations_and_torn_tails() {
    const CASES: usize = 1_600;
    let corpora = build_seed_corpora();
    let mut rng = SplitMix64::new(SPLITMIX_BASE_SEED ^ 0x0101_0101);
    let dir = ScratchDir::new("truncations");

    for case_idx in 0..CASES {
        let corpus = &corpora[rng.next_usize(corpora.len())];
        let cut = rng.next_usize(corpus.raw.len() + 1);
        let mut candidate = corpus.raw[..cut].to_vec();

        // In 35% of cases, append synthetic torn non-newline bytes (including invalid UTF-8 / NULs).
        if rng.next_usize(20) < 7 {
            let extra_len = 1 + rng.next_usize(24);
            for _ in 0..extra_len {
                let mut b = rng.next_u64() as u8;
                if b == b'\n' {
                    b = 0xff;
                }
                candidate.push(b);
            }
        }

        // Determine the last intact prefix boundary <= candidate.
        // Note: each WAL line in `corpus.raw` ends with `}\n` at `p.byte_end`, so cutting at
        // `p.byte_end - 1` (right after `}`) — optionally followed only by JSON horizontal
        // whitespace (`' '`, `'\t'`, `'\r'`) before `\n`/EOF — still forms a complete,
        // cryptographically valid `WalEntry` that `PersistentStateStore` accepts with
        // `needs_leading_newline = true`.
        let mut intact_oracle: Option<&PrefixOracle> = None;
        let mut intact_end: usize = 0;
        for p in &corpus.prefixes {
            if candidate.len() >= p.byte_end && candidate[..p.byte_end] == corpus.raw[..p.byte_end]
            {
                intact_oracle = Some(p);
                intact_end = p.byte_end;
            } else {
                let json_end = p.byte_end - 1;
                if candidate.len() >= json_end && candidate[..json_end] == corpus.raw[..json_end] {
                    let rest = &candidate[json_end..];
                    let line_rem = match rest.iter().position(|&b| b == b'\n') {
                        Some(nl) => &rest[..nl],
                        None => rest,
                    };
                    if line_rem.iter().all(|b| matches!(b, b' ' | b'\t' | b'\r')) {
                        intact_oracle = Some(p);
                        intact_end = json_end
                            + rest
                                .iter()
                                .position(|&b| b == b'\n')
                                .map(|nl| nl + 1)
                                .unwrap_or(rest.len());
                    }
                }
            }
        }
        let tail_slice = &candidate[intact_end..];
        let tail_is_blank = is_ascii_blank_slice(tail_slice);
        let tail_has_newline = tail_slice.contains(&b'\n');
        let intact_seq = intact_oracle.map(|p| p.seq).unwrap_or(0);
        let is_sole_snap = intact_oracle.is_none() && corpus.is_sole_snapshot;

        // Differential check against Tier A formal function when tail is non-blank corrupt data.
        if !tail_is_blank {
            let formal_disp =
                wal_classify_corrupt_line(true, tail_has_newline, intact_seq, is_sole_snap);
            // Strict `open()` must ALWAYS reject any non-blank unparseable tail.
            dir.reset_wal(&candidate);
            assert!(
                PersistentStateStore::open(dir.path(), corpus.policy.clone()).is_err(),
                "case {case_idx}: strict open() accepted corrupt tail (cut={cut}, intact_seq={intact_seq})"
            );

            // `recover_wal` avoids repeated fsync amplification on every identical non-blank cut by
            // verifying disk recovery across 400 representative non-blank cuts and all boundary cuts,
            // while testing 100% of cases against strict `open()` + formal classification.
            let is_boundary = cut <= 2
                || cut + 2 >= corpus.raw.len()
                || corpus
                    .prefixes
                    .iter()
                    .any(|p| cut.abs_diff(p.byte_end) <= 2);
            if is_boundary || case_idx % 4 == 0 {
                dir.reset_wal(&candidate);
                let res = recover_wal(dir.path(), corpus.policy.clone());
                match formal_disp {
                    WalCorruptLineDisposition::FailClosed => {
                        assert!(
                            res.is_err(),
                            "case {case_idx}: recover_wal succeeded when formal core required FailClosed"
                        );
                        assert_eq!(
                            fs::read(dir.wal_path()).unwrap(),
                            candidate,
                            "case {case_idx}: FailClosed recovery must never mutate WAL"
                        );
                    }
                    WalCorruptLineDisposition::RecoverTornTail => {
                        let (mut store, rep) = res.unwrap_or_else(|e| {
                            panic!("case {case_idx}: expected RecoverTornTail success, got {e}")
                        });
                        let oracle = intact_oracle.expect("intact_seq > 0 implies oracle");
                        assert!(rep.tail_corrupted);
                        assert_eq!(rep.truncated_tail_bytes, tail_slice.len());
                        assert_eq!(rep.recovered_seq, oracle.seq);
                        assert_eq!(rep.intact_head_hash, oracle.head_hash);
                        assert_eq!(
                            rep.quarantine_sha256.as_deref(),
                            Some(sha256_hex(tail_slice).as_str())
                        );
                        verify_store_matches_oracle(&mut store, oracle);
                        drop(store);
                        dir.assert_no_tmp_remnants();
                    }
                }
            }
        } else {
            // Blank or exact line-boundary truncation: both `open()` and `recover_wal()` succeed cleanly.
            dir.reset_wal(&candidate);
            let (mut store, rep) = recover_wal(dir.path(), corpus.policy.clone()).unwrap();
            assert!(!rep.tail_corrupted);
            assert_eq!(rep.truncated_tail_bytes, 0);
            if let Some(oracle) = intact_oracle {
                verify_store_matches_oracle(&mut store, oracle);
            } else {
                assert_eq!(store.seq(), 0);
            }
        }
    }
}

/// Campaign 2 (1,600 generated cases): Mid-file 1-byte / 1-bit flips and final-entry hash/seq
/// tampering MUST NEVER trigger silent truncation or drop committed entries.
#[test]
fn prop_fuzz_wal_mid_file_bit_flips_and_tampering_fail_closed() {
    const CASES: usize = 1_600;
    let corpora = build_seed_corpora();
    let multi_corpora: Vec<&SeedCorpus> =
        corpora.iter().filter(|c| c.prefixes.len() >= 2).collect();
    let mut rng = SplitMix64::new(SPLITMIX_BASE_SEED ^ 0x0202_0202);
    let dir = ScratchDir::new("mid-flips");

    for case_idx in 0..CASES {
        let corpus = multi_corpora[rng.next_usize(multi_corpora.len())];
        let full_oracle = corpus.prefixes.last().unwrap();
        // Mutate strictly within lines 1..N-1 (before the final line starts).
        let mid_limit = corpus.prefixes[corpus.prefixes.len() - 2].byte_end;
        assert!(mid_limit > 0 && mid_limit < corpus.raw.len());

        let mut mutated = corpus.raw.clone();
        let pos = rng.next_usize(mid_limit);
        let orig_byte = mutated[pos];
        let delta = if rng.next_bool() {
            1u8 << rng.next_usize(8)
        } else {
            let mut v = (rng.next_u64() as u8) | 1;
            if v == orig_byte {
                v ^= 0x5a;
            }
            v ^ orig_byte
        };
        mutated[pos] ^= if delta == 0 { 1 } else { delta };

        dir.reset_wal(&mutated);
        assert!(
            PersistentStateStore::open(dir.path(), corpus.policy.clone()).is_err() || {
                // Only possible if a byte inside insignificant JSON whitespace changed to another whitespace.
                let s = PersistentStateStore::open(dir.path(), corpus.policy.clone()).unwrap();
                s.seq() == full_oracle.seq && s.head_hash() == full_oracle.head_hash
            },
            "case {case_idx}: strict open() accepted mid-file corruption with altered state"
        );

        let rec = recover_wal(dir.path(), corpus.policy.clone());
        match rec {
            Err(_) => {
                assert_eq!(
                    fs::read(dir.wal_path()).unwrap(),
                    mutated,
                    "case {case_idx}: mid-file fail-closed recovery must leave WAL untouched"
                );
            }
            Ok((mut store, rep)) => {
                // Mid-file mutation MUST NEVER trigger torn-tail truncation or drop entries!
                assert!(
                    !rep.tail_corrupted && rep.truncated_tail_bytes == 0,
                    "case {case_idx}: mid-file flip at pos {pos} illegally triggered tail truncation!"
                );
                verify_store_matches_oracle(&mut store, full_oracle);
            }
        }
        dir.assert_no_tmp_remnants();
    }
}

/// Campaign 3 (1,200 generated cases): Newline-terminated corrupt final lines (malformed JSON,
/// invalid UTF-8, truncated quotes, NULs, or tampered complete records followed by `\n`)
/// ALWAYS fail closed in both `open()` and `recover_wal()`.
#[test]
fn prop_fuzz_wal_newline_terminated_corrupt_tails_fail_closed() {
    const CASES: usize = 1_200;
    let corpora = build_seed_corpora();
    let mut rng = SplitMix64::new(SPLITMIX_BASE_SEED ^ 0x0303_0303);
    let dir = ScratchDir::new("newline-tails");

    for case_idx in 0..CASES {
        let corpus = &corpora[rng.next_usize(corpora.len())];
        let mut mutated = corpus.raw.clone();

        let corrupt_kind = rng.next_usize(4);
        match corrupt_kind {
            0 => {
                // Partial JSON prefix + `\n`
                let take = 1 + rng.next_usize(48.min(corpus.raw.len() - 1));
                mutated.extend_from_slice(&corpus.raw[..take]);
                if *mutated.last().unwrap() == b'\n' {
                    mutated.pop();
                }
                mutated.extend_from_slice(b"\"broken_tail");
                mutated.push(b'\n');
            }
            1 => {
                // Arbitrary non-blank binary / invalid UTF-8 bytes + `\n`
                let len = 1 + rng.next_usize(32);
                mutated.push(0xff);
                for _ in 0..len {
                    let b = rng.next_u64() as u8;
                    if b != b'\n' {
                        mutated.push(b);
                    }
                }
                mutated.push(b'\n');
            }
            2 => {
                // Syntactically valid WalEntry JSON with wrong seq/hash + `\n`
                let first_nl = corpus.raw.iter().position(|&b| b == b'\n').unwrap();
                let mut line = corpus.raw[..first_nl].to_vec();
                // Flip a hex char inside entry_hash or seq digit
                if let Some(h_pos) = line
                    .windows(13)
                    .position(|w| w == b"\"entry_hash\":")
                    .map(|p| p + 15)
                {
                    line[h_pos] = if line[h_pos] == b'a' { b'b' } else { b'a' };
                } else {
                    line[0] = b'@';
                }
                mutated.extend_from_slice(&line);
                mutated.push(b'\n');
            }
            _ => {
                // Corrupt line + `\n` + trailing blank whitespace lines
                mutated.extend_from_slice(br#"{"seq":999999,"prev_hash":"00"#);
                mutated.push(b'\n');
                if rng.next_bool() {
                    mutated.extend_from_slice(b"   \n\t\r\n");
                }
            }
        }

        let intact_seq = corpus.prefixes.last().unwrap().seq;
        assert_eq!(
            wal_classify_corrupt_line(true, true, intact_seq, false),
            WalCorruptLineDisposition::FailClosed
        );

        dir.reset_wal(&mutated);
        assert!(
            PersistentStateStore::open(dir.path(), corpus.policy.clone()).is_err(),
            "case {case_idx}: strict open() accepted newline-terminated corrupt tail"
        );
        assert!(
            recover_wal(dir.path(), corpus.policy.clone()).is_err(),
            "case {case_idx}: recover_wal() accepted newline-terminated corrupt tail"
        );
        assert_eq!(
            fs::read(dir.wal_path()).unwrap(),
            mutated,
            "case {case_idx}: failed recover_wal() mutated newline-terminated WAL"
        );
        dir.assert_no_tmp_remnants();
    }
}

/// Campaign 4 (1,000 generated cases): `persistent_locked` monotonic irreversibility across
/// arbitrary multi-step egress updates, compaction, simulated crash + `recover_wal`, and
/// restarts under relaxed policies, differentially checked against `wal_step_persistent_lock`.
#[test]
fn prop_fuzz_persistent_locked_irreversible_across_crash_recovery_and_compaction() {
    const TOTAL_STEP_CASES: usize = 1_000;
    const EPISODES: usize = 40;
    const STEPS_PER_EPISODE: usize = TOTAL_STEP_CASES / EPISODES; // 25 * 40 = 1,000 cases

    let mut rng = SplitMix64::new(SPLITMIX_BASE_SEED ^ 0x0404_0404);
    let dests = [
        ("w0", "d0.invalid"),
        ("w0", "d1.invalid"),
        ("w1", "d0.invalid"),
    ];

    for ep in 0..EPISODES {
        let dir = ScratchDir::new(&format!("lock-ep-{ep}"));
        let mut policy = BudgetPolicy {
            burst_window_ms: 10_000,
            burst_max_entropy_bits: 40 + (rng.next_usize(60) as u64),
            persistent_max_entropy_bytes: 12 + (rng.next_usize(36) as u64),
            persistent_max_entropy_bits: 48 + (rng.next_usize(120) as u64),
            persistent_max_chunks: 2 + (rng.next_usize(5) as u64),
            persist_window_fragments: rng.next_bool(),
            max_wal_entries: 0,
            wal_sync_mode: WalSyncMode::RiskImmediate,
            ..BudgetPolicy::default()
        };

        let mut store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
        let mut model_locked: BTreeMap<(&str, &str), bool> = BTreeMap::new();
        let mut model_bytes: BTreeMap<(&str, &str), u64> = BTreeMap::new();
        let mut model_bits: BTreeMap<(&str, &str), u64> = BTreeMap::new();
        let mut model_chunks: BTreeMap<(&str, &str), u64> = BTreeMap::new();
        let mut now_ms = now_epoch_ms().saturating_add(1_000);

        // Seed initial entry so seq >= 1 before any torn-tail simulation.
        store
            .record_taint(
                format!("ep-{ep}-seed").as_bytes(),
                "sess-init",
                TrustLevel::Untrusted,
                SensitivityLevel::HighlySensitive,
                "init",
            )
            .unwrap();

        for step in 0..STEPS_PER_EPISODE {
            let (w, d) = dests[rng.next_usize(dests.len())];
            let was_locked = *model_locked.get(&(w, d)).unwrap_or(&false);
            assert_eq!(store.is_persistent_locked(w, d), was_locked);

            match rng.next_usize(10) {
                0..=5 => {
                    // Egress charge step + differential check against `wal_step_persistent_lock`
                    now_ms += (rng.next_usize(30_000) as u64) + 1;
                    let he_bytes = if rng.next_usize(4) == 0 {
                        0
                    } else {
                        rng.next_usize(20) as u64
                    };
                    let he_bits = if he_bytes == 0 && rng.next_bool() {
                        0
                    } else {
                        rng.next_usize(70) as u64
                    };
                    let frag_cnt = rng.next_usize(6);
                    let frags: Vec<String> = (0..frag_cnt)
                        .map(|i| format!("f_{ep}_{step}_{i}"))
                        .collect();
                    let chunk_count = if he_bytes > 0 {
                        frags.len().min(4) as u64
                    } else {
                        0
                    };

                    let next_b = model_bytes
                        .get(&(w, d))
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(he_bytes);
                    let next_bi = model_bits
                        .get(&(w, d))
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(he_bits);
                    let next_c = model_chunks
                        .get(&(w, d))
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(chunk_count);

                    let formal_out = wal_step_persistent_lock(
                        was_locked,
                        he_bytes,
                        next_b,
                        policy.persistent_max_entropy_bytes,
                        he_bits,
                        next_bi,
                        policy.persistent_max_entropy_bits,
                        chunk_count,
                        next_c,
                        policy.persistent_max_chunks,
                    );

                    let (verdict, snap) = store
                        .evaluate_and_charge_budget(w, d, now_ms, 64, he_bytes, he_bits, &frags)
                        .unwrap();

                    model_bytes.insert((w, d), next_b);
                    model_bits.insert((w, d), next_bi);
                    model_chunks.insert((w, d), next_c);
                    model_locked.insert((w, d), formal_out.next_locked);

                    assert_eq!(snap.persistent_entropy_bytes, next_b);
                    assert_eq!(snap.persistent_entropy_bits, next_bi);
                    assert_eq!(snap.persistent_chunks, next_c);
                    assert_eq!(store.is_persistent_locked(w, d), formal_out.next_locked);

                    if was_locked {
                        assert!(formal_out.next_locked);
                        assert_eq!(formal_out.violation, WalPersistentViolation::AlreadyLocked);
                        assert_eq!(
                            verdict.unwrap_err(),
                            "persistent_budget_locked_after_exhaustion"
                        );
                    } else if formal_out.next_locked {
                        assert!(verdict.is_err());
                    }
                }
                6 => {
                    // Explicit atomic compaction
                    store.compact().unwrap();
                }
                7 => {
                    // Simulated SIGKILL torn tail + `recover_wal`
                    store.flush_and_sync().unwrap();
                    let expected_seq = store.seq();
                    drop(store);
                    let mut raw = fs::read(dir.wal_path()).unwrap();
                    let torn = br#"{"seq":99999,"prev_hash":"dead","op":{"op":"record_egress"#;
                    raw.extend_from_slice(torn);
                    dir.reset_wal(&raw);

                    let (recovered, rep) = recover_wal(dir.path(), policy.clone()).unwrap();
                    assert!(rep.tail_corrupted);
                    assert_eq!(rep.recovered_seq, expected_seq);
                    assert_eq!(rep.truncated_tail_bytes, torn.len());
                    dir.assert_no_tmp_remnants();
                    store = recovered;
                }
                8 => {
                    // Compact + reopen with arbitrarily RELAXED policy limits:
                    // Any already-latched `persistent_locked == true` MUST remain `true`!
                    store.compact().unwrap();
                    drop(store);
                    policy.persistent_max_entropy_bytes =
                        policy.persistent_max_entropy_bytes.saturating_add(500);
                    policy.persistent_max_entropy_bits =
                        policy.persistent_max_entropy_bits.saturating_add(2_000);
                    policy.persistent_max_chunks = policy.persistent_max_chunks.saturating_add(50);
                    store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
                }
                _ => {
                    // Clean restart via `PersistentStateStore::open`
                    store.flush_and_sync().unwrap();
                    drop(store);
                    store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
                }
            }

            // Irreversibility invariant across ALL destinations after every step:
            for &(dw, dd) in &dests {
                let expected = *model_locked.get(&(dw, dd)).unwrap_or(&false);
                assert_eq!(
                    store.is_persistent_locked(dw, dd),
                    expected,
                    "ep={ep} step={step}: persistent_locked mismatch on {dw}::{dd}"
                );
            }
            if was_locked {
                assert!(store.is_persistent_locked(w, d));
            }
        }
    }
}

/// Campaign 5 (1,000 generated cases): `u64::MAX` sequence saturation fail-closed boundaries
/// (live `PersistentStateStore` at `u64::MAX - k` up to `u64::MAX` + wraparound attack rejection)
/// and 64 MiB (`MAX_WAL_BYTES`) WAL size enforcement.
#[test]
fn prop_fuzz_wal_u64_max_seq_saturation_and_size_bounds() {
    const CASES: usize = 1_000;
    let mut rng = SplitMix64::new(SPLITMIX_BASE_SEED ^ 0x0505_0505);
    let policy = fast_test_policy();

    let wal_chain_hash = |seq: u64, prev_hash: &str, op_json: &[u8]| -> String {
        let mut preimage = Vec::with_capacity(64 + prev_hash.len() + op_json.len());
        preimage.extend_from_slice(b"veil-proxy-wal-v1\0");
        preimage.extend_from_slice(&seq.to_le_bytes());
        preimage.extend_from_slice(prev_hash.as_bytes());
        preimage.extend_from_slice(&(op_json.len() as u64).to_le_bytes());
        preimage.extend_from_slice(op_json);
        sha256_hex(&preimage)
    };

    // 1. Real on-disk `PersistentStateStore` saturation tests starting at `seq = u64::MAX - k` (`k in 0..=3`):
    //    Advances `k` real operations to reach `u64::MAX`, verifies `persistent_locked` holds at `u64::MAX`,
    //    and proves all subsequent `record_taint`, `evaluate_and_charge_budget`, `compact`, and wrapped
    //    post-`u64::MAX` WAL replays fail closed without panic or wraparound.
    let empty_snap_op = br#"{"op":"compaction_snapshot","tainted":[],"destinations":{}}"#;
    let genesis_prev = "0".repeat(64);
    for k in 0u64..=3 {
        let start_seq = u64::MAX - k;
        let dir = ScratchDir::new(&format!("u64-max-k{k}"));
        let h0 = wal_chain_hash(start_seq, &genesis_prev, empty_snap_op);
        let nested_snap_line = format!(
            "{{\"seq\":{start_seq},\"prev_hash\":\"{genesis_prev}\",\"entry_hash\":\"{h0}\",\"op\":{}}}\n",
            std::str::from_utf8(empty_snap_op).unwrap()
        );
        dir.reset_wal(nested_snap_line.as_bytes());

        let mut store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
        assert_eq!(store.seq(), start_seq);

        let base_ms = now_epoch_ms();
        for step in 0..k {
            if step + 1 == k {
                // Trip persistent_locked right as seq hits u64::MAX!
                let (res, _) = store
                    .evaluate_and_charge_budget(
                        "agent-sat",
                        "api.sat.invalid",
                        base_ms + 1_000 + step * 1_000,
                        64,
                        32,
                        120,
                        &["sat_frag".to_string()],
                    )
                    .unwrap();
                assert!(res.is_err());
                assert!(store.is_persistent_locked("agent-sat", "api.sat.invalid"));
            } else {
                store
                    .record_taint(
                        format!("sat-{k}-{step}").as_bytes(),
                        "sess-sat",
                        TrustLevel::Untrusted,
                        SensitivityLevel::HighlySensitive,
                        "sat",
                    )
                    .unwrap();
            }
        }
        assert_eq!(store.seq(), u64::MAX);

        // At u64::MAX, every mutating WAL operation MUST fail closed with overflow.
        assert!(store
            .record_taint(
                b"overflow",
                "sess-ovf",
                TrustLevel::Untrusted,
                SensitivityLevel::HighlySensitive,
                "ovf",
            )
            .unwrap_err()
            .to_string()
            .contains("WAL sequence overflow"));
        assert!(store
            .evaluate_and_charge_budget(
                "agent-sat",
                "api.sat.invalid",
                base_ms + 99_000,
                32,
                0,
                0,
                &[],
            )
            .unwrap_err()
            .to_string()
            .contains("WAL sequence overflow"));
        assert!(store
            .compact()
            .unwrap_err()
            .to_string()
            .contains("WAL sequence overflow"));
        assert_eq!(store.seq(), u64::MAX);
        if k > 0 {
            assert!(store.is_persistent_locked("agent-sat", "api.sat.invalid"));
        }
        let max_head = store.head_hash().to_string();
        store.flush_and_sync().unwrap();
        drop(store);

        // Reopening cleanly at `u64::MAX` succeeds and preserves `persistent_locked`.
        let (reopened, rep) = recover_wal(dir.path(), policy.clone()).unwrap();
        assert!(!rep.tail_corrupted);
        assert_eq!(reopened.seq(), u64::MAX);
        if k > 0 {
            assert!(reopened.is_persistent_locked("agent-sat", "api.sat.invalid"));
        }
        drop(reopened);

        // Appending a crafted record after `u64::MAX` (with wrapped seq 0, 1, or duplicate u64::MAX)
        // MUST fail closed in both `open()` and `recover_wal()`.
        let base_bytes = fs::read(dir.wal_path()).unwrap();
        for forged_seq in [0u64, 1, u64::MAX] {
            let forged_op = format!(
                "{{\"op\":\"record_taint\",\"content_sha256\":\"{}\",\"origin_session\":\"s\",\"trust\":\"UNTRUSTED\",\"sensitivity\":\"SENSITIVE\",\"label\":\"l\",\"recorded_at_ms\":1}}",
                "a".repeat(64)
            );
            let fh = wal_chain_hash(forged_seq, &max_head, forged_op.as_bytes());
            let forged_line = format!(
                "{{\"seq\":{forged_seq},\"prev_hash\":\"{max_head}\",\"entry_hash\":\"{fh}\",\"op\":{forged_op}}}\n"
            );
            let mut combined = base_bytes.clone();
            combined.extend_from_slice(forged_line.as_bytes());
            dir.reset_wal(&combined);
            assert!(PersistentStateStore::open(dir.path(), policy.clone()).is_err());
            assert!(recover_wal(dir.path(), policy.clone()).is_err());
        }
    }

    // 2. Sparse file size bound checks right at `MAX_WAL_BYTES + delta` (fail-closed without OOM).
    for delta in [1u64, 2, 4096, 1_048_576] {
        let sparse_dir = ScratchDir::new("sparse-cap");
        let f = File::create(sparse_dir.wal_path()).unwrap();
        f.set_len(MAX_WAL_BYTES + delta).unwrap();
        drop(f);
        assert!(!wal_wal_size_allowed(MAX_WAL_BYTES + delta));
        assert!(PersistentStateStore::open(sparse_dir.path(), policy.clone()).is_err());
        assert!(recover_wal(sparse_dir.path(), policy.clone()).is_err());
    }

    // 3. 1,000 generated boundary & random `u64` checks across `wal_next_seq`,
    //    `wal_wal_size_allowed`, `wal_classify_corrupt_line`, and `wal_step_persistent_lock`.
    for i in 0..CASES {
        let seq = match i % 8 {
            0 => u64::MAX,
            1 => u64::MAX - 1,
            2 => u64::MAX - (rng.next_usize(16) as u64),
            3 => 0,
            4 => 1,
            _ => rng.next_u64(),
        };
        let next = wal_next_seq(seq);
        if seq == u64::MAX {
            assert!(next.is_none(), "u64::MAX must fail closed");
        } else {
            assert_eq!(next, Some(seq + 1));
            assert!(next.unwrap() > seq);
        }

        let size_candidate = match i % 6 {
            0 => MAX_WAL_BYTES,
            1 => MAX_WAL_BYTES + 1,
            2 => MAX_WAL_BYTES - 1,
            3 => 0,
            4 => u64::MAX,
            _ => rng.next_u64(),
        };
        assert_eq!(
            wal_wal_size_allowed(size_candidate),
            size_candidate <= MAX_WAL_BYTES
        );

        let is_last = rng.next_bool();
        let has_nl = rng.next_bool();
        let is_sole = rng.next_bool();
        let disp = wal_classify_corrupt_line(is_last, has_nl, seq, is_sole);
        let expected_recover = !has_nl && is_last && seq > 0 && !is_sole;
        assert_eq!(
            disp == WalCorruptLineDisposition::RecoverTornTail,
            expected_recover
        );

        // Locked state at `u64::MAX` quotas never unlocks.
        let out_locked = wal_step_persistent_lock(
            true,
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
        );
        assert!(out_locked.next_locked);
        assert_eq!(out_locked.violation, WalPersistentViolation::AlreadyLocked);
    }
}
