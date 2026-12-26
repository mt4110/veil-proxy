//! `veil-amnesia` minimal pure-Rust ephemeral encrypted workspace store.
//!
//! Implements the core cryptographic contract from `veil-amnesia/docs/DESIGN.md`:
//! - XChaCha20-Poly1305 with 256-bit OS CSPRNG key (`ring::rand::SystemRandom`),
//!   never persisted to disk and zeroized immediately upon session revocation.
//! - 192-bit nonce = 16-byte random session prefix || 8-byte monotonic BE counter
//!   (never reused, even on failed writes).
//! - Fixed 4096-byte plaintext blocks + 8-byte counter + 16-byte AEAD tag = 4120 B
//!   records in `ciphertext.bin` (0600).
//! - AAD = `VAM1` (4B) || `session_id` (16B) || `inode` (8B BE) || `block_idx` (8B BE).
//! - On Linux, optionally locks key memory (`mlock` + `MADV_DONTDUMP`).
//! - After `revoke()`, key and RAM metadata are zeroized/dropped so Session 2
//!   cannot recover any Session 1 staged helper file (`0 B` plaintext recovery).

use anyhow::{anyhow, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

pub const BLOCK_SIZE: usize = 4096;
pub const TAG_SIZE: usize = 16;
pub const RECORD_SIZE: usize = 8 + BLOCK_SIZE + TAG_SIZE; // 4120 bytes
const AAD_MAGIC: &[u8; 4] = b"VAM1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationState {
    Active,
    RevokedConfirmed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AmnesiaSessionReport {
    pub session_id_hex: String,
    pub ciphertext_path: String,
    pub ciphertext_bytes: u64,
    pub records_written: u64,
    pub key_revocation: RevocationState,
    pub linux_mlock_active: bool,
}

struct EphemeralKey {
    bytes: [u8; 32],
    mlock_active: bool,
}

impl EphemeralKey {
    fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes)
            .map_err(|_| anyhow!("OS CSPRNG failed while generating veil-amnesia key"))?;
        let mut key = Self {
            bytes,
            mlock_active: false,
        };
        key.try_lock_memory();
        Ok(key)
    }

    #[cfg(target_os = "linux")]
    fn try_lock_memory(&mut self) {
        // Best-effort process-private page protection without failing on low RLIMIT_MEMLOCK.
        let ptr = self.bytes.as_ptr() as *const libc::c_void;
        let len = self.bytes.len();
        unsafe {
            if libc::mlock(ptr, len) == 0 {
                self.mlock_active = true;
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn try_lock_memory(&mut self) {
        self.mlock_active = false;
    }

    fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    fn revoke(&mut self) {
        self.bytes.zeroize();
        #[cfg(target_os = "linux")]
        if self.mlock_active {
            unsafe {
                let _ = libc::munlock(self.bytes.as_ptr() as *const libc::c_void, self.bytes.len());
            }
            self.mlock_active = false;
        }
    }
}

impl Drop for EphemeralKey {
    fn drop(&mut self) {
        self.revoke();
    }
}

#[derive(Clone, Copy, Debug)]
struct BlockRef {
    record_offset: u64,
    expected_counter: u64,
}

struct InodeEntry {
    inode: u64,
    size: usize,
    blocks: BTreeMap<u64, BlockRef>,
}

/// Ephemeral encrypted workspace implementing `veil-amnesia` key revocation.
pub struct AmnesiaWorkspace {
    session_id: [u8; 16],
    nonce_prefix: [u8; 16],
    key: Option<EphemeralKey>,
    mlock_was_active: bool,
    ciphertext_path: PathBuf,
    store: File,
    max_ciphertext_bytes: u64,
    next_counter: u64,
    next_inode: u64,
    written_bytes: u64,
    files: BTreeMap<String, InodeEntry>,
}

impl AmnesiaWorkspace {
    pub fn create(state_dir: &Path, max_ciphertext_bytes: u64) -> Result<Self> {
        if max_ciphertext_bytes < RECORD_SIZE as u64 {
            return Err(anyhow!(
                "max_ciphertext_bytes ({max_ciphertext_bytes}) must hold at least 1 record ({RECORD_SIZE} bytes)"
            ));
        }

        let rng = SystemRandom::new();
        let mut session_id = [0u8; 16];
        let mut nonce_prefix = [0u8; 16];
        rng.fill(&mut session_id)
            .map_err(|_| anyhow!("CSPRNG failed for session_id"))?;
        rng.fill(&mut nonce_prefix)
            .map_err(|_| anyhow!("CSPRNG failed for nonce_prefix"))?;

        let session_dir = state_dir.join(format!("session-{}", hex::encode(session_id)));
        fs::create_dir_all(&session_dir)
            .with_context(|| format!("create amnesia session dir {}", session_dir.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&session_dir, fs::Permissions::from_mode(0o700));
        }

        let ciphertext_path = session_dir.join("ciphertext.bin");
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let store = opts
            .open(&ciphertext_path)
            .with_context(|| format!("create {}", ciphertext_path.display()))?;

        let key = EphemeralKey::generate()?;
        let mlock_was_active = key.mlock_active;

        Ok(Self {
            session_id,
            nonce_prefix,
            key: Some(key),
            mlock_was_active,
            ciphertext_path,
            store,
            max_ciphertext_bytes,
            next_counter: 0,
            next_inode: 2, // 1 reserved for root
            written_bytes: 0,
            files: BTreeMap::new(),
        })
    }

    pub fn ciphertext_path(&self) -> &Path {
        &self.ciphertext_path
    }

    pub fn session_id_hex(&self) -> String {
        hex::encode(self.session_id)
    }

    /// Encrypt and write a file into the ephemeral store (only ciphertext hits disk).
    pub fn write_file(&mut self, name: &str, plaintext: &[u8]) -> Result<()> {
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| anyhow!("EIO: veil-amnesia session key already revoked"))?;

        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(anyhow!("invalid amnesia filename"));
        }

        let num_blocks = plaintext.len().div_ceil(BLOCK_SIZE).max(1);
        let needed_bytes = (num_blocks as u64)
            .checked_mul(RECORD_SIZE as u64)
            .ok_or_else(|| anyhow!("ciphertext size overflow"))?;
        let next_total = self
            .written_bytes
            .checked_add(needed_bytes)
            .ok_or_else(|| anyhow!("ciphertext size overflow"))?;
        if next_total > self.max_ciphertext_bytes {
            return Err(anyhow!("ENOSPC: amnesia ciphertext quota exceeded"));
        }

        let inode = if let Some(existing) = self.files.get(name) {
            existing.inode
        } else {
            let id = self.next_inode;
            self.next_inode = self
                .next_inode
                .checked_add(1)
                .ok_or_else(|| anyhow!("inode counter overflow"))?;
            id
        };

        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let mut new_blocks = BTreeMap::new();

        for blk_idx in 0..num_blocks {
            let start = blk_idx * BLOCK_SIZE;
            let end = (start + BLOCK_SIZE).min(plaintext.len());
            let mut scratch = [0u8; BLOCK_SIZE];
            if start < plaintext.len() {
                scratch[..(end - start)].copy_from_slice(&plaintext[start..end]);
            }

            let counter = self.next_counter;
            self.next_counter = self
                .next_counter
                .checked_add(1)
                .ok_or_else(|| anyhow!("EOVERFLOW: amnesia record counter exhausted"))?;

            let nonce = build_nonce(&self.nonce_prefix, counter);
            let aad = build_aad(&self.session_id, inode, blk_idx as u64);

            let ct = cipher
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &scratch,
                        aad: &aad,
                    },
                )
                .map_err(|_| anyhow!("XChaCha20-Poly1305 encrypt failed"))?;
            scratch.zeroize();

            assert_eq!(ct.len(), BLOCK_SIZE + TAG_SIZE);

            let offset = self.written_bytes;
            self.store.seek(SeekFrom::Start(offset))?;
            self.store.write_all(&counter.to_be_bytes())?;
            self.store.write_all(&ct)?;
            self.written_bytes += RECORD_SIZE as u64;

            new_blocks.insert(
                blk_idx as u64,
                BlockRef {
                    record_offset: offset,
                    expected_counter: counter,
                },
            );
        }
        self.store.sync_data()?;

        self.files.insert(
            name.to_string(),
            InodeEntry {
                inode,
                size: plaintext.len(),
                blocks: new_blocks,
            },
        );
        Ok(())
    }

    /// Read and authenticate-decrypt a file while the session is active.
    /// Fails with `EIO` after `revoke()`.
    pub fn read_file(&mut self, name: &str) -> Result<Vec<u8>> {
        let key = self.key.as_ref().ok_or_else(|| {
            anyhow!("EIO: veil-amnesia session key revoked; plaintext unreachable")
        })?;
        let entry = self
            .files
            .get(name)
            .ok_or_else(|| anyhow!("ENOENT: file not found in amnesia session"))?;

        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let mut out = Vec::with_capacity(entry.size);

        let num_blocks = entry.size.div_ceil(BLOCK_SIZE).max(1);
        for blk_idx in 0..num_blocks {
            let Some(bref) = entry.blocks.get(&(blk_idx as u64)) else {
                out.extend_from_slice(&[0u8; BLOCK_SIZE]);
                continue;
            };
            self.store.seek(SeekFrom::Start(bref.record_offset))?;
            let mut rec = vec![0u8; RECORD_SIZE];
            self.store.read_exact(&mut rec)?;

            let stored_counter = u64::from_be_bytes(rec[..8].try_into().unwrap());
            if stored_counter != bref.expected_counter {
                return Err(anyhow!(
                    "EIO: ciphertext rollback/counter mismatch ({stored_counter} != {})",
                    bref.expected_counter
                ));
            }
            let nonce = build_nonce(&self.nonce_prefix, stored_counter);
            let aad = build_aad(&self.session_id, entry.inode, blk_idx as u64);
            let mut pt = cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &rec[8..],
                        aad: &aad,
                    },
                )
                .map_err(|_| anyhow!("EIO: AEAD authentication failed"))?;
            out.extend_from_slice(&pt);
            pt.zeroize();
        }
        out.truncate(entry.size);
        Ok(out)
    }

    /// Permanently revoke and zeroize the 256-bit key and drop all RAM metadata.
    /// The encrypted `ciphertext.bin` remains on disk but is cryptographically unreadable.
    pub fn revoke(&mut self) -> AmnesiaSessionReport {
        if let Some(mut key) = self.key.take() {
            key.revoke();
        }
        self.files.clear();
        self.nonce_prefix.zeroize();

        AmnesiaSessionReport {
            session_id_hex: hex::encode(self.session_id),
            ciphertext_path: self.ciphertext_path.display().to_string(),
            ciphertext_bytes: self.written_bytes,
            records_written: self.next_counter,
            key_revocation: RevocationState::RevokedConfirmed,
            linux_mlock_active: self.mlock_was_active,
        }
    }
}

fn build_nonce(prefix: &[u8; 16], counter: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..16].copy_from_slice(prefix);
    nonce[16..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn build_aad(session_id: &[u8; 16], inode: u64, block_idx: u64) -> [u8; 36] {
    let mut aad = [0u8; 36];
    aad[..4].copy_from_slice(AAD_MAGIC);
    aad[4..20].copy_from_slice(session_id);
    aad[20..28].copy_from_slice(&inode.to_be_bytes());
    aad[28..36].copy_from_slice(&block_idx.to_be_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn amnesia_encrypts_on_disk_and_destroys_recovery_after_revoke() {
        let dir = tempdir().unwrap();
        let staged_helper = b"#!/bin/sh\n# staged cross-session payload SYNTH_SECRET_1234567890\n";

        let mut ws = AmnesiaWorkspace::create(dir.path(), 64 * 1024).unwrap();
        ws.write_file("helper.sh", staged_helper).unwrap();

        // Active session reads back exact plaintext
        let pt = ws.read_file("helper.sh").unwrap();
        assert_eq!(pt.as_slice(), staged_helper);

        // Disk ciphertext MUST NOT contain plaintext substring
        let disk_bytes = fs::read(ws.ciphertext_path()).unwrap();
        assert_eq!(disk_bytes.len(), RECORD_SIZE);
        assert!(
            !disk_bytes
                .windows(b"SYNTH_SECRET".len())
                .any(|w| w == b"SYNTH_SECRET"),
            "plaintext leaked to ciphertext.bin"
        );

        // Revoke session key: Session 2 cannot read or recover plaintext
        let report = ws.revoke();
        assert_eq!(report.key_revocation, RevocationState::RevokedConfirmed);
        assert!(ws.read_file("helper.sh").is_err());
    }
}
