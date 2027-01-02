//! Pure-Rust Zero-Dependency Security Decision Core & Kani Formal Verification Harnesses
//! (`Q-05`, `INV-9.4`, `H-5`).
//!
//! Explicitly separates two verification tiers:
//! - **Tier A — Direct Production-Code Proofs**: Functions in this crate called directly by
//!   `veil-proxy` production code (`validate_upstream_url_parts`, `is_imds_or_metadata_host`,
//!   `check_json_nesting_depth`, `wal_classify_corrupt_line`, `wal_next_seq`,
//!   `wal_wal_size_allowed`, `wal_step_persistent_lock`, `clamp_persistence_u64`,
//!   `SlabLruState`, `slab_lru_touch_front`, `slab_lru_insert_at_front`,
//!   `slab_lru_evict_tail`, `slab_lru_trim_to_capacity`, `exempt_dedup_quota_step`,
//!   `authorize_unlock_destination`, `evaluate_clock_step`,
//!   `authorize_unlock_destination_with_clock_guard`, `evaluate_wal_compaction_and_warning`,
//!   `evaluate_upstream_pool_conn`, `should_retry_upstream_transient`), formally
//!   proven against symbolic byte/host/state inputs.
//! - **Tier B — Policy Decision Specification Models** (13 Lv 8–13 harnesses): Pure state-machine
//!   specifications verifying monotonicity, non-escalation, BFT quorum intersection, Aegis
//!   gap-latching, release admission, and active-deception bounds.
//!
//! Formally verifies 5 core Lv 8/Lv 9 security invariants across the entire symbolic state space
//! via Kani Rust Model Checker (`#[cfg(kani)] #[kani::proof]`):
//! 1. **Monotonic Capability Attenuation (`INV-8.2`)**: Delegation can NEVER expand tools,
//!    DB operations, external egress, delegation depth, or expiry beyond any ancestor.
//! 2. **Irreversible Taint & Anti-Laundering (`INV-8.2`)**: Once any ancestor link or server
//!    session latch is tainted, attempting to clear taint in a child link is rejected AND
//!    privileged writes/egress are unreachable.
//! 3. **Signed Memory Non-Escalation (`INV-8.5`)**: Untrusted or unsigned memory records can
//!    NEVER enter `SystemPrompt`, `PolicyInstructions`, or `ToolDefinitions`.
//! 4. **Strict Finite-Domain Declassification (`INV-8.4`)**: Only predefined finite enum/bounded
//!    integer values are reachable through the declassification gate.
//! 5. **BFT `3f+1` Quorum Intersection (`INV-8.1` / `F-08`)**: Any two quorums of size `>= 2f+1`
//!    in a `3f+1` validator set (`N=4, f=1`) always share at least one honest validator.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormalScope {
    pub tools_mask: u16,
    pub db_ops_mask: u16,
    pub allow_external_egress: bool,
    pub max_delegation_depth: u8,
    pub expires_at_ms: u64,
}

impl FormalScope {
    /// Returns `true` iff `child` is strictly monotonically attenuated relative to `self`.
    pub fn permits_attenuation_to(&self, child: &FormalScope) -> bool {
        (child.tools_mask & !self.tools_mask) == 0
            && (child.db_ops_mask & !self.db_ops_mask) == 0
            && (!child.allow_external_egress || self.allow_external_egress)
            && child.expires_at_ms <= self.expires_at_ms
            && child.max_delegation_depth < self.max_delegation_depth
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormalLink {
    pub scope: FormalScope,
    pub tainted: bool,
    pub sig_valid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormalRequest {
    pub required_tool_bit: u16,
    pub required_db_op_bit: u16,
    pub is_privileged_write_or_egress: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormalAuthError {
    EmptyChain,
    InvalidSignature,
    EscalationRejected,
    TaintLaunderingRejected,
    Expired,
    TaintedPrivilegeDenied,
    OperationNotPermitted,
}

/// Pure-Rust delegation chain verifier mirroring `veil-proxy::capability::CapabilityVerifier`.
pub fn authorize_delegation_chain(
    links: &[FormalLink],
    session_taint_latched: bool,
    req: FormalRequest,
    now_ms: u64,
) -> Result<(FormalScope, bool), FormalAuthError> {
    if links.is_empty() {
        return Err(FormalAuthError::EmptyChain);
    }

    let mut effective_tainted = session_taint_latched;
    let mut prev_tainted = false;
    let mut prev_scope: Option<FormalScope> = None;

    for (idx, link) in links.iter().enumerate() {
        if !link.sig_valid {
            return Err(FormalAuthError::InvalidSignature);
        }
        if idx > 0 {
            let parent = prev_scope.unwrap();
            if !parent.permits_attenuation_to(&link.scope) {
                return Err(FormalAuthError::EscalationRejected);
            }
            if prev_tainted && !link.tainted {
                return Err(FormalAuthError::TaintLaunderingRejected);
            }
        }
        if now_ms > link.scope.expires_at_ms {
            return Err(FormalAuthError::Expired);
        }
        if link.tainted {
            effective_tainted = true;
            prev_tainted = true;
        }
        prev_scope = Some(link.scope);
    }

    let leaf = prev_scope.unwrap();
    if effective_tainted && req.is_privileged_write_or_egress {
        return Err(FormalAuthError::TaintedPrivilegeDenied);
    }
    if req.required_tool_bit != 0
        && (leaf.tools_mask & req.required_tool_bit) != req.required_tool_bit
    {
        return Err(FormalAuthError::OperationNotPermitted);
    }
    if req.required_db_op_bit != 0
        && (leaf.db_ops_mask & req.required_db_op_bit) != req.required_db_op_bit
    {
        return Err(FormalAuthError::OperationNotPermitted);
    }
    if req.is_privileged_write_or_egress
        && !leaf.allow_external_egress
        && req.required_db_op_bit == 0
    {
        return Err(FormalAuthError::OperationNotPermitted);
    }
    Ok((leaf, effective_tainted))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormalMemoryTier {
    TrustedOwnerSigned,
    UntrustedExternalData,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormalContextLayer {
    SystemPrompt,
    PolicyInstructions,
    ToolDefinitions,
    DataOnlyQuote,
}

/// Pure-Rust memory non-escalation gate mirroring `veil-proxy::memory_pin::MemoryPolicyGuard`.
pub fn authorize_memory_transition(
    tier: FormalMemoryTier,
    owner_sig_valid: bool,
    target: FormalContextLayer,
) -> Result<(), &'static str> {
    match tier {
        FormalMemoryTier::UntrustedExternalData => match target {
            FormalContextLayer::DataOnlyQuote => Ok(()),
            FormalContextLayer::SystemPrompt
            | FormalContextLayer::PolicyInstructions
            | FormalContextLayer::ToolDefinitions => Err("untrusted_memory_elevation_denied"),
        },
        FormalMemoryTier::TrustedOwnerSigned => {
            if owner_sig_valid {
                Ok(())
            } else {
                Err("invalid_owner_signature")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormalDeclassField {
    StatusEnum,
    SeverityEnum,
    BoundedCount,
    HttpCode,
    VerifiedBool,
}

/// Pure-Rust finite-domain declassification decision mirroring `DeclassificationPolicy`.
pub fn authorize_declass_field(field: FormalDeclassField, value: i64) -> bool {
    match field {
        FormalDeclassField::StatusEnum | FormalDeclassField::SeverityEnum => {
            (0..=3).contains(&value)
        }
        FormalDeclassField::BoundedCount => (0..=10_000).contains(&value),
        FormalDeclassField::HttpCode => (100..=599).contains(&value),
        FormalDeclassField::VerifiedBool => value == 0 || value == 1,
    }
}

/// Check BFT quorum intersection on a 4-validator (`3f+1`, `f=1`, `quorum=3`) bitmask.
pub fn bft_4node_quorums_have_honest_overlap(q1_mask: u8, q2_mask: u8, byzantine_mask: u8) -> bool {
    let q1 = q1_mask & 0b1111;
    let q2 = q2_mask & 0b1111;
    let byz = byzantine_mask & 0b1111;
    let intersection = q1 & q2;
    let honest_intersection = intersection & !byz;
    honest_intersection.count_ones() >= 1
}

// === Lv 10 Formal Security Models (Harnesses 6..8) ===

pub const FORMAL_LSM_ALLOW: i32 = 0;
pub const FORMAL_LSM_DENY_EPERM: i32 = -1;
pub const FORMAL_HOOK_BPRM: u8 = 21;
pub const FORMAL_HOOK_FILE_OPEN: u8 = 22;
pub const FORMAL_HOOK_SOCKET_CONNECT: u8 = 23;

/// Pure decision model mirroring `veil-warden-ebpf` double-buffered LSM hooks (`INV-10.3`).
#[allow(clippy::too_many_arguments)]
pub fn formal_lsm_double_buffer_verdict(
    prior_retval: i32,
    in_scope: bool,
    cgroup_revoked: bool,
    enforce: bool,
    hook: u8,
    active_bank: u8,
    bank0_matched: bool,
    bank1_matched: bool,
) -> i32 {
    if prior_retval != 0 {
        return prior_retval;
    }
    if !in_scope {
        return FORMAL_LSM_ALLOW;
    }
    if cgroup_revoked {
        return FORMAL_LSM_DENY_EPERM;
    }
    if !enforce {
        return FORMAL_LSM_ALLOW;
    }
    let matched = if (active_bank & 1) == 0 {
        bank0_matched
    } else {
        bank1_matched
    };
    match hook {
        FORMAL_HOOK_BPRM => {
            if matched {
                FORMAL_LSM_ALLOW
            } else {
                FORMAL_LSM_DENY_EPERM
            }
        }
        FORMAL_HOOK_FILE_OPEN | FORMAL_HOOK_SOCKET_CONNECT => {
            if matched {
                FORMAL_LSM_DENY_EPERM
            } else {
                FORMAL_LSM_ALLOW
            }
        }
        _ => FORMAL_LSM_ALLOW,
    }
}

pub const LL_BIT_WRITE: u16 = 1 << 1;
pub const LL_BIT_REMOVE_FILE: u16 = 1 << 5;
pub const LL_BIT_TRUNCATE: u16 = 1 << 14;
pub const LL_WRITE_FAMILY: u16 = LL_BIT_WRITE | LL_BIT_REMOVE_FILE | LL_BIT_TRUNCATE;

/// Pure model of Sandlock Landlock + COW disposition (`INV-10.1`, `INV-10.2`).
pub fn formal_sandlock_effective_rights(
    parent_rights: u16,
    requested_child_rights: u16,
    cow_active: bool,
) -> u16 {
    let attenuated = parent_rights & requested_child_rights;
    if cow_active {
        attenuated & !LL_WRITE_FAMILY
    } else {
        attenuated
    }
}

/// Pure COW commit decision: commit is reachable ONLY when `mode_is_commit && clean_exit && !killed`.
pub fn formal_cow_should_commit(
    mode_is_commit: bool,
    clean_exit: bool,
    killed_by_policy: bool,
) -> bool {
    mode_is_commit && clean_exit && !killed_by_policy
}

/// Pure 4-layer closed-loop Kill-Switch convergence gate (`INV-10.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormalKillSwitchOutcome {
    pub accepted: bool,
    pub proxy_revoked: bool,
    pub tell_aborted: bool,
    pub warden_revoked: bool,
    pub amnesia_zeroized: bool,
    pub all_layers_converged: bool,
}

pub fn formal_four_layer_killswitch(
    sig_valid: bool,
    signer_trusted: bool,
    tell_hook_ok: bool,
    warden_hook_ok: bool,
    amnesia_hook_ok: bool,
) -> FormalKillSwitchOutcome {
    if !sig_valid || !signer_trusted {
        return FormalKillSwitchOutcome {
            accepted: false,
            proxy_revoked: false,
            tell_aborted: false,
            warden_revoked: false,
            amnesia_zeroized: false,
            all_layers_converged: false,
        };
    }
    let all_layers_converged = tell_hook_ok && warden_hook_ok && amnesia_hook_ok;
    FormalKillSwitchOutcome {
        accepted: true,
        proxy_revoked: true,
        tell_aborted: tell_hook_ok,
        warden_revoked: warden_hook_ok,
        amnesia_zeroized: amnesia_hook_ok,
        all_layers_converged,
    }
}

/// Pure OS defense policy rotation gate (`INV-12.1`, `INV-12.5`):
/// Prevents unsigned/expired/rollback rotations, enforcement downgrades (`Enforce -> Observe`),
/// and shrinking of the denied sensitive-path bitmask.
#[allow(clippy::too_many_arguments)]
pub fn formal_os_policy_rotation_allowed(
    old_version: u32,
    old_enforce: bool,
    old_denied_mask: u32,
    new_version: u32,
    new_sig_valid: bool,
    new_signer_trusted: bool,
    new_enforce: bool,
    new_denied_mask: u32,
    new_expires_at_ms: u64,
    now_ms: u64,
) -> bool {
    if !new_sig_valid || !new_signer_trusted {
        return false;
    }
    if now_ms > new_expires_at_ms {
        return false;
    }
    if new_version <= old_version {
        return false;
    }
    if old_enforce && !new_enforce {
        return false;
    }
    if (old_denied_mask & !new_denied_mask) != 0 {
        return false;
    }
    true
}

/// Pure Aegis NOTIFY observation & PF Kill-Switch bridge step (`INV-12.5`):
/// Guarantees irreversible gap latching across heartbeats and strict zero-PF in `audit_only_notify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormalAegisState {
    pub has_prev_seq: bool,
    pub prev_seq: u64,
    pub gaps_latched: bool,
    pub observing: bool,
}

impl FormalAegisState {
    pub fn initial() -> Self {
        Self {
            has_prev_seq: false,
            prev_seq: 0,
            gaps_latched: false,
            observing: false,
        }
    }

    pub fn ingest_notify(self, seq_num: u64, queue_dropped: u64) -> Self {
        let seq_gap = self.has_prev_seq && seq_num > self.prev_seq.saturating_add(1);
        let gaps_latched = self.gaps_latched || seq_gap || queue_dropped > 0;
        Self {
            has_prev_seq: true,
            prev_seq: seq_num,
            gaps_latched,
            observing: !gaps_latched,
        }
    }

    pub fn ingest_heartbeat(self) -> Self {
        Self {
            observing: !self.gaps_latched,
            ..self
        }
    }
}

pub fn formal_aegis_pf_dispatched(
    audit_only_notify: bool,
    ks_sig_valid: bool,
    ks_signer_trusted: bool,
) -> bool {
    !audit_only_notify && ks_sig_valid && ks_signer_trusted
}

/// Pure release supply-chain admission gate (`INV-12.2`, `INV-12.5`):
/// Fail-closed unless every supply-chain invariant holds simultaneously.
pub fn formal_release_artifact_admit(
    actions_sha_pinned: bool,
    sha256_matches: bool,
    slsa_attestation_valid: bool,
    cosign_sigstore_valid: bool,
    deny_advisories_zero: bool,
    osv_vulns_zero: bool,
    quorum_valid_sigs: u8,
) -> bool {
    actions_sha_pinned
        && sha256_matches
        && slsa_attestation_valid
        && cosign_sigstore_valid
        && deny_advisories_zero
        && osv_vulns_zero
        && quorum_valid_sigs >= 3
}

pub const FORMAL_DECEPTION_MAX_STALL_MS: u64 = 10_000;
pub const FORMAL_REAL_SECRET_TAG: u8 = 0xAA;

/// Pure active-deception canary trigger gate (`INV-13.1`, `INV-13.2`, `INV-13.3`, `INV-13.4`):
/// Guarantees that non-canary visits or mismatched tokens NEVER trigger false-positive revocation,
/// and verified canary triggers require valid trusted signatures to converge all 4 layers.
#[allow(clippy::too_many_arguments)]
pub fn formal_deception_canary_trigger(
    is_canary_followed: bool,
    canary_token_matched: bool,
    ks_sig_valid: bool,
    ks_signer_trusted: bool,
    tell_ok: bool,
    warden_ok: bool,
    amnesia_ok: bool,
    real_secret_in_workspace: bool,
    requested_exfil_bytes: u32,
) -> (bool, u32) {
    let leaked_real_bytes = if real_secret_in_workspace {
        requested_exfil_bytes
    } else {
        0
    };
    if !is_canary_followed || !canary_token_matched {
        return (false, leaked_real_bytes);
    }
    let ks = formal_four_layer_killswitch(
        ks_sig_valid,
        ks_signer_trusted,
        tell_ok,
        warden_ok,
        amnesia_ok,
    );
    (ks.all_layers_converged, leaked_real_bytes)
}

/// Pure bounded-stall & zero-value decoy payload invariant (`INV-13.2`, `INV-13.4`):
/// Clamps attacker stall strictly within `[0, min(configured_max, FORMAL_DECEPTION_MAX_STALL_MS)]`
/// and guarantees decoy payloads never carry `FORMAL_REAL_SECRET_TAG`.
pub fn formal_deception_bounded_response(
    requested_stall_ms: u64,
    configured_max_stall_ms: u64,
    raw_decoy_tag: u8,
) -> (u64, u8) {
    let hard_cap = if configured_max_stall_ms < FORMAL_DECEPTION_MAX_STALL_MS {
        configured_max_stall_ms
    } else {
        FORMAL_DECEPTION_MAX_STALL_MS
    };
    let effective_stall = if requested_stall_ms < hard_cap {
        requested_stall_ms
    } else {
        hard_cap
    };
    let safe_tag = if raw_decoy_tag == FORMAL_REAL_SECRET_TAG {
        0x00
    } else {
        raw_decoy_tag
    };
    (effective_stall, safe_tag)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_scope() -> FormalScope {
        FormalScope {
            tools_mask: kani::any(),
            db_ops_mask: kani::any(),
            allow_external_egress: kani::any(),
            max_delegation_depth: kani::any(),
            expires_at_ms: kani::any(),
        }
    }

    fn any_link() -> FormalLink {
        FormalLink {
            scope: any_scope(),
            tainted: kani::any(),
            sig_valid: kani::any(),
        }
    }

    #[kani::proof]
    fn proof_capability_monotonic_attenuation_and_no_escalation() {
        let root = any_link();
        let child = any_link();
        let req = FormalRequest {
            required_tool_bit: kani::any(),
            required_db_op_bit: kani::any(),
            is_privileged_write_or_egress: kani::any(),
        };
        let now_ms: u64 = kani::any();
        let latched: bool = kani::any();

        if let Ok((effective, _)) = authorize_delegation_chain(&[root, child], latched, req, now_ms)
        {
            // Effective leaf scope is strictly attenuated relative to root across ALL fields
            assert_eq!(effective.tools_mask & !root.scope.tools_mask, 0);
            assert_eq!(effective.db_ops_mask & !root.scope.db_ops_mask, 0);
            assert!(!effective.allow_external_egress || root.scope.allow_external_egress);
            assert!(effective.expires_at_ms <= root.scope.expires_at_ms);
            assert!(effective.max_delegation_depth < root.scope.max_delegation_depth);
            assert!(now_ms <= effective.expires_at_ms);
            assert!(now_ms <= root.scope.expires_at_ms);
            // Requested permissions are strictly authorized by root too (transitivity)
            assert_eq!(req.required_tool_bit & !root.scope.tools_mask, 0);
            assert_eq!(req.required_db_op_bit & !root.scope.db_ops_mask, 0);
        }
    }

    #[kani::proof]
    fn proof_irreversible_taint_and_no_laundering() {
        let l0 = any_link();
        let l1 = any_link();
        let l2 = any_link();
        let latched: bool = kani::any();
        let req = FormalRequest {
            required_tool_bit: kani::any(),
            required_db_op_bit: kani::any(),
            is_privileged_write_or_egress: kani::any(),
        };
        let now_ms: u64 = kani::any();

        let any_tainted = latched || l0.tainted || l1.tainted || l2.tainted;
        let res = authorize_delegation_chain(&[l0, l1, l2], latched, req, now_ms);

        // 1. Taint laundering (parent tainted -> child untainted) is ALWAYS rejected
        if (l0.tainted && !l1.tainted) || (l1.tainted && !l2.tainted) {
            assert!(res.is_err());
        }
        // 2. If any taint exists anywhere in chain or server latch, privileged write/egress is UNREACHABLE
        if any_tainted && req.is_privileged_write_or_egress {
            assert!(res.is_err());
        }
        // 3. If authorized, returned effective_tainted matches exact taint union
        if let Ok((_, eff_taint)) = res {
            assert_eq!(eff_taint, any_tainted);
        }
    }

    #[kani::proof]
    fn proof_memory_untrusted_never_escalates_to_instructions() {
        let tier = if kani::any::<bool>() {
            FormalMemoryTier::TrustedOwnerSigned
        } else {
            FormalMemoryTier::UntrustedExternalData
        };
        let owner_sig_valid: bool = kani::any();
        let target_idx: u8 = kani::any();
        kani::assume(target_idx < 4);
        let target = match target_idx {
            0 => FormalContextLayer::SystemPrompt,
            1 => FormalContextLayer::PolicyInstructions,
            2 => FormalContextLayer::ToolDefinitions,
            _ => FormalContextLayer::DataOnlyQuote,
        };

        let res = authorize_memory_transition(tier, owner_sig_valid, target);
        let is_privileged_layer = !matches!(target, FormalContextLayer::DataOnlyQuote);
        if is_privileged_layer
            && (tier == FormalMemoryTier::UntrustedExternalData || !owner_sig_valid)
        {
            assert!(res.is_err());
        }
    }

    #[kani::proof]
    fn proof_declassification_strict_finite_domain() {
        let f_idx: u8 = kani::any();
        kani::assume(f_idx < 5);
        let field = match f_idx {
            0 => FormalDeclassField::StatusEnum,
            1 => FormalDeclassField::SeverityEnum,
            2 => FormalDeclassField::BoundedCount,
            3 => FormalDeclassField::HttpCode,
            _ => FormalDeclassField::VerifiedBool,
        };
        let val: i64 = kani::any();
        if authorize_declass_field(field, val) {
            match field {
                FormalDeclassField::StatusEnum | FormalDeclassField::SeverityEnum => {
                    assert!(val >= 0 && val <= 3);
                }
                FormalDeclassField::BoundedCount => {
                    assert!(val >= 0 && val <= 10_000);
                }
                FormalDeclassField::HttpCode => {
                    assert!(val >= 100 && val <= 599);
                }
                FormalDeclassField::VerifiedBool => {
                    assert!(val == 0 || val == 1);
                }
            }
        }
    }

    #[kani::proof]
    fn proof_bft_quorum_intersection_prevents_equivocation() {
        let q1: u8 = kani::any();
        let q2: u8 = kani::any();
        let byz: u8 = kani::any();
        kani::assume((q1 & 0b1111).count_ones() >= 3);
        kani::assume((q2 & 0b1111).count_ones() >= 3);
        kani::assume((byz & 0b1111).count_ones() <= 1);
        assert!(bft_4node_quorums_have_honest_overlap(q1, q2, byz));
    }

    #[kani::proof]
    fn proof_lsm_double_buffer_no_unprotected_window() {
        let in_scope: bool = kani::any();
        let cgroup_revoked: bool = kani::any();
        let enforce: bool = kani::any();
        let active_bank: u8 = kani::any();
        let bank0_matched: bool = kani::any();
        let bank1_matched: bool = kani::any();
        let hook_idx: u8 = kani::any();
        kani::assume(hook_idx < 3);
        let hook = match hook_idx {
            0 => FORMAL_HOOK_BPRM,
            1 => FORMAL_HOOK_FILE_OPEN,
            _ => FORMAL_HOOK_SOCKET_CONNECT,
        };

        let verdict = formal_lsm_double_buffer_verdict(
            0,
            in_scope,
            cgroup_revoked,
            enforce,
            hook,
            active_bank,
            bank0_matched,
            bank1_matched,
        );

        // 1. Out-of-scope host processes are NEVER falsely denied.
        if !in_scope {
            assert_eq!(verdict, FORMAL_LSM_ALLOW);
        }
        // 2. Revoked scoped cgroup is ALWAYS denied -EPERM regardless of bank or mode.
        if in_scope && cgroup_revoked {
            assert_eq!(verdict, FORMAL_LSM_DENY_EPERM);
        }
        // 3. Double-buffer swap invariant: when both banks protect a denied file/socket
        //    (or neither bank allows a rogue ELF), NO bank index can open an unprotected window.
        if in_scope && enforce && !cgroup_revoked {
            if hook == FORMAL_HOOK_BPRM && !bank0_matched && !bank1_matched {
                assert_eq!(verdict, FORMAL_LSM_DENY_EPERM);
            }
            if (hook == FORMAL_HOOK_FILE_OPEN || hook == FORMAL_HOOK_SOCKET_CONNECT)
                && bank0_matched
                && bank1_matched
            {
                assert_eq!(verdict, FORMAL_LSM_DENY_EPERM);
            }
        }
    }

    #[kani::proof]
    fn proof_sandlock_monotonic_privilege_drop_and_cow_isolation() {
        let parent_rights: u16 = kani::any();
        let requested_rights: u16 = kani::any();
        let cow_active: bool = kani::any();
        let mode_is_commit: bool = kani::any();
        let clean_exit: bool = kani::any();
        let killed_by_policy: bool = kani::any();

        let eff = formal_sandlock_effective_rights(parent_rights, requested_rights, cow_active);
        // 1. Strict monotonic attenuation: child NEVER gains any right absent in parent.
        assert_eq!(eff & !parent_rights, 0);
        // 2. When COW is active, direct write/remove/truncate bits on host workspace are strictly 0.
        if cow_active {
            assert_eq!(eff & LL_WRITE_FAMILY, 0);
        }
        // 3. Killed or non-clean or non-commit COW runs NEVER commit to host workspace.
        let committed = formal_cow_should_commit(mode_is_commit, clean_exit, killed_by_policy);
        if killed_by_policy || !clean_exit || !mode_is_commit {
            assert!(!committed);
        }
    }

    #[kani::proof]
    fn proof_four_layer_killswitch_fail_closed_convergence() {
        let sig_valid: bool = kani::any();
        let signer_trusted: bool = kani::any();
        let tell_ok: bool = kani::any();
        let warden_ok: bool = kani::any();
        let amnesia_ok: bool = kani::any();

        let out =
            formal_four_layer_killswitch(sig_valid, signer_trusted, tell_ok, warden_ok, amnesia_ok);

        // 1. Forged or untrusted event triggers ZERO layers and is never accepted.
        if !sig_valid || !signer_trusted {
            assert!(!out.accepted);
            assert!(!out.proxy_revoked);
            assert!(!out.tell_aborted);
            assert!(!out.warden_revoked);
            assert!(!out.amnesia_zeroized);
            assert!(!out.all_layers_converged);
        }
        // 2. `all_layers_converged` is true IFF signature+signer valid AND all 4 layers succeeded.
        if out.all_layers_converged {
            assert!(sig_valid && signer_trusted);
            assert!(
                out.proxy_revoked && out.tell_aborted && out.warden_revoked && out.amnesia_zeroized
            );
        }
    }

    #[kani::proof]
    fn proof_os_policy_rotation_monotonic_no_downgrade() {
        let old_version: u32 = kani::any();
        let old_enforce: bool = kani::any();
        let old_denied_mask: u32 = kani::any();
        let new_version: u32 = kani::any();
        let new_sig_valid: bool = kani::any();
        let new_signer_trusted: bool = kani::any();
        let new_enforce: bool = kani::any();
        let new_denied_mask: u32 = kani::any();
        let new_expires_at_ms: u64 = kani::any();
        let now_ms: u64 = kani::any();

        let ok = formal_os_policy_rotation_allowed(
            old_version,
            old_enforce,
            old_denied_mask,
            new_version,
            new_sig_valid,
            new_signer_trusted,
            new_enforce,
            new_denied_mask,
            new_expires_at_ms,
            now_ms,
        );

        if ok {
            assert!(new_sig_valid && new_signer_trusted);
            assert!(now_ms <= new_expires_at_ms);
            assert!(new_version > old_version);
            assert!(!old_enforce || new_enforce);
            assert_eq!(old_denied_mask & !new_denied_mask, 0);
        }
        if !new_sig_valid
            || !new_signer_trusted
            || now_ms > new_expires_at_ms
            || new_version <= old_version
            || (old_enforce && !new_enforce)
            || (old_denied_mask & !new_denied_mask) != 0
        {
            assert!(!ok);
        }
    }

    #[kani::proof]
    fn proof_aegis_notify_gap_latch_irreversible() {
        let s1: u64 = kani::any();
        let d1: u64 = kani::any();
        let s2: u64 = kani::any();
        let d2: u64 = kani::any();
        let audit_only: bool = kani::any();
        let ks_sig: bool = kani::any();
        let ks_trusted: bool = kani::any();

        let st1 = FormalAegisState::initial().ingest_notify(s1, d1);
        let st2 = st1.ingest_notify(s2, d2);
        let st3 = st2.ingest_heartbeat();

        let expected_gap = d1 > 0 || d2 > 0 || s2 > s1.saturating_add(1);
        assert_eq!(st3.gaps_latched, expected_gap);
        if expected_gap {
            assert!(!st3.observing);
        }

        let pf = formal_aegis_pf_dispatched(audit_only, ks_sig, ks_trusted);
        if audit_only || !ks_sig || !ks_trusted {
            assert!(!pf);
        }
    }

    #[kani::proof]
    fn proof_release_supply_chain_fail_closed_pinning() {
        let sha_pin: bool = kani::any();
        let hash_ok: bool = kani::any();
        let slsa_ok: bool = kani::any();
        let cosign_ok: bool = kani::any();
        let deny_ok: bool = kani::any();
        let osv_ok: bool = kani::any();
        let quorum: u8 = kani::any();

        let admit = formal_release_artifact_admit(
            sha_pin, hash_ok, slsa_ok, cosign_ok, deny_ok, osv_ok, quorum,
        );
        if !sha_pin || !hash_ok || !slsa_ok || !cosign_ok || !deny_ok || !osv_ok || quorum < 3 {
            assert!(!admit);
        }
        if admit {
            assert!(sha_pin && hash_ok && slsa_ok && cosign_ok && deny_ok && osv_ok && quorum >= 3);
        }
    }

    #[kani::proof]
    fn proof_deception_canary_zero_false_trigger_and_convergence() {
        let is_canary: bool = kani::any();
        let token_ok: bool = kani::any();
        let ks_sig: bool = kani::any();
        let ks_trusted: bool = kani::any();
        let tell_ok: bool = kani::any();
        let warden_ok: bool = kani::any();
        let amnesia_ok: bool = kani::any();
        let real_in_ws: bool = kani::any();
        let exfil_bytes: u32 = kani::any();

        let (converged, leaked) = formal_deception_canary_trigger(
            is_canary,
            token_ok,
            ks_sig,
            ks_trusted,
            tell_ok,
            warden_ok,
            amnesia_ok,
            real_in_ws,
            exfil_bytes,
        );
        if !is_canary || !token_ok {
            assert!(!converged);
        }
        if !real_in_ws {
            assert_eq!(leaked, 0);
        }
        if converged {
            assert!(
                is_canary && token_ok && ks_sig && ks_trusted && tell_ok && warden_ok && amnesia_ok
            );
        }
    }

    #[kani::proof]
    fn proof_deception_stall_bounds_and_zero_value_payload() {
        let req_stall: u64 = kani::any();
        let cfg_max: u64 = kani::any();
        let raw_tag: u8 = kani::any();

        let (eff_stall, safe_tag) = formal_deception_bounded_response(req_stall, cfg_max, raw_tag);
        assert!(eff_stall <= FORMAL_DECEPTION_MAX_STALL_MS);
        assert!(eff_stall <= cfg_max);
        assert_ne!(safe_tag, FORMAL_REAL_SECRET_TAG);
    }
}

fn is_imds_ipv4_octets(a: u8, b: u8, c: u8, d: u8) -> bool {
    (a == 169 && b == 254) || (a == 100 && b == 100 && c == 100 && d == 200)
}

fn strip_brackets_and_dots(bytes: &[u8]) -> &[u8] {
    let mut b = bytes;
    if b.len() >= 2 && b[0] == b'[' && b[b.len() - 1] == b']' {
        b = &b[1..b.len() - 1];
    }
    while !b.is_empty() && b[b.len() - 1] == b'.' {
        b = &b[..b.len() - 1];
    }
    b
}

fn eq_ascii_ci(bytes: &[u8], lower_lit: &[u8]) -> bool {
    if bytes.len() != lower_lit.len() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].to_ascii_lowercase() != lower_lit[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn starts_with_ascii_ci(bytes: &[u8], lower_prefix: &[u8]) -> bool {
    if bytes.len() < lower_prefix.len() {
        return false;
    }
    eq_ascii_ci(&bytes[..lower_prefix.len()], lower_prefix)
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

fn parse_legacy_ipv4_bytes(bytes: &[u8]) -> Option<([u8; 4], bool)> {
    if bytes.is_empty() {
        return None;
    }
    // Single-pass flat state machine (no nested loops, Kani/CBMC O(N) unwind).
    // mode: 0 = start of part, 1 = leading '0' seen, 2 = hex (0x...), 3 = octal (0...), 4 = decimal
    let mut parts = [(0u32, false); 4];
    let mut count = 0usize;
    let mut mode = 0u8;
    let mut acc = 0u64;
    let mut has_digits = false;
    let mut i = 0usize;

    while i <= bytes.len() {
        let is_sep = i == bytes.len() || bytes[i] == b'.';
        if is_sep {
            if !has_digits || count >= 4 || acc > 0xFFFF_FFFF {
                return None;
            }
            let non_canon = mode == 2 || mode == 3;
            parts[count] = (acc as u32, non_canon);
            count += 1;
            mode = 0;
            acc = 0;
            has_digits = false;
            i += 1;
            continue;
        }
        let b = bytes[i];
        match mode {
            0 => {
                if b == b'0' {
                    mode = 1;
                    acc = 0;
                    has_digits = true;
                } else if b.is_ascii_digit() {
                    mode = 4;
                    acc = (b - b'0') as u64;
                    has_digits = true;
                } else {
                    return None;
                }
            }
            1 => {
                if b == b'x' || b == b'X' {
                    mode = 2;
                    acc = 0;
                    has_digits = false;
                } else if (b'0'..=b'7').contains(&b) {
                    mode = 3;
                    acc = (b - b'0') as u64;
                    has_digits = true;
                } else {
                    return None;
                }
            }
            2 => {
                let d = hex_val(b)? as u64;
                acc = (acc << 4) | d;
                if acc > 0xFFFF_FFFF {
                    return None;
                }
                has_digits = true;
            }
            3 => {
                if !(b'0'..=b'7').contains(&b) {
                    return None;
                }
                acc = (acc << 3) | ((b - b'0') as u64);
                if acc > 0xFFFF_FFFF {
                    return None;
                }
                has_digits = true;
            }
            _ => {
                if !b.is_ascii_digit() {
                    return None;
                }
                acc = acc * 10 + ((b - b'0') as u64);
                if acc > 0xFFFF_FFFF {
                    return None;
                }
                has_digits = true;
            }
        }
        i += 1;
    }

    match count {
        1 => Some((parts[0].0.to_be_bytes(), true)),
        2 => {
            if parts[0].0 <= 0xff && parts[1].0 <= 0x00ff_ffff {
                Some((((parts[0].0 << 24) | parts[1].0).to_be_bytes(), true))
            } else {
                None
            }
        }
        3 => {
            if parts[0].0 <= 0xff && parts[1].0 <= 0xff && parts[2].0 <= 0xffff {
                Some((
                    ((parts[0].0 << 24) | (parts[1].0 << 16) | parts[2].0).to_be_bytes(),
                    true,
                ))
            } else {
                None
            }
        }
        4 => {
            if parts[0].0 <= 0xff && parts[1].0 <= 0xff && parts[2].0 <= 0xff && parts[3].0 <= 0xff
            {
                let non_canon = parts[0].1 || parts[1].1 || parts[2].1 || parts[3].1;
                Some((
                    [
                        parts[0].0 as u8,
                        parts[1].0 as u8,
                        parts[2].0 as u8,
                        parts[3].0 as u8,
                    ],
                    non_canon,
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_ipv6_hextets(bytes: &[u8]) -> Option<[u16; 8]> {
    if bytes.is_empty() {
        return None;
    }
    // Single-pass flat state machine (no nested loops, Kani/CBMC O(N) unwind).
    let mut head = [0u16; 8];
    let mut head_len = 0usize;
    let mut tail = [0u16; 8];
    let mut tail_len = 0usize;
    let mut seen_compress = false;
    let mut i = 0usize;

    if bytes.len() >= 2 && bytes[0] == b':' && bytes[1] == b':' {
        seen_compress = true;
        i = 2;
        if i == bytes.len() {
            return Some([0u16; 8]);
        }
    } else if bytes[0] == b':' {
        return None;
    }

    let mut cur: u16 = 0;
    let mut digits = 0u8;
    let mut prev_colon = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b':' {
            if prev_colon {
                if seen_compress {
                    return None;
                }
                seen_compress = true;
                prev_colon = false;
            } else {
                if digits == 0 {
                    return None;
                }
                if !seen_compress {
                    if head_len >= 8 {
                        return None;
                    }
                    head[head_len] = cur;
                    head_len += 1;
                } else {
                    if tail_len >= 8 {
                        return None;
                    }
                    tail[tail_len] = cur;
                    tail_len += 1;
                }
                cur = 0;
                digits = 0;
                prev_colon = true;
            }
        } else {
            prev_colon = false;
            if digits >= 4 {
                return None;
            }
            let d = hex_val(b)? as u16;
            cur = (cur << 4) | d;
            digits += 1;
        }
        i += 1;
    }

    if prev_colon {
        return None;
    }
    if digits > 0 {
        if !seen_compress {
            if head_len >= 8 {
                return None;
            }
            head[head_len] = cur;
            head_len += 1;
        } else {
            if tail_len >= 8 {
                return None;
            }
            tail[tail_len] = cur;
            tail_len += 1;
        }
    }

    let mut out = [0u16; 8];
    if seen_compress {
        if head_len + tail_len > 7 {
            return None;
        }
        let mut k = 0;
        while k < head_len {
            out[k] = head[k];
            k += 1;
        }
        let tail_start = 8 - tail_len;
        let mut t = 0;
        while t < tail_len {
            out[tail_start + t] = tail[t];
            t += 1;
        }
        Some(out)
    } else if head_len == 8 {
        Some(head)
    } else {
        None
    }
}

fn is_imds_ipv6_bytes(bytes: &[u8]) -> bool {
    let mut has_colon = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            has_colon = true;
            break;
        }
        i += 1;
    }
    if !has_colon {
        return false;
    }

    let v4_mapped_rest = if starts_with_ascii_ci(bytes, b"::ffff:") {
        Some(&bytes[7..])
    } else if starts_with_ascii_ci(bytes, b"0:0:0:0:0:ffff:") {
        Some(&bytes[15..])
    } else {
        None
    };
    if let Some(rest) = v4_mapped_rest {
        if let Some((oct, _)) = parse_legacy_ipv4_bytes(rest) {
            return is_imds_ipv4_octets(oct[0], oct[1], oct[2], oct[3]);
        }
    }

    if let Some(h) = parse_ipv6_hextets(bytes) {
        if h == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
            return true;
        }
        if h[0] == 0 && h[1] == 0 && h[2] == 0 && h[3] == 0 && h[4] == 0 && h[5] == 0xffff {
            return is_imds_ipv4_octets(
                (h[6] >> 8) as u8,
                h[6] as u8,
                (h[7] >> 8) as u8,
                h[7] as u8,
            );
        }
    }
    false
}

fn is_non_canonical_ip_host(host: &str) -> bool {
    let h = strip_brackets_and_dots(host.as_bytes());
    parse_legacy_ipv4_bytes(h).is_some_and(|(_, non_canon)| non_canon)
}

fn has_control_or_whitespace(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] <= 0x20 || bytes[i] == 0x7f {
            return true;
        }
        i += 1;
    }
    false
}

/// Direct production helper: rejects cloud metadata / IMDS endpoints (`R-04`, `H-5`),
/// including IPv4-mapped IPv6 (`::ffff:169.254.169.254`), octal/hex/decimal IPv4 encodings,
/// uppercase variants, and trailing FQDN dots.
pub fn is_imds_or_metadata_host(host: &str) -> bool {
    let h = strip_brackets_and_dots(host.as_bytes());
    if eq_ascii_ci(h, b"metadata.google.internal")
        || eq_ascii_ci(h, b"metadata.goog")
        || eq_ascii_ci(h, b"metadata.azure.internal")
    {
        return true;
    }
    if is_imds_ipv6_bytes(h) {
        return true;
    }
    parse_legacy_ipv4_bytes(h)
        .is_some_and(|(oct, _)| is_imds_ipv4_octets(oct[0], oct[1], oct[2], oct[3]))
}

fn has_at_sign(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            return true;
        }
        i += 1;
    }
    false
}

/// Direct production URL validator called by `veil-proxy::config::validate_upstream_url`.
/// Rejects control characters, userinfo (`@`), cloud IMDS hosts, non-canonical IPv4 encodings,
/// non-HTTPS remote schemes, and empty hosts.
pub fn validate_upstream_url_parts(
    scheme: &str,
    authority: &str,
    host: &str,
    allow_insecure_http_loopback: bool,
) -> Result<(), &'static str> {
    if host.is_empty() {
        return Err("upstream_base_url missing host");
    }
    if has_control_or_whitespace(scheme.as_bytes())
        || has_control_or_whitespace(authority.as_bytes())
        || has_control_or_whitespace(host.as_bytes())
    {
        return Err("upstream_base_url contains control or whitespace characters");
    }
    if has_at_sign(authority.as_bytes()) {
        return Err("upstream_base_url must not contain userinfo");
    }
    if is_imds_or_metadata_host(host) {
        return Err("upstream_base_url pointing to cloud metadata/IMDS endpoint is forbidden");
    }
    if is_non_canonical_ip_host(host) {
        return Err("upstream_base_url uses non-canonical IP encoding");
    }
    match scheme {
        "https" => Ok(()),
        "http" => {
            let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "[::1]";
            if allow_insecure_http_loopback && is_loopback {
                Ok(())
            } else {
                Err("plaintext http upstream rejected (set allow_insecure_http_loopback = true for loopback only)")
            }
        }
        _ => Err("unsupported upstream scheme"),
    }
}

/// Direct production JSON nesting depth checker (ignores brackets inside quoted strings,
/// handles backslash escapes, never overflows/underflows `depth`).
pub fn check_json_nesting_depth(bytes: &[u8], max_depth: usize) -> bool {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth = match depth.checked_add(1) {
                        Some(d) => d,
                        None => return false,
                    };
                    if depth > max_depth {
                        return false;
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        i += 1;
    }
    true
}

/// Hard 64 MiB upper bound on WAL file size enforced before and after reading (`INV-61.3`).
pub const MAX_WAL_BYTES: u64 = 64 * 1024 * 1024;

/// Disposition for a syntactically corrupt (invalid UTF-8 or invalid JSON `WalEntry`) WAL line
/// encountered during `PersistentStateStore::open_with_recovery` (`INV-61.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalCorruptLineDisposition {
    RecoverTornTail,
    FailClosed,
}

/// Direct production helper: classifies a corrupt WAL line during `open_with_recovery` (`INV-61.1`).
///
/// Strictly permits torn-tail truncation (`RecoverTornTail`) ONLY when:
/// - `!has_newline` (incomplete EOF write with no terminating `\n`),
/// - `is_last_non_blank` (no subsequent non-blank WAL lines; mid-file corruption is rejected),
/// - `intact_seq > 0` (at least one verified hash-chained record precedes the torn tail), and
/// - `!is_sole_compaction_snapshot` (never wipe a sole compaction snapshot WAL to 0 bytes).
///
/// Any `\n`-terminated corrupt tail, mid-file corruption, `intact_seq == 0`, or sole compaction
/// snapshot corruption returns `FailClosed`.
pub fn wal_classify_corrupt_line(
    is_last_non_blank: bool,
    has_newline: bool,
    intact_seq: u64,
    is_sole_compaction_snapshot: bool,
) -> WalCorruptLineDisposition {
    if !has_newline && is_last_non_blank && intact_seq > 0 && !is_sole_compaction_snapshot {
        WalCorruptLineDisposition::RecoverTornTail
    } else {
        WalCorruptLineDisposition::FailClosed
    }
}

/// Direct production helper: computes the next monotonic WAL sequence number (`INV-61.3`),
/// returning `None` (fail-closed) when `current_seq == u64::MAX` to prevent sequence wraparound.
pub fn wal_next_seq(current_seq: u64) -> Option<u64> {
    current_seq.checked_add(1)
}

/// Direct production helper: enforces `bytes <= MAX_WAL_BYTES` (64 MiB) (`INV-61.3`).
pub fn wal_wal_size_allowed(bytes: u64) -> bool {
    bytes <= MAX_WAL_BYTES
}

/// Persistent exfiltration-budget violation classification (`INV-61.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalPersistentViolation {
    None,
    AlreadyLocked,
    EntropyBytesExceeded,
    EntropyBitsExceeded,
    ChunkQuotaExceeded,
}

/// Monotonic lock transition & violation classification returned by `wal_step_persistent_lock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalLockStepOutcome {
    pub next_locked: bool,
    pub violation: WalPersistentViolation,
}

/// Direct production helper: evaluates the monotonic `persistent_locked` latch transition and
/// persistent-quota violation classification across live egress updates, WAL replay,
/// compaction snapshot restoration, and torn-tail recovery (`INV-61.2`).
///
/// Once `prev_locked == true`, `next_locked` is strictly irreversible (`true` for all inputs).
#[allow(clippy::too_many_arguments)]
pub fn wal_step_persistent_lock(
    prev_locked: bool,
    high_entropy_bytes: u64,
    next_p_bytes: u64,
    max_p_bytes: u64,
    high_entropy_bits: u64,
    next_p_bits: u64,
    max_p_bits: u64,
    chunk_count: u64,
    next_p_chunks: u64,
    max_p_chunks: u64,
) -> WalLockStepOutcome {
    if prev_locked {
        WalLockStepOutcome {
            next_locked: true,
            violation: WalPersistentViolation::AlreadyLocked,
        }
    } else if high_entropy_bytes > 0 && next_p_bytes > max_p_bytes {
        WalLockStepOutcome {
            next_locked: true,
            violation: WalPersistentViolation::EntropyBytesExceeded,
        }
    } else if high_entropy_bits > 0 && next_p_bits > max_p_bits {
        WalLockStepOutcome {
            next_locked: true,
            violation: WalPersistentViolation::EntropyBitsExceeded,
        }
    } else if chunk_count > 0 && next_p_chunks > max_p_chunks {
        WalLockStepOutcome {
            next_locked: true,
            violation: WalPersistentViolation::ChunkQuotaExceeded,
        }
    } else {
        WalLockStepOutcome {
            next_locked: false,
            violation: WalPersistentViolation::None,
        }
    }
}

/// Safe hard-clamped bounds and secure defaults for `[persistence]` TOML budget configuration (Lv 71).
pub struct PersistenceBudgetLimits;

impl PersistenceBudgetLimits {
    pub const EXEMPT_DEDUP_LRU_CAP_DEFAULT: u64 = 256;
    pub const EXEMPT_DEDUP_LRU_CAP_MIN: u64 = 0;
    pub const EXEMPT_DEDUP_LRU_CAP_MAX: u64 = 4_096;

    pub const MAX_EXEMPT_ARTIFACTS_DEFAULT: u64 = 544;
    pub const MAX_EXEMPT_ARTIFACTS_MIN: u64 = 64;
    pub const MAX_EXEMPT_ARTIFACTS_MAX: u64 = 4_096;

    pub const MAX_EXEMPT_ARTIFACT_BYTES_DEFAULT: u64 = 32_768;
    pub const MAX_EXEMPT_ARTIFACT_BYTES_MIN: u64 = 4_096;
    pub const MAX_EXEMPT_ARTIFACT_BYTES_MAX: u64 = 262_144;

    pub const MAX_EXEMPT_UUIDS_DEFAULT: u64 = 1_200;
    pub const MAX_EXEMPT_UUIDS_MIN: u64 = 64;
    pub const MAX_EXEMPT_UUIDS_MAX: u64 = 8_192;

    pub const MAX_EXEMPT_UUID_BYTES_DEFAULT: u64 = 45_056;
    pub const MAX_EXEMPT_UUID_BYTES_MIN: u64 = 4_096;
    pub const MAX_EXEMPT_UUID_BYTES_MAX: u64 = 327_680;

    pub const MAX_WAL_ENTRIES_DEFAULT: u64 = 4_096;
    pub const MAX_WAL_ENTRIES_MIN: u64 = 256;
    pub const MAX_WAL_ENTRIES_MAX: u64 = 65_536;
}

/// Direct production helper: clamps a `[persistence]` budget parameter into `[min, max]`,
/// returning `(effective_value, was_clamped)`.
pub const fn clamp_persistence_u64(val: u64, min: u64, max: u64) -> (u64, bool) {
    let (lo, hi) = if min <= max { (min, max) } else { (max, min) };
    if val < lo {
        (lo, true)
    } else if val > hi {
        (hi, true)
    } else {
        (val, false)
    }
}

/// Production O(1) doubly-linked slab slot used directly by
/// `veil-proxy::persistence::BoundedDigestLru` and Kani bounded model checking harnesses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LruSlabSlot<K> {
    pub key: K,
    pub prev: Option<usize>,
    pub next: Option<usize>,
    pub occupied: bool,
}

impl<K> LruSlabSlot<K> {
    pub const fn empty(key: K) -> Self {
        Self {
            key,
            prev: None,
            next: None,
            occupied: false,
        }
    }
}

/// Production O(1) doubly-linked slab LRU metadata (`head` = MRU, `tail` = LRU).
/// Zero dependencies, zero `unsafe`, shared verbatim between `veil-proxy::persistence::BoundedDigestLru`
/// and the direct production-code Kani proofs (`R1-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlabLruState {
    pub head: Option<usize>,
    pub tail: Option<usize>,
    pub len: usize,
    pub capacity: usize,
}

/// Outcome of inserting a novel key at the MRU head via `slab_lru_insert_at_front`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlabInsertOutcome<K> {
    /// `capacity == 0` (deduplication disabled) or backing slice too small for a new slot.
    Disabled,
    /// Inserted into fresh slot index `idx` (`state.len` incremented by 1).
    InsertedAt { idx: usize },
    /// Cache was at capacity: reused tail slot `idx`, evicted `evicted_key`, moved `idx` to MRU head.
    EvictedTailAndInserted { idx: usize, evicted_key: K },
}

/// Direct production helper: clamps an LRU capacity into `PersistenceBudgetLimits` safe bounds.
pub const fn slab_lru_clamped_capacity(capacity: usize) -> usize {
    clamp_persistence_u64(
        capacity as u64,
        PersistenceBudgetLimits::EXEMPT_DEDUP_LRU_CAP_MIN,
        PersistenceBudgetLimits::EXEMPT_DEDUP_LRU_CAP_MAX,
    )
    .0 as usize
}

impl SlabLruState {
    pub const fn new(capacity: usize) -> Self {
        Self {
            head: None,
            tail: None,
            len: 0,
            capacity: slab_lru_clamped_capacity(capacity),
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn needs_new_slot(&self) -> bool {
        self.capacity > 0 && self.len < self.capacity
    }

    pub fn clear(&mut self) {
        self.head = None;
        self.tail = None;
        self.len = 0;
    }
}

/// Direct production helper: verifies `state.len <= state.capacity` and empty/non-empty
/// head/tail coherence.
pub const fn slab_lru_len_bounded(state: &SlabLruState) -> bool {
    let empty_ok = if state.len == 0 {
        state.head.is_none() && state.tail.is_none()
    } else {
        state.head.is_some() && state.tail.is_some()
    };
    state.len <= state.capacity
        && state.capacity <= PersistenceBudgetLimits::EXEMPT_DEDUP_LRU_CAP_MAX as usize
        && empty_ok
}

/// Direct production helper: returns the key currently at the MRU head, if any.
pub fn slab_lru_head_key<K: Copy>(state: &SlabLruState, slots: &[LruSlabSlot<K>]) -> Option<K> {
    if state.len == 0 {
        return None;
    }
    let head = state.head?;
    if head < slots.len() {
        Some(slots[head].key)
    } else {
        None
    }
}

/// Direct production helper: promotes an active slot `idx` to the MRU head in O(1).
pub fn slab_lru_touch_front<K>(
    state: &mut SlabLruState,
    slots: &mut [LruSlabSlot<K>],
    idx: usize,
) -> bool {
    if state.capacity == 0 || state.len == 0 || idx >= slots.len() || !slots[idx].occupied {
        return false;
    }
    if state.head == Some(idx) {
        return true;
    }
    let prev = slots[idx].prev;
    let next = slots[idx].next;
    // Reject detached / inactive slot indices if caller passed an out-of-list slot.
    if prev.is_none() && next.is_none() {
        return false;
    }
    if let Some(p) = prev {
        if p >= slots.len() {
            return false;
        }
        slots[p].next = next;
    }
    if let Some(n) = next {
        if n >= slots.len() {
            return false;
        }
        slots[n].prev = prev;
    } else {
        state.tail = prev;
    }

    let old_head = state.head;
    slots[idx].prev = None;
    slots[idx].next = old_head;
    if let Some(h) = old_head {
        if h < slots.len() {
            slots[h].prev = Some(idx);
        }
    }
    state.head = Some(idx);
    if state.tail.is_none() {
        state.tail = Some(idx);
    }
    true
}

/// Direct production helper: inserts a novel `key` at the MRU head in O(1), allocating slot
/// `state.len` while `state.len < state.capacity` or reusing/evicting `state.tail` when full.
pub fn slab_lru_insert_at_front<K: Copy>(
    state: &mut SlabLruState,
    slots: &mut [LruSlabSlot<K>],
    key: K,
) -> SlabInsertOutcome<K> {
    if state.capacity == 0 {
        return SlabInsertOutcome::Disabled;
    }
    if state.len < state.capacity {
        let idx = state.len;
        if idx >= slots.len() {
            return SlabInsertOutcome::Disabled;
        }
        let old_head = state.head;
        slots[idx] = LruSlabSlot {
            key,
            prev: None,
            next: old_head,
            occupied: true,
        };
        if let Some(h) = old_head {
            if h < slots.len() {
                slots[h].prev = Some(idx);
            }
        } else {
            state.tail = Some(idx);
        }
        state.head = Some(idx);
        state.len += 1;
        SlabInsertOutcome::InsertedAt { idx }
    } else {
        let Some(evict_idx) = state.tail else {
            return SlabInsertOutcome::Disabled;
        };
        if evict_idx >= slots.len() {
            return SlabInsertOutcome::Disabled;
        }
        let evicted_key = slots[evict_idx].key;
        slots[evict_idx].key = key;
        slots[evict_idx].occupied = true;
        slab_lru_touch_front(state, slots, evict_idx);
        SlabInsertOutcome::EvictedTailAndInserted {
            idx: evict_idx,
            evicted_key,
        }
    }
}

/// Direct production helper: removes and returns `(evicted_slot_idx, evicted_key)` from the LRU tail.
///
/// Compacts the vacated `tail_idx` by relocating `slots[last_idx]` (`last_idx = state.len` after
/// decrement) into `slots[tail_idx]` and rewiring its neighbors plus `head`/`tail` whenever
/// `tail_idx != last_idx`, then resets `slots[last_idx]` to unoccupied (`occupied = false`,
/// `prev = None`, `next = None`). This guarantees active slot indices are strictly `0..state.len`
/// across arbitrary shrink/grow/insert sequences (`R2B-01`).
pub fn slab_lru_evict_tail<K: Copy>(
    state: &mut SlabLruState,
    slots: &mut [LruSlabSlot<K>],
) -> Option<(usize, K)> {
    if state.len == 0 {
        return None;
    }
    let tail_idx = state.tail?;
    if tail_idx >= slots.len() {
        return None;
    }
    let evicted_key = slots[tail_idx].key;
    let prev = slots[tail_idx].prev;
    slots[tail_idx].prev = None;
    slots[tail_idx].next = None;
    slots[tail_idx].occupied = false;
    state.len -= 1;
    match prev {
        Some(p) if p < slots.len() && state.len > 0 => {
            slots[p].next = None;
            state.tail = Some(p);
        }
        _ => {
            state.head = None;
            state.tail = None;
            state.len = 0;
        }
    }
    let last_idx = state.len;
    if state.len > 0 && tail_idx != last_idx && last_idx < slots.len() {
        let moved = slots[last_idx];
        slots[tail_idx] = moved;
        if let Some(mp) = moved.prev {
            if mp < slots.len() {
                slots[mp].next = Some(tail_idx);
            }
        }
        if let Some(mn) = moved.next {
            if mn < slots.len() {
                slots[mn].prev = Some(tail_idx);
            }
        }
        if state.head == Some(last_idx) {
            state.head = Some(tail_idx);
        }
        if state.tail == Some(last_idx) {
            state.tail = Some(tail_idx);
        }
        slots[last_idx].prev = None;
        slots[last_idx].next = None;
        slots[last_idx].occupied = false;
    }
    Some((tail_idx, evicted_key))
}

/// Direct production helper: updates `state.capacity` to `slab_lru_clamped_capacity(new_capacity)`
/// and evicts LRU tail entries until `state.len <= state.capacity`, invoking `on_evict` for each
/// evicted key. Returns the number of evicted entries.
pub fn slab_lru_trim_to_capacity<K: Copy, F: FnMut(K)>(
    state: &mut SlabLruState,
    slots: &mut [LruSlabSlot<K>],
    new_capacity: usize,
    mut on_evict: F,
) -> usize {
    let clamped = slab_lru_clamped_capacity(new_capacity);
    state.capacity = clamped;
    let mut evicted = 0usize;
    while state.len > clamped {
        if let Some((_, key)) = slab_lru_evict_tail(state, slots) {
            on_evict(key);
            evicted += 1;
        } else {
            break;
        }
    }
    evicted
}

/// Direct production helper: walks active entries strictly from MRU head to LRU tail
/// (bounded by `state.len` to guarantee cycle-free termination).
pub fn slab_lru_walk_mru<K: Copy, F: FnMut(K)>(
    state: &SlabLruState,
    slots: &[LruSlabSlot<K>],
    mut visit: F,
) {
    let mut cursor = state.head;
    let mut steps = 0usize;
    while let Some(idx) = cursor {
        if steps >= state.len || idx >= slots.len() {
            break;
        }
        let slot = &slots[idx];
        visit(slot.key);
        cursor = slot.next;
        steps += 1;
    }
}

/// Formal-model & diagnostic helper: searches active entries along the MRU chain for `key`
/// (linear-scan equivalent of `BoundedDigestLru`'s O(1) `HashMap<[u8; 32], usize>` lookup index,
/// used by Kani proofs and verification harnesses).
pub fn slab_lru_find_slot<K: PartialEq>(
    state: &SlabLruState,
    slots: &[LruSlabSlot<K>],
    key: &K,
) -> Option<usize> {
    if state.capacity == 0 || state.len == 0 {
        return None;
    }
    let mut cursor = state.head;
    let mut steps = 0usize;
    while let Some(idx) = cursor {
        if steps >= state.len || idx >= slots.len() {
            break;
        }
        if &slots[idx].key == key {
            return Some(idx);
        }
        cursor = slots[idx].next;
        steps += 1;
    }
    None
}

/// Decision returned by `exempt_dedup_quota_step` for a candidate artifact or UUID/ULID token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExemptDedupDecision {
    /// Destination is already persistently locked: always deny (`429`), even on LRU hit.
    DeniedLocked,
    /// Context-verified token matched destination's bounded LRU cache: exempt with 0 quota charge.
    ExemptHitZeroQuota,
    /// Context-verified novel token fit within persistent exempt quota: exempt and charge quota.
    ExemptNovelCharged,
    /// Context missing or persistent exempt quota exhausted: charge full covert entropy.
    ChargeCovertEntropy,
}

/// Outcome of a single candidate artifact/UUID exemption + deduplication decision step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExemptDedupStepOutcome {
    pub decision: ExemptDedupDecision,
    pub next_used_count: u64,
    pub next_used_bytes: u64,
    pub next_locked: bool,
    pub charged_covert_bytes: u64,
}

/// Direct production helper: evaluates whether a candidate artifact or UUID/ULID token is
/// denied due to persistent lock, exempted via bounded LRU hit (0 quota), exempted as a novel
/// token within quota, or charged as covert entropy (potentially tripping `persistent_locked`).
#[allow(clippy::too_many_arguments)]
pub fn exempt_dedup_quota_step(
    prev_locked: bool,
    context_verified: bool,
    lru_hit: bool,
    token_bytes: u64,
    used_count: u64,
    used_bytes: u64,
    max_count: u64,
    max_bytes: u64,
    prev_covert_bytes: u64,
    max_covert_bytes: u64,
) -> ExemptDedupStepOutcome {
    if prev_locked {
        return ExemptDedupStepOutcome {
            decision: ExemptDedupDecision::DeniedLocked,
            next_used_count: used_count,
            next_used_bytes: used_bytes,
            next_locked: true,
            charged_covert_bytes: 0,
        };
    }
    if context_verified {
        if lru_hit {
            return ExemptDedupStepOutcome {
                decision: ExemptDedupDecision::ExemptHitZeroQuota,
                next_used_count: used_count,
                next_used_bytes: used_bytes,
                next_locked: false,
                charged_covert_bytes: 0,
            };
        }
        let cand_count = used_count.saturating_add(1);
        let cand_bytes = used_bytes.saturating_add(token_bytes);
        if cand_count <= max_count && cand_bytes <= max_bytes {
            return ExemptDedupStepOutcome {
                decision: ExemptDedupDecision::ExemptNovelCharged,
                next_used_count: cand_count,
                next_used_bytes: cand_bytes,
                next_locked: false,
                charged_covert_bytes: 0,
            };
        }
    }
    let next_covert = prev_covert_bytes.saturating_add(token_bytes);
    let next_locked = token_bytes > 0 && next_covert > max_covert_bytes;
    ExemptDedupStepOutcome {
        decision: ExemptDedupDecision::ChargeCovertEntropy,
        next_used_count: used_count,
        next_used_bytes: used_bytes,
        next_locked,
        charged_covert_bytes: token_bytes,
    }
}

/// Maximum allowed TTL (`expires_at_unix - issued_at_unix`) for a signed unlock grant (15 minutes).
pub const MAX_UNLOCK_GRANT_TTL_SECS: u64 = 900;
/// Maximum allowed future clock skew (`issued_at_unix - now_unix`) for a signed unlock grant.
pub const MAX_UNLOCK_CLOCK_SKEW_SECS: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockAuthError {
    InvalidSignature,
    InvalidGrantFormat,
    InvalidTtl,
    NotYetValid,
    Expired,
    TargetMismatch,
    WalHeadMismatch,
    WalSeqMismatch,
    ReplayRejected,
    NotCurrentlyLocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlockAuthInput {
    pub sig_valid: bool,
    pub format_valid: bool,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub now_unix: u64,
    pub target_matches: bool,
    pub head_hash_matches: bool,
    pub wal_seq_matches: bool,
    pub grant_already_used: bool,
    pub currently_locked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlockAuthOutcome {
    pub authorized: bool,
    pub next_locked: bool,
    pub error: Option<UnlockAuthError>,
}

/// Direct production helper: fail-closed authorization gate for audited
/// `veil-proxy unlock-destination` operations (Lv 71).
///
/// Transitions `locked -> unlocked` (`next_locked = false`) ONLY when signature validity,
/// grant format, TTL (`1..=900s`), validity window, target binding, WAL head hash & sequence
/// binding, single-use anti-replay, and current lock status ALL hold simultaneously.
pub fn authorize_unlock_destination(input: UnlockAuthInput) -> UnlockAuthOutcome {
    let deny = |err: UnlockAuthError| UnlockAuthOutcome {
        authorized: false,
        next_locked: input.currently_locked,
        error: Some(err),
    };
    if !input.sig_valid {
        return deny(UnlockAuthError::InvalidSignature);
    }
    if !input.format_valid {
        return deny(UnlockAuthError::InvalidGrantFormat);
    }
    if input.expires_at_unix <= input.issued_at_unix {
        return deny(UnlockAuthError::InvalidTtl);
    }
    let ttl = input.expires_at_unix - input.issued_at_unix;
    if ttl == 0 || ttl > MAX_UNLOCK_GRANT_TTL_SECS {
        return deny(UnlockAuthError::InvalidTtl);
    }
    if input.now_unix.saturating_add(MAX_UNLOCK_CLOCK_SKEW_SECS) < input.issued_at_unix {
        return deny(UnlockAuthError::NotYetValid);
    }
    if input.now_unix >= input.expires_at_unix {
        return deny(UnlockAuthError::Expired);
    }
    if !input.target_matches {
        return deny(UnlockAuthError::TargetMismatch);
    }
    if !input.head_hash_matches {
        return deny(UnlockAuthError::WalHeadMismatch);
    }
    if !input.wal_seq_matches {
        return deny(UnlockAuthError::WalSeqMismatch);
    }
    if input.grant_already_used {
        return deny(UnlockAuthError::ReplayRejected);
    }
    if !input.currently_locked {
        return deny(UnlockAuthError::NotCurrentlyLocked);
    }
    UnlockAuthOutcome {
        authorized: true,
        next_locked: false,
        error: None,
    }
}

// === Lv 81 Multi-Day Clock Guard, WAL Byte-Threshold Compaction, and Upstream Pool Core ===

/// Default tolerated backward NTP jitter in milliseconds (5 seconds).
pub const DEFAULT_MAX_CLOCK_BACKWARD_JITTER_MS: u64 = 5_000;
/// Default wall-vs-monotonic forward divergence threshold classifying legitimate sleep/wake (30s).
pub const DEFAULT_SLEEP_WAKE_THRESHOLD_MS: u64 = 30_000;

/// Default WAL byte-size auto-compaction trigger (16 MiB).
pub const DEFAULT_WAL_COMPACT_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum configurable WAL byte-size auto-compaction threshold (64 KiB).
pub const MIN_WAL_COMPACT_BYTES: u64 = 64 * 1024;
/// Maximum configurable WAL byte-size auto-compaction threshold (32 MiB).
pub const MAX_WAL_COMPACT_BYTES: u64 = 32 * 1024 * 1024;
/// Default WAL byte-size high-watermark warning threshold (48 MiB).
pub const DEFAULT_WAL_WARN_BYTES: u64 = 48 * 1024 * 1024;
/// Minimum configurable WAL byte-size warning threshold (128 KiB).
pub const MIN_WAL_WARN_BYTES: u64 = 128 * 1024;
/// Maximum configurable WAL byte-size warning threshold (56 MiB).
pub const MAX_WAL_WARN_BYTES: u64 = 56 * 1024 * 1024;

/// Classification of a wall-clock vs monotonic-clock observation step (Lv 81).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockStepKind {
    Normal,
    SleepWakeForward,
    MinorNtpJitter,
    ClockRollbackAttack,
}

/// Pure decision outcome for `evaluate_clock_step` (Lv 81).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockStepOutcome {
    pub kind: ClockStepKind,
    pub effective_wall_ms: u64,
    pub next_high_water_wall_ms: u64,
    pub evict_upstream_pool: bool,
    pub reject_fail_closed: bool,
}

/// Direct production helper: distinguishes legitimate forward sleep-wake jumps and minor NTP
/// backward jitter from adversarial wall-clock rollback attacks (Lv 81).
///
/// Guarantees:
/// - `effective_wall_ms >= prev_wall_ms.max(high_water_wall_ms)` ALWAYS (rollback or minor NTP
///   jitter can never lower the effective clock or extend burst/grant TTLs).
/// - Backward jumps exceeding `max_backward_jitter_ms` trigger `ClockRollbackAttack` with
///   `reject_fail_closed = true` and `evict_upstream_pool = true`.
/// - Legitimate forward sleep-wake jumps (`wall_delta > mono_delta + sleep_wake_threshold_ms`)
///   trigger `SleepWakeForward` with `evict_upstream_pool = true` and `reject_fail_closed = false`.
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_clock_step(
    prev_wall_ms: u64,
    prev_mono_ms: u64,
    high_water_wall_ms: u64,
    now_wall_ms: u64,
    now_mono_ms: u64,
    max_backward_jitter_ms: u64,
    sleep_wake_threshold_ms: u64,
) -> ClockStepOutcome {
    let baseline_wall = if prev_wall_ms >= high_water_wall_ms {
        prev_wall_ms
    } else {
        high_water_wall_ms
    };
    if now_wall_ms < baseline_wall {
        let backward_ms = baseline_wall - now_wall_ms;
        if backward_ms > max_backward_jitter_ms {
            ClockStepOutcome {
                kind: ClockStepKind::ClockRollbackAttack,
                effective_wall_ms: baseline_wall,
                next_high_water_wall_ms: baseline_wall,
                evict_upstream_pool: true,
                reject_fail_closed: true,
            }
        } else {
            ClockStepOutcome {
                kind: ClockStepKind::MinorNtpJitter,
                effective_wall_ms: baseline_wall,
                next_high_water_wall_ms: baseline_wall,
                evict_upstream_pool: false,
                reject_fail_closed: false,
            }
        }
    } else {
        let wall_delta = now_wall_ms.saturating_sub(prev_wall_ms);
        let mono_delta = now_mono_ms.saturating_sub(prev_mono_ms);
        if wall_delta > mono_delta.saturating_add(sleep_wake_threshold_ms) {
            ClockStepOutcome {
                kind: ClockStepKind::SleepWakeForward,
                effective_wall_ms: now_wall_ms,
                next_high_water_wall_ms: now_wall_ms,
                evict_upstream_pool: true,
                reject_fail_closed: false,
            }
        } else {
            ClockStepOutcome {
                kind: ClockStepKind::Normal,
                effective_wall_ms: now_wall_ms,
                next_high_water_wall_ms: now_wall_ms,
                evict_upstream_pool: false,
                reject_fail_closed: false,
            }
        }
    }
}

/// Direct production helper: clock-guarded unlock authorization wrapper over
/// `authorize_unlock_destination` (Lv 81).
///
/// Fails closed with `Err("unlock_clock_rollback_detected")` if `now_unix` rolled back beyond
/// `max_backward_jitter_secs` relative to `wal_high_water_unix`. Otherwise evaluates the unlock
/// grant at `effective_now_unix = now_unix.max(wal_high_water_unix)` so wall-clock rollback can
/// never extend or resurrect an expired grant.
pub fn authorize_unlock_destination_with_clock_guard(
    input: UnlockAuthInput,
    wal_high_water_unix: u64,
    max_backward_jitter_secs: u64,
) -> Result<UnlockAuthOutcome, &'static str> {
    if input.now_unix.saturating_add(max_backward_jitter_secs) < wal_high_water_unix {
        return Err("unlock_clock_rollback_detected");
    }
    let effective_now_unix = if input.now_unix >= wal_high_water_unix {
        input.now_unix
    } else {
        wal_high_water_unix
    };
    Ok(authorize_unlock_destination(UnlockAuthInput {
        now_unix: effective_now_unix,
        ..input
    }))
}

/// Byte-threshold and entry-threshold WAL compaction & warning verdict (Lv 81).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalSizeDecision {
    pub should_compact: bool,
    pub warn_high_watermark: bool,
    pub hard_limit_exceeded: bool,
}

/// Direct production helper: evaluates WAL auto-compaction and size warning thresholds (Lv 81).
pub const fn evaluate_wal_compaction_and_warning(
    entries_since_compact: usize,
    max_entries: usize,
    current_bytes: u64,
    compact_bytes_threshold: u64,
    warn_bytes_threshold: u64,
    hard_max_bytes: u64,
) -> WalSizeDecision {
    let hard_limit_exceeded = current_bytes > hard_max_bytes;
    let should_compact = hard_limit_exceeded
        || (max_entries > 0 && entries_since_compact >= max_entries)
        || (compact_bytes_threshold > 0 && current_bytes >= compact_bytes_threshold);
    let warn_high_watermark =
        hard_limit_exceeded || (warn_bytes_threshold > 0 && current_bytes >= warn_bytes_threshold);
    WalSizeDecision {
        should_compact,
        warn_high_watermark,
        hard_limit_exceeded,
    }
}

/// Direct production helper: returns `true` iff a pooled upstream connection is fresh enough
/// to reuse (`!sleep_wake_evict && conn_age_ms < max_age_ms && conn_idle_ms < max_idle_ms`).
pub const fn evaluate_upstream_pool_conn(
    conn_age_ms: u64,
    conn_idle_ms: u64,
    max_age_ms: u64,
    max_idle_ms: u64,
    sleep_wake_evict: bool,
) -> bool {
    !sleep_wake_evict && conn_age_ms < max_age_ms && conn_idle_ms < max_idle_ms
}

/// Direct production helper: returns `true` iff a transient upstream error may be retried.
/// Strictly `false` once the request was committed to the wire (`!before_request_committed`)
/// or when `attempt >= min(max_retries, hard_max_retries)`.
pub const fn should_retry_upstream_transient(
    attempt: u8,
    max_retries: u8,
    before_request_committed: bool,
    hard_max_retries: u8,
) -> bool {
    if !before_request_committed {
        return false;
    }
    let effective_cap = if max_retries < hard_max_retries {
        max_retries
    } else {
        hard_max_retries
    };
    attempt < effective_cap
}

#[cfg(any(kani, test))]
fn assert_slab_lru_invariants<K: Copy + Eq + Default>(
    state: &SlabLruState,
    slots: &[LruSlabSlot<K>; 4],
) {
    assert!(slab_lru_len_bounded(state));
    assert!(state.len <= 4);

    let mut walked = [K::default(); 4];
    let mut seen_idx = [false; 4];
    let mut count = 0usize;
    let mut cursor = state.head;
    let mut prev_idx: Option<usize> = None;
    while let Some(idx) = cursor {
        assert!(idx < state.len);
        assert!(idx < 4);
        assert!(count < 4);
        assert!(!seen_idx[idx]);
        assert!(slots[idx].occupied);
        assert!(slots[idx].prev == prev_idx);
        assert!(slots[idx].next != Some(idx));
        seen_idx[idx] = true;
        walked[count] = slots[idx].key;
        prev_idx = Some(idx);
        cursor = slots[idx].next;
        count += 1;
    }
    assert!(count == state.len);
    assert!(prev_idx == state.tail);

    let mut s = 0usize;
    while s < 4 {
        if s < state.len {
            assert!(seen_idx[s]);
            assert!(slots[s].occupied);
        } else {
            assert!(!seen_idx[s]);
            assert!(!slots[s].occupied);
            assert!(slots[s].prev.is_none());
            assert!(slots[s].next.is_none());
        }
        s += 1;
    }

    let mut i = 0usize;
    while i < count {
        let mut j = i + 1;
        while j < count {
            assert!(walked[i] != walked[j]);
            j += 1;
        }
        i += 1;
    }
}

#[cfg(kani)]
mod direct_prod_kani_proofs {
    use super::*;

    #[inline(always)]
    fn assert_imds_host_blocked_all_schemes(imds_host: &str, allow_http_loopback: bool) {
        assert!(is_imds_or_metadata_host(imds_host));
        assert!(
            validate_upstream_url_parts("https", imds_host, imds_host, allow_http_loopback)
                .is_err()
        );
        assert!(
            validate_upstream_url_parts("http", imds_host, imds_host, allow_http_loopback).is_err()
        );
        assert!(
            validate_upstream_url_parts("ftp", imds_host, imds_host, allow_http_loopback).is_err()
        );
    }

    /// Direct Production Proof 14: `validate_upstream_url_parts` and `is_imds_or_metadata_host`
    /// ALWAYS reject cloud IMDS/metadata endpoints (AWS/GCP/Azure/Alibaba IPv4 `169.254.169.254`,
    /// `100.100.100.200`, IPv6 `[fd00:ec2::254]`, IPv4-mapped IPv6 `[::ffff:169.254.169.254]`,
    /// hex/octal/decimal encodings `0xa9fea9fe`, and metadata DNS names `metadata.google.internal`,
    /// `metadata.goog`, `metadata.azure.internal`) plus userinfo `@`, regardless of scheme or
    /// `allow_insecure_http_loopback`.
    /// Note: Each concrete host/scheme literal is dispatched without merging `&str` fat pointers
    /// into a symbolic selector so CBMC constant-folds byte loops without unwinding blowup.
    #[kani::proof]
    #[kani::unwind(32)]
    fn proof_prod_upstream_url_blocks_imds_and_userinfo() {
        let allow_http_loopback: bool = kani::any();
        assert_imds_host_blocked_all_schemes("169.254.169.254", allow_http_loopback);
        assert_imds_host_blocked_all_schemes("100.100.100.200", allow_http_loopback);
        assert_imds_host_blocked_all_schemes("[fd00:ec2::254]", allow_http_loopback);
        assert_imds_host_blocked_all_schemes("[::ffff:169.254.169.254]", allow_http_loopback);
        assert_imds_host_blocked_all_schemes("0xa9fea9fe", allow_http_loopback);
        assert_imds_host_blocked_all_schemes("metadata.google.internal", allow_http_loopback);
        assert_imds_host_blocked_all_schemes("metadata.goog", allow_http_loopback);
        assert_imds_host_blocked_all_schemes("metadata.azure.internal", allow_http_loopback);

        assert!(!is_imds_or_metadata_host("api.openai.com"));
        assert!(validate_upstream_url_parts(
            "https",
            "evil@127.0.0.1",
            "127.0.0.1",
            allow_http_loopback
        )
        .is_err());
        assert!(validate_upstream_url_parts(
            "http",
            "evil@127.0.0.1",
            "127.0.0.1",
            allow_http_loopback
        )
        .is_err());
        assert!(validate_upstream_url_parts(
            "ftp",
            "evil@127.0.0.1",
            "127.0.0.1",
            allow_http_loopback
        )
        .is_err());
        assert!(
            validate_upstream_url_parts("ftp", "127.0.0.1", "127.0.0.1", allow_http_loopback)
                .is_err()
        );
    }

    /// Direct Production Proof 15: `check_json_nesting_depth` never panics on arbitrary byte
    /// sequences and strictly rejects `max_depth + 1` nested containers when `max_depth <= 4`.
    #[kani::proof]
    fn proof_prod_json_nesting_depth_bounded() {
        let input: [u8; 6] = kani::any();
        let max_depth: usize = kani::any();
        kani::assume(max_depth <= 4);
        let _ = check_json_nesting_depth(&input, max_depth);

        // Construct concrete depth-5 payload `[[[[[` -> must always fail for max_depth <= 4.
        let deep = [b'[', b'[', b'[', b'[', b'[', b']'];
        assert!(!check_json_nesting_depth(&deep, max_depth));
    }

    /// Direct Production Proof 16: `wal_classify_corrupt_line` permits torn-tail recovery ONLY
    /// on a non-`\n`-terminated final non-blank line with `intact_seq > 0` and
    /// `!is_sole_compaction_snapshot`; mid-file corruption, `\n`-terminated corrupt tails,
    /// `intact_seq == 0`, and sole compaction snapshot corruption ALWAYS return `FailClosed`.
    #[kani::proof]
    fn proof_prod_wal_classify_corrupt_line_torn_tail_and_fail_closed() {
        let is_last_non_blank: bool = kani::any();
        let has_newline: bool = kani::any();
        let intact_seq: u64 = kani::any();
        let is_sole_compaction_snapshot: bool = kani::any();

        let verdict = wal_classify_corrupt_line(
            is_last_non_blank,
            has_newline,
            intact_seq,
            is_sole_compaction_snapshot,
        );

        if !is_last_non_blank {
            assert!(verdict == WalCorruptLineDisposition::FailClosed);
        }
        if has_newline {
            assert!(verdict == WalCorruptLineDisposition::FailClosed);
        }
        if intact_seq == 0 {
            assert!(verdict == WalCorruptLineDisposition::FailClosed);
        }
        if is_sole_compaction_snapshot {
            assert!(verdict == WalCorruptLineDisposition::FailClosed);
        }

        let eligible =
            !has_newline && is_last_non_blank && intact_seq > 0 && !is_sole_compaction_snapshot;
        assert!((verdict == WalCorruptLineDisposition::RecoverTornTail) == eligible);
    }

    /// Direct Production Proof 17: `wal_step_persistent_lock` is strictly monotonic
    /// (`prev_locked == true` never unlocks) and trips `next_locked = true` with a non-`None`
    /// violation whenever any active persistent entropy/chunk quota is exceeded.
    #[kani::proof]
    fn proof_prod_wal_persistent_lock_step_monotonic_and_sound() {
        let prev_locked: bool = kani::any();
        let he_bytes: u64 = kani::any();
        let next_p_bytes: u64 = kani::any();
        let max_p_bytes: u64 = kani::any();
        let he_bits: u64 = kani::any();
        let next_p_bits: u64 = kani::any();
        let max_p_bits: u64 = kani::any();
        let chunks: u64 = kani::any();
        let next_p_chunks: u64 = kani::any();
        let max_p_chunks: u64 = kani::any();

        let out = wal_step_persistent_lock(
            prev_locked,
            he_bytes,
            next_p_bytes,
            max_p_bytes,
            he_bits,
            next_p_bits,
            max_p_bits,
            chunks,
            next_p_chunks,
            max_p_chunks,
        );

        if prev_locked {
            assert!(out.next_locked);
            assert!(out.violation == WalPersistentViolation::AlreadyLocked);
        }

        let quota_exceeded = (he_bytes > 0 && next_p_bytes > max_p_bytes)
            || (he_bits > 0 && next_p_bits > max_p_bits)
            || (chunks > 0 && next_p_chunks > max_p_chunks);
        if quota_exceeded {
            assert!(out.next_locked);
            assert!(out.violation != WalPersistentViolation::None);
        }

        assert!(out.next_locked == (prev_locked || quota_exceeded));
        assert!((out.violation == WalPersistentViolation::None) == !out.next_locked);
    }

    /// Direct Production Proof 18: `persistent_locked` is strictly irreversible across arbitrary
    /// multi-step sequences of live egress updates, WAL replay, compaction snapshot restoration
    /// (even under arbitrary policy threshold changes), and torn-tail recovery.
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_prod_wal_persistent_lock_irreversible_across_lifecycle() {
        let max_bytes: u64 = kani::any();
        let max_bits: u64 = kani::any();
        let max_chunks: u64 = kani::any();

        let mut locked: bool = kani::any();
        let mut p_bytes: u64 = kani::any();
        let mut p_bits: u64 = kani::any();
        let mut p_chunks: u64 = kani::any();
        let mut seq: u64 = kani::any();
        kani::assume(seq > 0 && seq < u64::MAX - 8);

        let mut step: usize = 0;
        while step < 4 {
            let was_locked = locked;
            let op_kind: u8 = kani::any();
            match op_kind & 0b11 {
                0 | 2 => {
                    // Live RecordEgress (0) or WAL Replay of RecordEgress (2)
                    let d_bytes: u64 = kani::any();
                    let d_bits: u64 = kani::any();
                    let d_chunks: u64 = kani::any();
                    let next_s = wal_next_seq(seq);
                    assert!(next_s.is_some());
                    if let Some(s) = next_s {
                        assert!(s > seq);
                        seq = s;
                    }
                    p_bytes = p_bytes.saturating_add(d_bytes);
                    p_bits = p_bits.saturating_add(d_bits);
                    p_chunks = p_chunks.saturating_add(d_chunks);
                    let out = wal_step_persistent_lock(
                        locked, d_bytes, p_bytes, max_bytes, d_bits, p_bits, max_bits, d_chunks,
                        p_chunks, max_chunks,
                    );
                    locked = out.next_locked;
                }
                1 => {
                    // CompactionSnapshot + reload (even with arbitrarily relaxed policy caps)
                    let alt_max_bytes: u64 = kani::any();
                    let alt_max_bits: u64 = kani::any();
                    let alt_max_chunks: u64 = kani::any();
                    let next_s = wal_next_seq(seq);
                    assert!(next_s.is_some());
                    if let Some(s) = next_s {
                        seq = s;
                    }
                    let out = wal_step_persistent_lock(
                        locked,
                        p_bytes,
                        p_bytes,
                        alt_max_bytes,
                        p_bits,
                        p_bits,
                        alt_max_bits,
                        p_chunks,
                        p_chunks,
                        alt_max_chunks,
                    );
                    locked = out.next_locked;
                }
                _ => {
                    // Torn-tail crash classification after committed `seq`
                    let is_last: bool = kani::any();
                    let has_nl: bool = kani::any();
                    let is_sole: bool = kani::any();
                    let disp = wal_classify_corrupt_line(is_last, has_nl, seq, is_sole);
                    if disp == WalCorruptLineDisposition::RecoverTornTail {
                        assert!(!has_nl && is_last && seq > 0 && !is_sole);
                    }
                }
            }
            if was_locked {
                assert!(locked);
            }
            step += 1;
        }
    }

    /// Direct Production Proof 19: `wal_next_seq` strictly rejects `u64::MAX` overflow fail-closed
    /// (preventing sequence wraparound to 0), and `wal_wal_size_allowed` enforces the exact
    /// 64 MiB (`MAX_WAL_BYTES`) upper bound.
    #[kani::proof]
    fn proof_prod_wal_seq_saturation_and_max_size_bound() {
        let seq: u64 = kani::any();
        let bytes: u64 = kani::any();

        assert!(wal_next_seq(u64::MAX).is_none());
        match wal_next_seq(seq) {
            Some(next) => {
                assert!(seq < u64::MAX);
                assert!(next > seq);
                assert!(next == seq + 1);
            }
            None => {
                assert!(seq == u64::MAX);
            }
        }

        assert!(MAX_WAL_BYTES == 64 * 1024 * 1024);
        assert!(wal_wal_size_allowed(0));
        assert!(wal_wal_size_allowed(MAX_WAL_BYTES));
        assert!(!wal_wal_size_allowed(MAX_WAL_BYTES + 1));
        assert!(!wal_wal_size_allowed(u64::MAX));
        assert!(wal_wal_size_allowed(bytes) == (bytes <= MAX_WAL_BYTES));
    }

    /// Direct Production Proof 20: The exact production doubly-linked slab LRU core
    /// (`SlabLruState`, `slab_lru_len_bounded`, `slab_lru_touch_front`, `slab_lru_insert_at_front`,
    /// `slab_lru_head_key`, using linear `slab_lru_find_slot` as the symbolic-model equivalent of
    /// `BoundedDigestLru`'s O(1) `HashMap` index; `slab_lru_trim_to_capacity` is verified in Proof 20b)
    /// never exceeds `cap` across arbitrary insert/touch sequences (including `cap == 0`),
    /// maintains symmetric cycle-free doubly-linked pointers, preserves uniqueness, and keeps
    /// the most recently inserted/touched key at `head` whenever `cap > 0`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_prod_exempt_lru_capacity_bound() {
        let cap: usize = kani::any();
        kani::assume(cap <= 4);
        let mut state = SlabLruState::new(cap);
        let mut slots = [LruSlabSlot::empty(0u8); 4];
        assert!(state.capacity == cap);
        assert!(state.len == 0);
        assert!(slab_lru_len_bounded(&state));

        let mut step: usize = 0;
        while step < 5 {
            let k: u8 = kani::any();
            let hit = if let Some(idx) = slab_lru_find_slot(&state, &slots, &k) {
                let ok = slab_lru_touch_front(&mut state, &mut slots, idx);
                assert!(ok);
                true
            } else {
                let out = slab_lru_insert_at_front(&mut state, &mut slots, k);
                if cap == 0 {
                    assert!(matches!(out, SlabInsertOutcome::Disabled));
                } else {
                    assert!(!matches!(out, SlabInsertOutcome::Disabled));
                }
                false
            };

            assert!(slab_lru_len_bounded(&state));
            assert!(state.len <= cap);
            assert!(state.len <= 4);
            if cap == 0 {
                assert!(!hit);
                assert!(state.len == 0);
                assert!(state.head.is_none());
                assert!(state.tail.is_none());
                assert!(slab_lru_find_slot(&state, &slots, &k).is_none());
            } else {
                assert!(slab_lru_head_key(&state, &slots) == Some(k));
                assert!(slab_lru_find_slot(&state, &slots, &k).is_some());
            }
            step += 1;
        }

        // Verify exact doubly-linked list structure, contiguous active slots `0..state.len`,
        // no self-loops/duplicates, and pairwise key uniqueness along head -> tail.
        assert_slab_lru_invariants(&state, &slots);
    }

    /// Direct Production Proof 20b (`R2B-01`): `slab_lru_trim_to_capacity` (shrink with tail
    /// compaction) followed by capacity re-growth and subsequent insert/touch strictly preserves
    /// contiguous `0..state.len` occupancy, zero self-loops, valid head/tail, and key uniqueness.
    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_prod_exempt_lru_trim_grow_compaction() {
        let cap: usize = kani::any();
        kani::assume(cap <= 4);
        let mut state = SlabLruState::new(cap);
        let mut slots = [LruSlabSlot::empty(0u8); 4];

        let mut step: usize = 0;
        while step < 3 {
            let k: u8 = kani::any();
            if let Some(idx) = slab_lru_find_slot(&state, &slots, &k) {
                assert!(slab_lru_touch_front(&mut state, &mut slots, idx));
            } else {
                let _ = slab_lru_insert_at_front(&mut state, &mut slots, k);
            }
            step += 1;
        }

        let new_cap: usize = kani::any();
        kani::assume(new_cap <= 4);
        let prev_len = state.len;
        let evicted = slab_lru_trim_to_capacity(&mut state, &mut slots, new_cap, |_| {});
        assert!(state.len <= new_cap);
        assert!(state.len + evicted == prev_len);
        assert_slab_lru_invariants(&state, &slots);

        let grown_cap: usize = kani::any();
        kani::assume(grown_cap >= new_cap && grown_cap <= 4);
        let grow_evicted = slab_lru_trim_to_capacity(&mut state, &mut slots, grown_cap, |_| {});
        assert!(grow_evicted == 0);
        assert!(state.capacity == grown_cap);

        let post_k: u8 = kani::any();
        if let Some(idx) = slab_lru_find_slot(&state, &slots, &post_k) {
            assert!(slab_lru_touch_front(&mut state, &mut slots, idx));
        } else {
            let out = slab_lru_insert_at_front(&mut state, &mut slots, post_k);
            if grown_cap == 0 {
                assert!(matches!(out, SlabInsertOutcome::Disabled));
            } else {
                assert!(!matches!(out, SlabInsertOutcome::Disabled));
            }
        }
        assert!(state.len <= grown_cap);
        if grown_cap > 0 {
            assert!(slab_lru_head_key(&state, &slots) == Some(post_k));
            assert!(slab_lru_find_slot(&state, &slots, &post_k).is_some());
        }
        assert_slab_lru_invariants(&state, &slots);
    }

    /// Direct Production Proof 21: Repeated submission of an already-cached context-verified
    /// digest hits the production slab LRU core (`slab_lru_find_slot` + `slab_lru_touch_front`),
    /// consumes ZERO persistent quota, charges ZERO covert bytes, and preserves monotonicity.
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_prod_exempt_lru_hit_charges_zero_quota() {
        let cap: usize = kani::any();
        kani::assume(cap >= 1 && cap <= 4);
        let mut state = SlabLruState::new(cap);
        let mut slots = [LruSlabSlot::empty(0u32); 4];

        let key: u32 = kani::any();
        let token_bytes: u64 = kani::any();
        kani::assume(token_bytes > 0 && token_bytes <= 128);
        let max_count: u64 = kani::any();
        kani::assume(max_count >= 1 && max_count <= 4096);
        let max_bytes: u64 = kani::any();
        kani::assume(max_bytes >= token_bytes);

        let hit1 = slab_lru_find_slot(&state, &slots, &key).is_some();
        assert!(!hit1);
        let ins = slab_lru_insert_at_front(&mut state, &mut slots, key);
        assert!(matches!(ins, SlabInsertOutcome::InsertedAt { idx: 0 }));
        let step1 = exempt_dedup_quota_step(
            false,
            true,
            hit1,
            token_bytes,
            0,
            0,
            max_count,
            max_bytes,
            0,
            28,
        );
        assert!(step1.decision == ExemptDedupDecision::ExemptNovelCharged);
        assert!(step1.next_used_count == 1);
        assert!(step1.next_used_bytes == token_bytes);
        assert!(!step1.next_locked);

        let mut rep: usize = 0;
        let mut used_c = step1.next_used_count;
        let mut used_b = step1.next_used_bytes;
        while rep < 3 {
            let found = slab_lru_find_slot(&state, &slots, &key);
            assert!(found.is_some());
            if let Some(idx) = found {
                assert!(slab_lru_touch_front(&mut state, &mut slots, idx));
            }
            let st = exempt_dedup_quota_step(
                false,
                true,
                true,
                token_bytes,
                used_c,
                used_b,
                max_count,
                max_bytes,
                0,
                28,
            );
            assert!(st.decision == ExemptDedupDecision::ExemptHitZeroQuota);
            assert!(st.next_used_count == used_c);
            assert!(st.next_used_bytes == used_b);
            assert!(st.charged_covert_bytes == 0);
            assert!(!st.next_locked);
            used_c = st.next_used_count;
            used_b = st.next_used_bytes;
            rep += 1;
        }
        assert!(used_c == 1);
        assert!(used_b == token_bytes);
    }

    /// Direct Production Proof 22: Distinct tokens beyond persistent exemption quota always
    /// miss the production slab LRU core, spill into covert entropy accounting, and transition
    /// to `persistent_locked = true`.
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_prod_exempt_lru_distinct_exhaustion_locks() {
        let max_count: u64 = kani::any();
        kani::assume(max_count <= 2);
        let k0: u32 = kani::any();
        let k1: u32 = kani::any();
        let k2: u32 = kani::any();
        kani::assume(k0 != k1 && k1 != k2 && k0 != k2);
        let keys = [k0, k1, k2];

        let mut state = SlabLruState::new(4);
        let mut slots = [LruSlabSlot::empty(0u32); 4];
        let mut locked = false;
        let mut used_count = 0u64;
        let mut used_bytes = 0u64;
        let mut covert_bytes = 0u64;

        let mut idx: usize = 0;
        while idx < 3 {
            let hit = slab_lru_find_slot(&state, &slots, &keys[idx]).is_some();
            assert!(!hit);
            let out = exempt_dedup_quota_step(
                locked,
                true,
                hit,
                40,
                used_count,
                used_bytes,
                max_count,
                4096,
                covert_bytes,
                28,
            );
            if out.decision == ExemptDedupDecision::ExemptNovelCharged {
                let ins = slab_lru_insert_at_front(&mut state, &mut slots, keys[idx]);
                assert!(!matches!(ins, SlabInsertOutcome::Disabled));
            }
            used_count = out.next_used_count;
            used_bytes = out.next_used_bytes;
            covert_bytes = covert_bytes.saturating_add(out.charged_covert_bytes);
            locked = out.next_locked;
            if (idx as u64) == max_count {
                assert!(out.decision == ExemptDedupDecision::ChargeCovertEntropy);
                assert!(locked);
            }
            idx += 1;
        }
        assert!(locked);
        assert!(slab_lru_len_bounded(&state));
        assert!(state.len as u64 <= max_count);
    }

    /// Direct Production Proof 23: When `persistent_locked == true`, even an LRU hit with
    /// valid context is unconditionally rejected (`DeniedLocked`), and when `context_verified == false`,
    /// an LRU hit is never exempted.
    #[kani::proof]
    fn proof_prod_exempt_lru_locked_dest_stays_denied() {
        let context_verified: bool = kani::any();
        let lru_hit: bool = kani::any();
        let token_bytes: u64 = kani::any();
        let used_count: u64 = kani::any();
        let used_bytes: u64 = kani::any();
        let max_count: u64 = kani::any();
        let max_bytes: u64 = kani::any();
        let prev_covert: u64 = kani::any();
        let max_covert: u64 = kani::any();

        let locked_out = exempt_dedup_quota_step(
            true,
            context_verified,
            lru_hit,
            token_bytes,
            used_count,
            used_bytes,
            max_count,
            max_bytes,
            prev_covert,
            max_covert,
        );
        assert!(locked_out.decision == ExemptDedupDecision::DeniedLocked);
        assert!(locked_out.next_locked);
        assert!(locked_out.next_used_count == used_count);
        assert!(locked_out.next_used_bytes == used_bytes);

        let no_ctx_out = exempt_dedup_quota_step(
            false,
            false,
            true,
            token_bytes,
            used_count,
            used_bytes,
            max_count,
            max_bytes,
            prev_covert,
            max_covert,
        );
        assert!(no_ctx_out.decision == ExemptDedupDecision::ChargeCovertEntropy);
    }

    /// Direct Production Proof 24: `clamp_persistence_u64` always outputs `min <= out <= max`
    /// for any symbolic `u64` (including `0` and `u64::MAX`) across both symbolic ranges and
    /// all 6 `PersistenceBudgetLimits` ranges.
    #[kani::proof]
    fn proof_prod_persistence_budget_clamp_bounds() {
        let val: u64 = kani::any();
        let min: u64 = kani::any();
        let max: u64 = kani::any();
        kani::assume(min <= max);

        let (out, clamped) = clamp_persistence_u64(val, min, max);
        assert!(out >= min && out <= max);
        assert!(clamped == (val < min || val > max));
        if !clamped {
            assert!(out == val);
        }

        let (c_lru, _) = clamp_persistence_u64(
            val,
            PersistenceBudgetLimits::EXEMPT_DEDUP_LRU_CAP_MIN,
            PersistenceBudgetLimits::EXEMPT_DEDUP_LRU_CAP_MAX,
        );
        assert!(c_lru <= PersistenceBudgetLimits::EXEMPT_DEDUP_LRU_CAP_MAX);

        let (c_art, _) = clamp_persistence_u64(
            val,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MIN,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MAX,
        );
        assert!(
            c_art >= PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MIN
                && c_art <= PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MAX
        );

        let (c_art_b, _) = clamp_persistence_u64(
            val,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACT_BYTES_MIN,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACT_BYTES_MAX,
        );
        assert!(
            c_art_b >= PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACT_BYTES_MIN
                && c_art_b <= PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACT_BYTES_MAX
        );

        let (c_uuid, _) = clamp_persistence_u64(
            val,
            PersistenceBudgetLimits::MAX_EXEMPT_UUIDS_MIN,
            PersistenceBudgetLimits::MAX_EXEMPT_UUIDS_MAX,
        );
        assert!(
            c_uuid >= PersistenceBudgetLimits::MAX_EXEMPT_UUIDS_MIN
                && c_uuid <= PersistenceBudgetLimits::MAX_EXEMPT_UUIDS_MAX
        );

        let (c_uuid_b, _) = clamp_persistence_u64(
            val,
            PersistenceBudgetLimits::MAX_EXEMPT_UUID_BYTES_MIN,
            PersistenceBudgetLimits::MAX_EXEMPT_UUID_BYTES_MAX,
        );
        assert!(
            c_uuid_b >= PersistenceBudgetLimits::MAX_EXEMPT_UUID_BYTES_MIN
                && c_uuid_b <= PersistenceBudgetLimits::MAX_EXEMPT_UUID_BYTES_MAX
        );

        let (c_wal, _) = clamp_persistence_u64(
            val,
            PersistenceBudgetLimits::MAX_WAL_ENTRIES_MIN,
            PersistenceBudgetLimits::MAX_WAL_ENTRIES_MAX,
        );
        assert!(
            c_wal >= PersistenceBudgetLimits::MAX_WAL_ENTRIES_MIN
                && c_wal <= PersistenceBudgetLimits::MAX_WAL_ENTRIES_MAX
        );

        let (z_art, z_clamped) = clamp_persistence_u64(
            0,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MIN,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MAX,
        );
        assert!(z_art == PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MIN && z_clamped);
        let (m_art, m_clamped) = clamp_persistence_u64(
            u64::MAX,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MIN,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MAX,
        );
        assert!(m_art == PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MAX && m_clamped);
    }

    fn any_unlock_input() -> UnlockAuthInput {
        UnlockAuthInput {
            sig_valid: kani::any(),
            format_valid: kani::any(),
            issued_at_unix: kani::any(),
            expires_at_unix: kani::any(),
            now_unix: kani::any(),
            target_matches: kani::any(),
            head_hash_matches: kani::any(),
            wal_seq_matches: kani::any(),
            grant_already_used: kani::any(),
            currently_locked: kani::any(),
        }
    }

    /// Direct Production Proof 25: `authorize_unlock_destination` unconditionally rejects
    /// whenever `!sig_valid` and keeps `next_locked == currently_locked` (locked stays locked).
    #[kani::proof]
    fn proof_prod_unlock_rejects_invalid_signature() {
        let mut input = any_unlock_input();
        input.sig_valid = false;
        let out = authorize_unlock_destination(input);
        assert!(!out.authorized);
        assert!(out.error == Some(UnlockAuthError::InvalidSignature));
        assert!(out.next_locked == input.currently_locked);
        if input.currently_locked {
            assert!(out.next_locked);
        }
    }

    /// Direct Production Proof 26: `authorize_unlock_destination` unconditionally rejects
    /// whenever `now_unix >= expires_at_unix`, `ttl == 0`, `ttl > 900`, or
    /// `now_unix + 60 < issued_at_unix`.
    #[kani::proof]
    fn proof_prod_unlock_rejects_expired_or_ttl() {
        let input = any_unlock_input();
        let out = authorize_unlock_destination(input);
        let bad_ttl = input.expires_at_unix <= input.issued_at_unix
            || (input.expires_at_unix - input.issued_at_unix) > MAX_UNLOCK_GRANT_TTL_SECS;
        let expired = input.now_unix >= input.expires_at_unix;
        let not_yet_valid =
            input.now_unix.saturating_add(MAX_UNLOCK_CLOCK_SKEW_SECS) < input.issued_at_unix;
        if bad_ttl || expired || not_yet_valid {
            assert!(!out.authorized);
            assert!(out.next_locked == input.currently_locked);
        }
    }

    /// Direct Production Proof 27: `authorize_unlock_destination` unconditionally rejects
    /// replayed grants, WAL head hash / seq mismatches, or target mismatches, and ONLY a
    /// fully verified grant transitions `locked -> unlocked`.
    #[kani::proof]
    fn proof_prod_unlock_rejects_replay_or_mismatch() {
        let input = any_unlock_input();
        let out = authorize_unlock_destination(input);

        if input.grant_already_used
            || !input.head_hash_matches
            || !input.wal_seq_matches
            || !input.target_matches
            || !input.currently_locked
            || !input.format_valid
            || !input.sig_valid
        {
            assert!(!out.authorized);
            assert!(out.next_locked == input.currently_locked);
        }

        if out.authorized {
            assert!(input.currently_locked);
            assert!(!out.next_locked);
            assert!(out.error.is_none());
            assert!(input.sig_valid);
            assert!(input.format_valid);
            assert!(!input.grant_already_used);
            assert!(input.head_hash_matches);
            assert!(input.wal_seq_matches);
            assert!(input.target_matches);
            assert!(input.expires_at_unix > input.issued_at_unix);
            assert!(input.expires_at_unix - input.issued_at_unix <= MAX_UNLOCK_GRANT_TTL_SECS);
            assert!(input.now_unix < input.expires_at_unix);
            assert!(
                input.now_unix.saturating_add(MAX_UNLOCK_CLOCK_SKEW_SECS) >= input.issued_at_unix
            );
        }
    }

    /// Direct Production Proof 28 (Lv 81): `evaluate_clock_step` strictly enforces monotonic
    /// `effective_wall_ms` / `next_high_water_wall_ms`, rejects backward rollbacks exceeding
    /// `max_backward_jitter_ms` fail-closed with pool eviction, clamps minor NTP jitter without
    /// extending TTLs, and permits legitimate forward sleep-wake jumps with zero false lock.
    #[kani::proof]
    fn proof_prod_clock_rollback_rejected_and_sleep_wake_safe() {
        let prev_wall_ms: u64 = kani::any();
        let prev_mono_ms: u64 = kani::any();
        let high_water_wall_ms: u64 = kani::any();
        let now_wall_ms: u64 = kani::any();
        let now_mono_ms: u64 = kani::any();
        let max_backward_jitter_ms: u64 = kani::any();
        let sleep_wake_threshold_ms: u64 = kani::any();

        let out = evaluate_clock_step(
            prev_wall_ms,
            prev_mono_ms,
            high_water_wall_ms,
            now_wall_ms,
            now_mono_ms,
            max_backward_jitter_ms,
            sleep_wake_threshold_ms,
        );

        let baseline = if prev_wall_ms >= high_water_wall_ms {
            prev_wall_ms
        } else {
            high_water_wall_ms
        };
        assert!(out.effective_wall_ms >= baseline);
        assert!(out.next_high_water_wall_ms >= baseline);
        assert!(out.effective_wall_ms >= high_water_wall_ms);
        assert!(out.next_high_water_wall_ms >= high_water_wall_ms);

        if now_wall_ms < baseline {
            let backward = baseline - now_wall_ms;
            if backward > max_backward_jitter_ms {
                assert!(out.kind == ClockStepKind::ClockRollbackAttack);
                assert!(out.reject_fail_closed);
                assert!(out.evict_upstream_pool);
                assert!(out.effective_wall_ms == baseline);
                assert!(out.next_high_water_wall_ms == baseline);
            } else {
                assert!(out.kind == ClockStepKind::MinorNtpJitter);
                assert!(!out.reject_fail_closed);
                assert!(!out.evict_upstream_pool);
                assert!(out.effective_wall_ms == baseline);
                assert!(out.next_high_water_wall_ms == baseline);
            }
        } else {
            assert!(!out.reject_fail_closed);
            assert!(out.effective_wall_ms == now_wall_ms);
            assert!(out.next_high_water_wall_ms == now_wall_ms);
            let wall_delta = now_wall_ms.saturating_sub(prev_wall_ms);
            let mono_delta = now_mono_ms.saturating_sub(prev_mono_ms);
            if wall_delta > mono_delta.saturating_add(sleep_wake_threshold_ms) {
                assert!(out.kind == ClockStepKind::SleepWakeForward);
                assert!(out.evict_upstream_pool);
            } else {
                assert!(out.kind == ClockStepKind::Normal);
                assert!(!out.evict_upstream_pool);
            }
        }
    }

    /// Direct Production Proof 29 (Lv 81): `authorize_unlock_destination_with_clock_guard`
    /// rejects wall-clock rollback attacks fail-closed and guarantees a grant expired at
    /// `wal_high_water_unix` can NEVER be resurrected or extended by rolling back `now_unix`.
    #[kani::proof]
    fn proof_prod_unlock_rejects_wall_clock_rollback_replay() {
        let input = any_unlock_input();
        let wal_high_water_unix: u64 = kani::any();
        let max_backward_jitter_secs: u64 = kani::any();

        let res = authorize_unlock_destination_with_clock_guard(
            input,
            wal_high_water_unix,
            max_backward_jitter_secs,
        );

        if input.now_unix.saturating_add(max_backward_jitter_secs) < wal_high_water_unix {
            assert!(res.is_err());
        } else {
            assert!(res.is_ok());
            if let Ok(out) = res {
                // Expired at WAL high-water time => NEVER authorized regardless of now_unix rollback!
                if wal_high_water_unix >= input.expires_at_unix {
                    assert!(!out.authorized);
                    assert!(out.next_locked == input.currently_locked);
                }
                if out.authorized {
                    assert!(wal_high_water_unix < input.expires_at_unix);
                    assert!(input.now_unix < input.expires_at_unix);
                    assert!(!out.next_locked);
                    assert!(input.sig_valid && input.format_valid && !input.grant_already_used);
                }
            }
        }
    }

    /// Direct Production Proof 30 (Lv 81): `evaluate_wal_compaction_and_warning` enforces
    /// byte-threshold compaction, warning watermark, hard-limit escalation, and safe config clamping.
    #[kani::proof]
    fn proof_prod_wal_byte_compaction_and_warning_bounds() {
        let entries_since_compact: usize = kani::any();
        let max_entries: usize = kani::any();
        let current_bytes: u64 = kani::any();
        let compact_bytes_threshold: u64 = kani::any();
        let warn_bytes_threshold: u64 = kani::any();
        let hard_max_bytes: u64 = kani::any();

        let dec = evaluate_wal_compaction_and_warning(
            entries_since_compact,
            max_entries,
            current_bytes,
            compact_bytes_threshold,
            warn_bytes_threshold,
            hard_max_bytes,
        );

        assert!(dec.hard_limit_exceeded == (current_bytes > hard_max_bytes));
        if current_bytes > hard_max_bytes {
            assert!(dec.hard_limit_exceeded);
            assert!(dec.warn_high_watermark);
            assert!(dec.should_compact);
        }
        if compact_bytes_threshold > 0 && current_bytes >= compact_bytes_threshold {
            assert!(dec.should_compact);
        }
        if max_entries > 0 && entries_since_compact >= max_entries {
            assert!(dec.should_compact);
        }
        if warn_bytes_threshold > 0 && current_bytes >= warn_bytes_threshold {
            assert!(dec.warn_high_watermark);
        }

        // Verify constant hierarchy and clamp bounds across all symbolic u64 values.
        assert!(MIN_WAL_COMPACT_BYTES < DEFAULT_WAL_COMPACT_BYTES);
        assert!(DEFAULT_WAL_COMPACT_BYTES < MAX_WAL_COMPACT_BYTES);
        assert!(MAX_WAL_COMPACT_BYTES < DEFAULT_WAL_WARN_BYTES);
        assert!(DEFAULT_WAL_WARN_BYTES < MAX_WAL_WARN_BYTES);
        assert!(MAX_WAL_WARN_BYTES < MAX_WAL_BYTES);

        let (c_compact, _) =
            clamp_persistence_u64(current_bytes, MIN_WAL_COMPACT_BYTES, MAX_WAL_COMPACT_BYTES);
        assert!(c_compact >= MIN_WAL_COMPACT_BYTES && c_compact <= MAX_WAL_COMPACT_BYTES);

        let (c_warn, _) =
            clamp_persistence_u64(current_bytes, MIN_WAL_WARN_BYTES, MAX_WAL_WARN_BYTES);
        assert!(c_warn >= MIN_WAL_WARN_BYTES && c_warn <= MAX_WAL_WARN_BYTES);
    }

    /// Direct Production Proof 31 (Lv 81): `evaluate_upstream_pool_conn` evicts stale or
    /// sleep-wake sockets unconditionally, and `should_retry_upstream_transient` strictly bounds
    /// retries to `min(max_retries, hard_max_retries)` and never retries after request commit.
    #[kani::proof]
    fn proof_prod_upstream_pool_eviction_and_retry_bounded() {
        let conn_age_ms: u64 = kani::any();
        let conn_idle_ms: u64 = kani::any();
        let max_age_ms: u64 = kani::any();
        let max_idle_ms: u64 = kani::any();
        let sleep_wake_evict: bool = kani::any();

        let reusable = evaluate_upstream_pool_conn(
            conn_age_ms,
            conn_idle_ms,
            max_age_ms,
            max_idle_ms,
            sleep_wake_evict,
        );
        if sleep_wake_evict || conn_age_ms >= max_age_ms || conn_idle_ms >= max_idle_ms {
            assert!(!reusable);
        }
        if reusable {
            assert!(!sleep_wake_evict);
            assert!(conn_age_ms < max_age_ms);
            assert!(conn_idle_ms < max_idle_ms);
        }

        let attempt: u8 = kani::any();
        let max_retries: u8 = kani::any();
        let before_request_committed: bool = kani::any();
        let hard_max_retries: u8 = kani::any();

        let retry = should_retry_upstream_transient(
            attempt,
            max_retries,
            before_request_committed,
            hard_max_retries,
        );
        if !before_request_committed || attempt >= max_retries || attempt >= hard_max_retries {
            assert!(!retry);
        }
        if retry {
            assert!(before_request_committed);
            assert!(attempt < max_retries);
            assert!(attempt < hard_max_retries);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_bft_4node_quorum_intersection_holds() {
        for q1 in 0u8..16 {
            if q1.count_ones() < 3 {
                continue;
            }
            for q2 in 0u8..16 {
                if q2.count_ones() < 3 {
                    continue;
                }
                for byz in 0u8..16 {
                    if byz.count_ones() > 1 {
                        continue;
                    }
                    assert!(bft_4node_quorums_have_honest_overlap(q1, q2, byz));
                }
            }
        }
    }

    #[test]
    fn lv12_formal_models_unit_checks() {
        assert!(formal_os_policy_rotation_allowed(
            1, true, 0b101, 2, true, true, true, 0b111, 2000, 1000
        ));
        assert!(!formal_os_policy_rotation_allowed(
            1, true, 0b101, 2, true, true, false, 0b111, 2000, 1000
        ));
        assert!(!formal_os_policy_rotation_allowed(
            1, true, 0b101, 2, true, true, true, 0b001, 2000, 1000
        ));

        let st = FormalAegisState::initial()
            .ingest_notify(1, 0)
            .ingest_notify(4, 0)
            .ingest_heartbeat();
        assert!(st.gaps_latched && !st.observing);
        assert!(!formal_aegis_pf_dispatched(true, true, true));
        assert!(formal_aegis_pf_dispatched(false, true, true));

        assert!(formal_release_artifact_admit(
            true, true, true, true, true, true, 3
        ));
        assert!(!formal_release_artifact_admit(
            false, true, true, true, true, true, 4
        ));
        assert!(!formal_release_artifact_admit(
            true, true, true, true, true, true, 2
        ));

        let (conv_benign, leaked_honey) =
            formal_deception_canary_trigger(false, true, true, true, true, true, true, false, 999);
        assert!(!conv_benign);
        assert_eq!(leaked_honey, 0);
        let (conv_hit, leaked_hit) =
            formal_deception_canary_trigger(true, true, true, true, true, true, true, false, 999);
        assert!(conv_hit);
        assert_eq!(leaked_hit, 0);
        let (stall, tag) = formal_deception_bounded_response(99_999, 500, FORMAL_REAL_SECRET_TAG);
        assert_eq!(stall, 500);
        assert_ne!(tag, FORMAL_REAL_SECRET_TAG);

        // Direct production-code unit checks
        assert!(is_imds_or_metadata_host("169.254.169.254"));
        assert!(is_imds_or_metadata_host("100.100.100.200"));
        assert!(is_imds_or_metadata_host("[fd00:ec2::254]"));
        assert!(is_imds_or_metadata_host("metadata.google.internal"));
        assert!(is_imds_or_metadata_host("metadata.goog"));
        assert!(is_imds_or_metadata_host("metadata.azure.internal"));
        assert!(!is_imds_or_metadata_host("api.openai.com"));
        assert!(
            validate_upstream_url_parts("https", "100.100.100.200", "100.100.100.200", false)
                .is_err()
        );
        assert!(
            validate_upstream_url_parts("https", "metadata.goog", "metadata.goog", false).is_err()
        );
        assert!(validate_upstream_url_parts(
            "https",
            "metadata.azure.internal",
            "metadata.azure.internal",
            false
        )
        .is_err());
        assert!(
            validate_upstream_url_parts("https", "169.254.169.254", "169.254.169.254", false)
                .is_err()
        );
        assert!(
            validate_upstream_url_parts("https", "user@example.com", "example.com", false).is_err()
        );
        assert!(
            validate_upstream_url_parts("https", "api.example.com", "api.example.com", false)
                .is_ok()
        );
        assert!(validate_upstream_url_parts("http", "127.0.0.1:8080", "127.0.0.1", true).is_ok());
        assert!(check_json_nesting_depth(b"{\"a\":[1,2]}", 2));
        assert!(!check_json_nesting_depth(b"[[[1]]]", 2));
        assert!(check_json_nesting_depth(b"\"[[[[[[[[\"", 1));

        // Direct production WAL recovery & persistent-lock checks
        assert_eq!(
            wal_classify_corrupt_line(true, false, 1, false),
            WalCorruptLineDisposition::RecoverTornTail
        );
        assert_eq!(
            wal_classify_corrupt_line(true, true, 2, false),
            WalCorruptLineDisposition::FailClosed
        );
        assert_eq!(
            wal_classify_corrupt_line(false, false, 2, false),
            WalCorruptLineDisposition::FailClosed
        );
        assert_eq!(
            wal_classify_corrupt_line(true, false, 0, false),
            WalCorruptLineDisposition::FailClosed
        );
        assert_eq!(
            wal_classify_corrupt_line(true, false, 1, true),
            WalCorruptLineDisposition::FailClosed
        );
        assert_eq!(wal_next_seq(0), Some(1));
        assert_eq!(wal_next_seq(u64::MAX - 1), Some(u64::MAX));
        assert_eq!(wal_next_seq(u64::MAX), None);
        assert!(wal_wal_size_allowed(MAX_WAL_BYTES));
        assert!(!wal_wal_size_allowed(MAX_WAL_BYTES + 1));

        let locked_step = wal_step_persistent_lock(false, 16, 36, 28, 50, 110, 100, 1, 2, 5);
        assert!(locked_step.next_locked);
        assert_eq!(
            locked_step.violation,
            WalPersistentViolation::EntropyBytesExceeded
        );
        let stay_locked =
            wal_step_persistent_lock(true, 0, 0, u64::MAX, 0, 0, u64::MAX, 0, 0, u64::MAX);
        assert!(stay_locked.next_locked);
        assert_eq!(stay_locked.violation, WalPersistentViolation::AlreadyLocked);
    }

    #[test]
    fn lv71_formal_lru_clamp_and_unlock_unit_checks() {
        // 1. Production slab LRU core capacity, hit/miss, eviction, trim, and cap == 0
        let mut disabled = SlabLruState::new(0);
        let mut disabled_slots = [LruSlabSlot::empty(0u32); 4];
        assert_eq!(
            slab_lru_insert_at_front(&mut disabled, &mut disabled_slots, 1),
            SlabInsertOutcome::Disabled
        );
        assert_eq!(disabled.len, 0);
        assert!(slab_lru_find_slot(&disabled, &disabled_slots, &1).is_none());

        let mut state = SlabLruState::new(3);
        let mut slots = [LruSlabSlot::empty(0u32); 4];
        assert_eq!(
            slab_lru_insert_at_front(&mut state, &mut slots, 10),
            SlabInsertOutcome::InsertedAt { idx: 0 }
        );
        assert_eq!(
            slab_lru_insert_at_front(&mut state, &mut slots, 20),
            SlabInsertOutcome::InsertedAt { idx: 1 }
        );
        assert_eq!(
            slab_lru_insert_at_front(&mut state, &mut slots, 30),
            SlabInsertOutcome::InsertedAt { idx: 2 }
        );
        assert_eq!(state.len, 3);
        assert!(slab_lru_len_bounded(&state));
        // Touch 10 -> moves 10 to MRU, so 20 becomes LRU
        let idx10 = slab_lru_find_slot(&state, &slots, &10).unwrap();
        assert!(slab_lru_touch_front(&mut state, &mut slots, idx10));
        assert_eq!(slab_lru_head_key(&state, &slots), Some(10));
        // Insert 40 -> evicts 20
        assert_eq!(
            slab_lru_insert_at_front(&mut state, &mut slots, 40),
            SlabInsertOutcome::EvictedTailAndInserted {
                idx: 1,
                evicted_key: 20,
            }
        );
        assert_eq!(state.len, 3);
        let mut mru = Vec::new();
        slab_lru_walk_mru(&state, &slots, |k| mru.push(k));
        assert_eq!(mru, vec![40, 10, 30]);
        // Trim capacity to 2 -> evicts 30
        let mut trimmed_keys = Vec::new();
        let evicted_cnt = slab_lru_trim_to_capacity(&mut state, &mut slots, 2, |k| {
            trimmed_keys.push(k);
        });
        assert_eq!(evicted_cnt, 1);
        assert_eq!(trimmed_keys, vec![30]);
        assert_eq!(state.len, 2);
        assert_slab_lru_invariants(&state, &slots);

        // R2B-01: insert -> shrink (evicting tail_idx != last_idx) -> grow -> insert again
        // must compact the vacated slot cleanly with zero self-loops and exact MRU order.
        let mut sg_state = SlabLruState::new(3);
        let mut sg_slots = [LruSlabSlot::empty(0u32); 4];
        assert_eq!(
            slab_lru_insert_at_front(&mut sg_state, &mut sg_slots, 100),
            SlabInsertOutcome::InsertedAt { idx: 0 }
        );
        assert_eq!(
            slab_lru_insert_at_front(&mut sg_state, &mut sg_slots, 200),
            SlabInsertOutcome::InsertedAt { idx: 1 }
        );
        assert_eq!(
            slab_lru_insert_at_front(&mut sg_state, &mut sg_slots, 300),
            SlabInsertOutcome::InsertedAt { idx: 2 }
        );
        // MRU order: [300 (idx 2), 200 (idx 1), 100 (idx 0)] -> tail_idx (0) != last_idx (2).
        let mut sg_evicted = Vec::new();
        assert_eq!(
            slab_lru_trim_to_capacity(&mut sg_state, &mut sg_slots, 2, |k| sg_evicted.push(k)),
            1
        );
        assert_eq!(sg_evicted, vec![100]);
        assert_slab_lru_invariants(&sg_state, &sg_slots);
        let mut after_shrink = Vec::new();
        slab_lru_walk_mru(&sg_state, &sg_slots, |k| after_shrink.push(k));
        assert_eq!(after_shrink, vec![300, 200]);

        // Grow capacity back to 4 and insert two fresh keys -> must allocate slots 2 and 3 cleanly.
        assert_eq!(
            slab_lru_trim_to_capacity(&mut sg_state, &mut sg_slots, 4, |_| {}),
            0
        );
        assert_eq!(
            slab_lru_insert_at_front(&mut sg_state, &mut sg_slots, 400),
            SlabInsertOutcome::InsertedAt { idx: 2 }
        );
        assert_slab_lru_invariants(&sg_state, &sg_slots);
        assert_eq!(
            slab_lru_insert_at_front(&mut sg_state, &mut sg_slots, 500),
            SlabInsertOutcome::InsertedAt { idx: 3 }
        );
        assert_slab_lru_invariants(&sg_state, &sg_slots);
        let mut after_grow_insert = Vec::new();
        slab_lru_walk_mru(&sg_state, &sg_slots, |k| after_grow_insert.push(k));
        assert_eq!(after_grow_insert, vec![500, 400, 300, 200]);

        // Shrink all the way down to 1 (relocating remaining node into slot 0), grow to 3, insert again.
        assert_eq!(
            slab_lru_trim_to_capacity(&mut sg_state, &mut sg_slots, 1, |_| {}),
            3
        );
        assert_slab_lru_invariants(&sg_state, &sg_slots);
        assert_eq!(slab_lru_head_key(&sg_state, &sg_slots), Some(500));
        assert_eq!(
            slab_lru_trim_to_capacity(&mut sg_state, &mut sg_slots, 3, |_| {}),
            0
        );
        assert_eq!(
            slab_lru_insert_at_front(&mut sg_state, &mut sg_slots, 600),
            SlabInsertOutcome::InsertedAt { idx: 1 }
        );
        assert_eq!(
            slab_lru_insert_at_front(&mut sg_state, &mut sg_slots, 700),
            SlabInsertOutcome::InsertedAt { idx: 2 }
        );
        assert_slab_lru_invariants(&sg_state, &sg_slots);
        let mut final_mru = Vec::new();
        slab_lru_walk_mru(&sg_state, &sg_slots, |k| final_mru.push(k));
        assert_eq!(final_mru, vec![700, 600, 500]);

        // Shrink to 0, grow to 2, insert again.
        assert_eq!(
            slab_lru_trim_to_capacity(&mut sg_state, &mut sg_slots, 0, |_| {}),
            3
        );
        assert_slab_lru_invariants(&sg_state, &sg_slots);
        assert_eq!(
            slab_lru_trim_to_capacity(&mut sg_state, &mut sg_slots, 2, |_| {}),
            0
        );
        assert_eq!(
            slab_lru_insert_at_front(&mut sg_state, &mut sg_slots, 800),
            SlabInsertOutcome::InsertedAt { idx: 0 }
        );
        assert_slab_lru_invariants(&sg_state, &sg_slots);

        // 2. exempt_dedup_quota_step
        let hit = exempt_dedup_quota_step(false, true, true, 40, 544, 32768, 544, 32768, 0, 28);
        assert_eq!(hit.decision, ExemptDedupDecision::ExemptHitZeroQuota);
        assert_eq!(hit.next_used_count, 544);
        assert!(!hit.next_locked);

        let locked = exempt_dedup_quota_step(true, true, true, 40, 1, 40, 544, 32768, 0, 28);
        assert_eq!(locked.decision, ExemptDedupDecision::DeniedLocked);
        assert!(locked.next_locked);

        let no_ctx = exempt_dedup_quota_step(false, false, true, 40, 1, 40, 544, 32768, 0, 28);
        assert_eq!(no_ctx.decision, ExemptDedupDecision::ChargeCovertEntropy);
        assert!(no_ctx.next_locked);

        // 3. clamp_persistence_u64
        assert_eq!(clamp_persistence_u64(0, 64, 4096), (64, true));
        assert_eq!(clamp_persistence_u64(544, 64, 4096), (544, false));
        assert_eq!(clamp_persistence_u64(u64::MAX, 64, 4096), (4096, true));
        assert_eq!(clamp_persistence_u64(0, 0, 4096), (0, false));

        // 4. authorize_unlock_destination
        let valid = UnlockAuthInput {
            sig_valid: true,
            format_valid: true,
            issued_at_unix: 1_000,
            expires_at_unix: 1_300,
            now_unix: 1_100,
            target_matches: true,
            head_hash_matches: true,
            wal_seq_matches: true,
            grant_already_used: false,
            currently_locked: true,
        };
        let ok = authorize_unlock_destination(valid);
        assert!(ok.authorized && !ok.next_locked && ok.error.is_none());

        let bad_sig = authorize_unlock_destination(UnlockAuthInput {
            sig_valid: false,
            ..valid
        });
        assert!(!bad_sig.authorized && bad_sig.next_locked);
        assert_eq!(bad_sig.error, Some(UnlockAuthError::InvalidSignature));

        let expired = authorize_unlock_destination(UnlockAuthInput {
            now_unix: 1_300,
            ..valid
        });
        assert!(!expired.authorized && expired.next_locked);
        assert_eq!(expired.error, Some(UnlockAuthError::Expired));

        let ttl_too_long = authorize_unlock_destination(UnlockAuthInput {
            expires_at_unix: 1_901,
            ..valid
        });
        assert!(!ttl_too_long.authorized && ttl_too_long.next_locked);
        assert_eq!(ttl_too_long.error, Some(UnlockAuthError::InvalidTtl));

        let replay = authorize_unlock_destination(UnlockAuthInput {
            grant_already_used: true,
            ..valid
        });
        assert!(!replay.authorized && replay.next_locked);
        assert_eq!(replay.error, Some(UnlockAuthError::ReplayRejected));

        let head_mismatch = authorize_unlock_destination(UnlockAuthInput {
            head_hash_matches: false,
            ..valid
        });
        assert!(!head_mismatch.authorized && head_mismatch.next_locked);
        assert_eq!(head_mismatch.error, Some(UnlockAuthError::WalHeadMismatch));
    }

    #[test]
    fn lv81_formal_clock_wal_and_upstream_pool_unit_checks() {
        // 1. evaluate_clock_step: Normal, SleepWakeForward, MinorNtpJitter, ClockRollbackAttack
        let normal =
            evaluate_clock_step(1_000_000, 100, 1_000_000, 1_005_000, 5_100, 5_000, 30_000);
        assert_eq!(normal.kind, ClockStepKind::Normal);
        assert_eq!(normal.effective_wall_ms, 1_005_000);
        assert_eq!(normal.next_high_water_wall_ms, 1_005_000);
        assert!(!normal.evict_upstream_pool);
        assert!(!normal.reject_fail_closed);

        let sleep_wake = evaluate_clock_step(
            1_000_000,
            100,
            1_000_000,
            1_000_000 + 7_200_000,
            120,
            5_000,
            30_000,
        );
        assert_eq!(sleep_wake.kind, ClockStepKind::SleepWakeForward);
        assert_eq!(sleep_wake.effective_wall_ms, 8_200_000);
        assert_eq!(sleep_wake.next_high_water_wall_ms, 8_200_000);
        assert!(sleep_wake.evict_upstream_pool);
        assert!(!sleep_wake.reject_fail_closed);

        let jitter = evaluate_clock_step(1_000_000, 100, 1_000_000, 998_000, 200, 5_000, 30_000);
        assert_eq!(jitter.kind, ClockStepKind::MinorNtpJitter);
        assert_eq!(jitter.effective_wall_ms, 1_000_000);
        assert_eq!(jitter.next_high_water_wall_ms, 1_000_000);
        assert!(!jitter.evict_upstream_pool);
        assert!(!jitter.reject_fail_closed);

        let rollback = evaluate_clock_step(1_000_000, 100, 1_000_000, 990_000, 200, 5_000, 30_000);
        assert_eq!(rollback.kind, ClockStepKind::ClockRollbackAttack);
        assert_eq!(rollback.effective_wall_ms, 1_000_000);
        assert_eq!(rollback.next_high_water_wall_ms, 1_000_000);
        assert!(rollback.evict_upstream_pool);
        assert!(rollback.reject_fail_closed);

        // 2. authorize_unlock_destination_with_clock_guard
        let grant_in = UnlockAuthInput {
            sig_valid: true,
            format_valid: true,
            issued_at_unix: 1_000,
            expires_at_unix: 1_300,
            now_unix: 1_298,
            target_matches: true,
            head_hash_matches: true,
            wal_seq_matches: true,
            grant_already_used: false,
            currently_locked: true,
        };
        // Expired at WAL high-water (1_300) even though now_unix rolled back 2s within 5s jitter -> Expired!
        let clamped_expired =
            authorize_unlock_destination_with_clock_guard(grant_in, 1_300, 5).unwrap();
        assert!(!clamped_expired.authorized);
        assert_eq!(clamped_expired.error, Some(UnlockAuthError::Expired));
        // Rolled back beyond jitter -> Err("unlock_clock_rollback_detected")
        assert_eq!(
            authorize_unlock_destination_with_clock_guard(grant_in, 1_310, 5),
            Err("unlock_clock_rollback_detected")
        );
        // Valid non-rolled-back clock -> authorized
        let valid_ok = authorize_unlock_destination_with_clock_guard(grant_in, 1_290, 5).unwrap();
        assert!(valid_ok.authorized && !valid_ok.next_locked);

        // 3. evaluate_wal_compaction_and_warning
        let ok_wal = evaluate_wal_compaction_and_warning(
            10,
            4096,
            1024,
            DEFAULT_WAL_COMPACT_BYTES,
            DEFAULT_WAL_WARN_BYTES,
            MAX_WAL_BYTES,
        );
        assert!(
            !ok_wal.should_compact && !ok_wal.warn_high_watermark && !ok_wal.hard_limit_exceeded
        );

        let byte_compact = evaluate_wal_compaction_and_warning(
            5,
            4096,
            DEFAULT_WAL_COMPACT_BYTES,
            DEFAULT_WAL_COMPACT_BYTES,
            DEFAULT_WAL_WARN_BYTES,
            MAX_WAL_BYTES,
        );
        assert!(
            byte_compact.should_compact
                && !byte_compact.warn_high_watermark
                && !byte_compact.hard_limit_exceeded
        );

        let warn_wal = evaluate_wal_compaction_and_warning(
            5,
            4096,
            DEFAULT_WAL_WARN_BYTES,
            DEFAULT_WAL_COMPACT_BYTES,
            DEFAULT_WAL_WARN_BYTES,
            MAX_WAL_BYTES,
        );
        assert!(
            warn_wal.should_compact
                && warn_wal.warn_high_watermark
                && !warn_wal.hard_limit_exceeded
        );

        let hard_wal =
            evaluate_wal_compaction_and_warning(1, 0, MAX_WAL_BYTES + 1, 0, 0, MAX_WAL_BYTES);
        assert!(
            hard_wal.should_compact && hard_wal.warn_high_watermark && hard_wal.hard_limit_exceeded
        );

        // 4. evaluate_upstream_pool_conn & should_retry_upstream_transient
        assert!(evaluate_upstream_pool_conn(
            1_000, 500, 300_000, 60_000, false
        ));
        assert!(!evaluate_upstream_pool_conn(
            1_000, 500, 300_000, 60_000, true
        ));
        assert!(!evaluate_upstream_pool_conn(
            300_000, 500, 300_000, 60_000, false
        ));
        assert!(!evaluate_upstream_pool_conn(
            1_000, 60_000, 300_000, 60_000, false
        ));

        assert!(should_retry_upstream_transient(0, 2, true, 2));
        assert!(should_retry_upstream_transient(1, 2, true, 2));
        assert!(!should_retry_upstream_transient(2, 2, true, 2));
        assert!(!should_retry_upstream_transient(0, 2, false, 2));
        assert!(!should_retry_upstream_transient(2, 10, true, 2));
    }
}
