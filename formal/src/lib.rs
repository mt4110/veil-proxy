//! Pure-Rust Zero-Dependency Security Decision Core & Kani Formal Verification Harnesses
//! (`Q-05`, `INV-9.4`).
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
}
