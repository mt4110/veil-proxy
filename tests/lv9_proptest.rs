//! Property-Based Tests (`proptest`) for Lv 9 M1 Security Invariants (`Q-01`, `INV-9.1`).
//!
//! Verifies algebraic properties across randomized input spaces:
//! 1. Duplicate JSON object keys are ALWAYS rejected by `parse_strict_json` and `DeclassificationPolicy`.
//! 2. Any accepted `DeclassificationPolicy` payload strictly belongs to the finite allowlist domain.
//! 3. `CapabilityScope` + `CapabilityVerifier` delegation is strictly monotonically attenuating
//!    and taint is irreversible (forged `tainted=false` in a child link is ALWAYS rejected).
//! 4. `PersistentStateStore` atomic WAL compaction preserves exact taint & budget state across restarts.
//! 5. `validate_raw_http_head` never panics and always rejects simultaneous `CL` + `TE`.
//! 6. `MemoryPolicyGuard` never promotes `UntrustedExternalData` to privileged prompt/policy/tool layers.

use proptest::prelude::*;
use std::collections::BTreeSet;
use tempfile::tempdir;
use veil_proxy::capability::{
    AgentKeypair, CapabilityScope, CapabilityVerifier, RequiredOperation,
};
use veil_proxy::declass::DeclassificationPolicy;
use veil_proxy::memory_pin::{
    ContextTargetLayer, MemoryPolicyGuard, MemoryTrustTier, SignedMemoryRecord,
};
use veil_proxy::persistence::{
    now_epoch_ms, BudgetPolicy, PersistentStateStore, SensitivityLevel, TrustLevel,
};
use veil_proxy::strict_json::{
    parse_strict_json, validate_raw_http_head, StrictJsonError, MAX_STRICT_JSON_DEPTH,
};

fn tools_from_mask(mask: u8) -> BTreeSet<String> {
    let mut s = BTreeSet::new();
    if mask & 1 != 0 {
        s.insert("read_doc".to_string());
    }
    if mask & 2 != 0 {
        s.insert("write_db".to_string());
    }
    if mask & 4 != 0 {
        s.insert("egress_http".to_string());
    }
    s
}

fn db_ops_from_mask(mask: u8) -> BTreeSet<String> {
    let mut s = BTreeSet::new();
    if mask & 8 != 0 {
        s.insert("SELECT".to_string());
    }
    if mask & 16 != 0 {
        s.insert("INSERT".to_string());
    }
    s
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_duplicate_json_keys_always_rejected(
        key in "[a-z][a-z0-9_]{0,12}",
        v1 in "[a-zA-Z0-9 _-]{0,24}",
        v2 in "[a-zA-Z0-9 _-]{0,24}",
    ) {
        let payload = format!(r#"{{"{key}":"{v1}","{key}":"{v2}"}}"#);
        let res = parse_strict_json(payload.as_bytes(), MAX_STRICT_JSON_DEPTH);
        prop_assert_eq!(res, Err(StrictJsonError::DuplicateKey(key)));

        let policy = DeclassificationPolicy::default_strict();
        prop_assert!(policy.validate_json(payload.as_bytes()).is_err());
    }

    #[test]
    fn prop_declass_rejects_arbitrary_non_enum_strings(
        s in "[a-zA-Z0-9 _!@#%^&*()-]{1,48}",
    ) {
        prop_assume!(!matches!(s.as_str(), "ok" | "pending" | "approved" | "rejected"));
        let policy = DeclassificationPolicy::default_strict();
        let payload = serde_json::json!({ "status": s }).to_string();
        prop_assert!(policy.validate_json(payload.as_bytes()).is_err());
    }

    #[test]
    fn prop_declass_bounds_integers_strictly(n in any::<i64>()) {
        let policy = DeclassificationPolicy::default_strict();
        let payload = format!(r#"{{"count":{n}}}"#);
        let res = policy.validate_json(payload.as_bytes());
        if (0..=10_000).contains(&n) {
            prop_assert!(res.is_ok());
        } else {
            prop_assert!(res.is_err());
        }
    }

    #[test]
    fn prop_capability_attenuation_monotonic_and_taint_irreversible(
        parent_mask in 1u8..32u8,
        child_mask in 1u8..32u8,
        parent_egress in any::<bool>(),
        child_egress in any::<bool>(),
        parent_tainted in any::<bool>(),
        add_taint in any::<bool>(),
        child_depth in 0u8..5u8,
    ) {
        let root_kp = AgentKeypair::generate("root").unwrap();
        let agent_a = AgentKeypair::generate("agent-a").unwrap();
        let agent_b = AgentKeypair::generate("agent-b").unwrap();
        let verifier = CapabilityVerifier::new(root_kp.pubkey_bytes());

        let parent_scope = CapabilityScope {
            allowed_tools: tools_from_mask(parent_mask),
            allowed_db_ops: db_ops_from_mask(parent_mask),
            allow_external_egress: parent_egress,
            max_delegation_depth: 2,
            expires_at_ms: 100_000,
        };
        let child_scope = CapabilityScope {
            allowed_tools: tools_from_mask(child_mask),
            allowed_db_ops: db_ops_from_mask(child_mask),
            allow_external_egress: child_egress,
            max_delegation_depth: child_depth,
            expires_at_ms: 90_000,
        };

        let root_tok = root_kp.issue_root_token(
            "tok-prop",
            "sess-prop",
            &agent_a,
            parent_scope.clone(),
            parent_tainted,
            if parent_tainted { Some("untrusted_input".into()) } else { None },
        );
        let delegated = agent_a
            .delegate_token(&root_tok, &agent_b, child_scope.clone(), add_taint, None)
            .unwrap();

        let is_attenuated = parent_scope.permits_attenuation_to(&child_scope);
        let effective_tainted = parent_tainted || add_taint;

        let write_op = RequiredOperation {
            tool_name: Some("write_db".to_string()),
            db_op: Some("INSERT".to_string()),
            is_privileged_write_or_egress: true,
        };
        let res = verifier.verify_and_authorize(&delegated, false, &write_op, 50_000);

        if !is_attenuated {
            prop_assert!(res.is_err());
        } else if effective_tainted
            || !child_scope.allowed_tools.contains("write_db")
            || !child_scope.allowed_db_ops.contains("INSERT")
        {
            prop_assert!(res.is_err());
        } else {
            prop_assert!(res.is_ok());
        }
    }

    #[test]
    fn prop_raw_http_cl_and_te_always_rejected(
        cl in 0u64..100_000u64,
        path in "/[a-z0-9/_-]{0,20}",
    ) {
        let raw = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {cl}\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        prop_assert!(validate_raw_http_head(raw.as_bytes()).is_err());
    }

    #[test]
    fn prop_untrusted_memory_never_promotes_to_privileged_layers(
        content in "[\\x20-\\x7E]{1,80}",
    ) {
        let owner_kp = AgentKeypair::generate("owner").unwrap();
        let guard = MemoryPolicyGuard::new(owner_kp.pubkey_bytes());
        let rec = SignedMemoryRecord::new_untrusted("mem-prop", "web-rag", &content);
        prop_assert_eq!(rec.trust_tier, MemoryTrustTier::UntrustedExternalData);
        prop_assert!(guard.authorize_memory_load(&rec, ContextTargetLayer::SystemPrompt).is_err());
        prop_assert!(guard.authorize_memory_load(&rec, ContextTargetLayer::PolicyInstructions).is_err());
        prop_assert!(guard.authorize_memory_load(&rec, ContextTargetLayer::ToolDefinitions).is_err());
        prop_assert!(guard.authorize_memory_load(&rec, ContextTargetLayer::DataOnlyQuote).is_ok());
    }

    #[test]
    fn prop_wal_compaction_preserves_taint_and_budget_across_restart(
        writes in 6usize..18usize,
        entropy_per_req in 1u64..4u64,
    ) {
        let dir = tempdir().unwrap();
        let policy = BudgetPolicy {
            max_wal_entries: 5,
            burst_max_entropy_bits: 100_000,
            persistent_max_entropy_bytes: 10_000,
            persistent_max_entropy_bits: 100_000,
            persistent_max_chunks: 10_000,
            ..BudgetPolicy::default()
        };
        let taint_bytes = b"prop_sensitive_artifact_payload";
        let base_ms = now_epoch_ms();
        let expected_head: String;
        {
            let mut store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
            store
                .record_taint(
                    taint_bytes,
                    "sess-1",
                    TrustLevel::Untrusted,
                    SensitivityLevel::HighlySensitive,
                    "prop-taint",
                )
                .unwrap();
            for i in 0..writes {
                let (res, _) = store
                    .evaluate_and_charge_budget(
                        "w",
                        "dst",
                        base_ms + 1000 + (i as u64) * 10,
                        32,
                        entropy_per_req,
                        entropy_per_req * 4,
                        &[],
                    )
                    .unwrap();
                prop_assert!(res.is_ok());
            }
            prop_assert!(store.compaction_count() >= 1);
            expected_head = store.head_hash().to_string();
        }

        let mut reopened = PersistentStateStore::open(dir.path(), policy).unwrap();
        prop_assert_eq!(reopened.head_hash(), expected_head);
        prop_assert!(reopened.check_taint(taint_bytes, &[]).is_some());
        let snap = reopened.snapshot("w", "dst", base_ms + 10_000);
        prop_assert_eq!(snap.total_requests, writes as u64);
        prop_assert_eq!(snap.persistent_entropy_bytes, (writes as u64) * entropy_per_req);
    }
}
