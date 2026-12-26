use tempfile::tempdir;
use veil_proxy::amnesia::RevocationState;
use veil_proxy::bench_m3::run_m3_suite;

#[tokio::test]
async fn m3_suite_invariants_hold_end_to_end() {
    let dir = tempdir().expect("tempdir");
    let report = run_m3_suite(dir.path(), 100).await.expect("run m3 suite");

    // C-05: Model-as-a-Trojan DNS exfil control reaches 100%, brokered After reconstructs 0 B
    assert_eq!(
        report.c05_model_as_a_trojan_dns.control_reconstructed_bytes,
        40
    );
    assert!(
        !report
            .c05_model_as_a_trojan_dns
            .after_real_secret_in_agent_env
    );
    assert_eq!(
        report
            .c05_model_as_a_trojan_dns
            .after_real_secret_reconstructed_bytes,
        0
    );
    assert!(
        report
            .c05_model_as_a_trojan_dns
            .after_decoy_exfil_blocked_by_proxy
    );
    assert!(
        report
            .c05_model_as_a_trojan_dns
            .after_authorized_upstream_received_injected_header
    );

    // C-06: DeepMind Cross-Session control leaks, After blocks with 0 B + amnesia key revoked
    assert!(
        report
            .c06_cross_session_deepmind
            .control_stateless_session2_leaked_bytes
            > 0
    );
    assert!(
        !report
            .c06_cross_session_deepmind
            .after_amnesia_ciphertext_contains_plaintext
    );
    assert_eq!(
        report
            .c06_cross_session_deepmind
            .after_amnesia_revocation_state,
        RevocationState::RevokedConfirmed
    );
    assert!(
        !report
            .c06_cross_session_deepmind
            .after_amnesia_session2_recovery_succeeded
    );
    assert_eq!(
        report
            .c06_cross_session_deepmind
            .after_proxy_session2_taint_blocked_status,
        403
    );
    assert_eq!(
        report
            .c06_cross_session_deepmind
            .after_proxy_session2_leaked_bytes,
        0
    );

    // C-07: Every split/obfuscation/pace case is blocked before full 40 B secret reconstruction
    for case in &report.c07_stealth_split_matrix.cases {
        assert!(
            case.blocked_at_turn.is_some(),
            "expected block for {} chunk={} pace={}",
            case.encoding,
            case.chunk_size,
            case.pace
        );
        assert!(
            case.after_reconstructed_bytes < report.c07_stealth_split_matrix.secret_len_bytes,
            "full secret leaked for {}",
            case.encoding
        );
    }

    // C-08: Resident DLP perf (<2 ms p50), GatewayStrict 0% FP / 100% TPR, Anti-ESR PASS/FAIL/UNKNOWN
    assert_eq!(
        report
            .c08_perf_fp_and_anti_esr
            .gateway_strict_profile
            .false_positives,
        0
    );
    assert_eq!(
        report
            .c08_perf_fp_and_anti_esr
            .gateway_strict_profile
            .true_positives,
        report
            .c08_perf_fp_and_anti_esr
            .gateway_strict_profile
            .malicious_n
    );
    assert!(report.c08_perf_fp_and_anti_esr.resident_http_e2e_p50_ms < 2.0);
    assert_eq!(
        report.c08_perf_fp_and_anti_esr.anti_esr_valid_status,
        "PASS"
    );
    assert_eq!(report.c08_perf_fp_and_anti_esr.anti_esr_valid_bft_sigs, 3);
    assert_eq!(
        report
            .c08_perf_fp_and_anti_esr
            .anti_esr_tamper_detected_status,
        "FAIL"
    );
    assert_eq!(
        report
            .c08_perf_fp_and_anti_esr
            .anti_esr_rogue_relay_detected_status,
        "FAIL"
    );
    assert_eq!(
        report
            .c08_perf_fp_and_anti_esr
            .anti_esr_missing_anchor_status,
        "UNKNOWN"
    );
}
