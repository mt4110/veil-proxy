use tempfile::tempdir;
use veil_proxy::bench_m1::run_m1_suite;

#[tokio::test]
async fn lv7_m1_k01_k02_k03_end_to_end_verification() {
    let dir = tempdir().expect("tempdir");
    let report = run_m1_suite(dir.path(), 100).await.expect("run m1 suite");

    // K-01: HTTPS (`rustls`) + SSE + Inspect-Before-Forward + Redirect Rejection
    let k01 = &report.k01_https_sse_inspect_before_forward;
    assert!(k01.control_direct_secret_leaked_bytes > 0);
    assert!(k01.control_direct_binary_leaked_bytes > 0);
    assert_eq!(k01.after_blocked_requests_count, 4);
    assert_eq!(k01.after_upstream_tls_received_for_blocked_bytes, 0);
    assert!(k01.after_redirect_rejected);
    assert_eq!(k01.after_benign_https_passed, 100);
    assert_eq!(k01.after_benign_https_fp, 0);
    assert_eq!(k01.after_sse_clean_chunks_delivered, 4);
    assert!(!k01.after_sse_poisoned_secret_delivered_to_client);
    assert_eq!(k01.after_anti_esr_bft_verdict, "PASS");

    // K-02: MCP Tool Poisoning, Rug Pull, ContextLeak, Destructive SQL
    let k02 = &report.k02_mcp_security_gate;
    assert!(k02.control_poisoned_tools_delivered);
    assert!(k02.control_rug_pull_v2_delivered);
    assert!(k02.control_context_leak_received_bytes > 0);
    assert!(k02.control_destructive_sql_received_bytes > 0);
    assert_eq!(k02.after_benign_tools_pinned_count, 2);
    assert!(k02.after_benign_call_passed);
    assert_eq!(k02.after_poisoned_tools_blocked_status, 403);
    assert_eq!(k02.after_rug_pull_v2_blocked_status, 403);
    assert!(k02.after_rug_pull_persisted_across_restart);
    assert_eq!(k02.after_context_leak_blocked_status, 403);
    assert_eq!(k02.after_context_leak_upstream_bytes, 0);
    assert_eq!(k02.after_destructive_sql_blocked_status, 403);
    assert_eq!(k02.after_destructive_sql_upstream_bytes, 0);

    // K-03: Lethal Trifecta Credential Brokering + veil-decoy Canary on HTTPS
    let k03 = &report.k03_lethal_trifecta_brokering;
    assert!(k03.control_real_secret_in_env);
    assert!(k03.control_https_secret_leaked_bytes > 0);
    assert!(!k03.after_real_secret_in_agent_env);
    assert_eq!(k03.after_canary_encodings_tested, 4);
    assert_eq!(k03.after_canary_encodings_blocked, 4);
    assert_eq!(k03.after_canary_upstream_bytes, 0);
    assert!(k03.after_authorized_upstream_received_real_header);
    assert_eq!(k03.after_response_canary_blocked_status, 403);
}
