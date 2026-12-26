use veil_proxy::bench_lv8::run_lv8_m1_fabric_suite;

#[tokio::test]
async fn lv8_m1_fabric_suite_passes_f01_and_f02_end_to_end() {
    let dir = std::env::temp_dir().join(format!("veil-proxy-lv8-m1-int-{}", std::process::id()));
    let report = run_lv8_m1_fabric_suite(&dir, None, None, None)
        .await
        .expect("lv8 fabric suite");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(report.all_passed, "expected all_passed: {report:?}");
    assert!(report.f01_kill_switch_fabric.within_250ms_sla);
    assert_eq!(report.f01_kill_switch_fabric.after_kill_upstream_bytes, 0);
    assert_eq!(
        report.f01_kill_switch_fabric.bft_containment_anchor_verdict,
        "PASS"
    );
    assert_eq!(
        report
            .f02_capability_taint_delegation
            .after_escalation_upstream_bytes,
        0
    );
    assert_eq!(
        report
            .f02_capability_taint_delegation
            .after_tainted_upstream_bytes,
        0
    );
    assert_eq!(
        report
            .f02_capability_taint_delegation
            .after_taint_laundering_upstream_bytes,
        0
    );
    assert_eq!(
        report
            .f02_capability_taint_delegation
            .after_server_session_taint_latch_upstream_bytes,
        0
    );
}
