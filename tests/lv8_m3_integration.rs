use veil_proxy::bench_lv8_m3::run_lv8_m3_suite;

#[tokio::test]
async fn lv8_m3_suite_passes_f05_declass_pacing_and_f06_signed_memory() {
    let dir = std::env::temp_dir().join(format!("veil-proxy-lv8-m3-int-{}", std::process::id()));
    let report = run_lv8_m3_suite(&dir).await.expect("lv8 m3 suite");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(report.all_passed, "expected all_passed: {report:?}");
    assert_eq!(
        report
            .f05_declass_and_pacing
            .after_semantic_blocked_upstream_bytes,
        0
    );
    assert!(report.f05_declass_and_pacing.timing_channel_collapsed);
    assert!(
        report
            .f06_signed_memory_pinning
            .after_tampered_agents_md_blocked
    );
}
