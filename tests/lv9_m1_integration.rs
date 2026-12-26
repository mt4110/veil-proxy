use tempfile::tempdir;
use veil_proxy::bench_lv9_m1::run_lv9_m1_suite;

#[tokio::test]
async fn lv9_m1_fuzz_differential_and_soak_suite_passes() {
    let dir = tempdir().unwrap();
    let report = run_lv9_m1_suite(dir.path(), 12_000, 2_500, 4)
        .await
        .expect("lv9 m1 suite run");
    assert!(
        report.q01_fuzz_and_differential.all_passed,
        "Q-01 failed: {:?}",
        report.q01_fuzz_and_differential
    );
    assert!(
        report.q02_soak.all_passed,
        "Q-02 failed: {:?}",
        report.q02_soak
    );
    assert!(report.all_passed);
}
