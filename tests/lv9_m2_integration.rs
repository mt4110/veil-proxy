use tempfile::tempdir;
use veil_proxy::onboarding::run_lv9_m2_suite;

#[tokio::test]
async fn lv9_m2_onboarding_doctor_siem_and_metrics_suite_passes() {
    let dir = tempdir().unwrap();
    let report = run_lv9_m2_suite(dir.path()).await.expect("lv9 m2 suite");
    assert!(report.all_passed, "Lv 9 M2 suite failed: {report:?}");
}
