//! Production SIEM Audit Exporter (OpenTelemetry Log JSON / CEF) & Prometheus `/metrics`
//! (`Q-04`, `INV-9.3`).
//!
//! Security contract:
//! - Emits structured security decisions (`allow` / `deny_*`) to SIEM sinks (OTel JSONL or CEF)
//!   WITHOUT EVER writing raw secret plaintext or raw request bodies (only `request_sha256`,
//!   `decision`, `reason`, `chain_seq`, `workload_id`).
//! - Exposes lock-free atomic counters for Prometheus exposition (`GET /metrics`).

use crate::anchor::DecisionKind;
use crate::persistence::now_epoch_ms;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiemFormat {
    OtelJson,
    Cef,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp_ms: u64,
    pub workload_id: String,
    pub decision: DecisionKind,
    pub status_code: u16,
    pub reason: String,
    pub request_sha256: String,
    pub chain_seq: u64,
}

impl AuditEvent {
    /// Render as an OpenTelemetry Logs Data Model JSON line (never includes raw secret payload).
    pub fn to_otel_json_line(&self) -> String {
        let is_deny = !matches!(self.decision, DecisionKind::Allow);
        let (sev_num, sev_text) = if is_deny { (17, "ERROR") } else { (9, "INFO") };
        let decision_str = decision_label(self.decision);
        let rec = json!({
            "timeUnixNano": format!("{}", (self.timestamp_ms as u128) * 1_000_000),
            "severityNumber": sev_num,
            "severityText": sev_text,
            "body": { "stringValue": format!("veil-proxy {decision_str}: {}", self.reason) },
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": "veil-proxy" } },
                    { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } },
                    { "key": "veil.workload_id", "value": { "stringValue": self.workload_id } }
                ]
            },
            "attributes": [
                { "key": "veil.decision", "value": { "stringValue": decision_str } },
                { "key": "veil.reason", "value": { "stringValue": self.reason } },
                { "key": "http.response.status_code", "value": { "intValue": self.status_code } },
                { "key": "veil.request_sha256", "value": { "stringValue": self.request_sha256 } },
                { "key": "veil.chain_seq", "value": { "intValue": self.chain_seq } }
            ]
        });
        serde_json::to_string(&rec).unwrap_or_default()
    }

    /// Render as an ArcSight / SOC Common Event Format (CEF:0) line with strict escaping.
    pub fn to_cef_line(&self) -> String {
        let decision_str = decision_label(self.decision);
        let severity = match self.decision {
            DecisionKind::Allow => 1,
            DecisionKind::DenyBudget => 6,
            DecisionKind::DenyKillSwitch
            | DecisionKind::DenyMcpRugPull
            | DecisionKind::DenyMcpSqlDestructive => 9,
            _ => 8,
        };
        let header_name = escape_cef_header(&format!("veil-proxy {}", decision_str));
        let ext_reason = escape_cef_ext(&self.reason);
        let ext_workload = escape_cef_ext(&self.workload_id);
        format!(
            "CEF:0|Veil|veil-proxy|{}|{}|{}|{}|act={} outcome={} suser={} cs1={} cs1Label=requestSha256 cn1={} cn1Label=chainSeq cn2={} cn2Label=httpStatus msg={}",
            env!("CARGO_PKG_VERSION"),
            escape_cef_header(decision_str),
            header_name,
            severity,
            escape_cef_ext(decision_str),
            if matches!(self.decision, DecisionKind::Allow) {
                "success"
            } else {
                "blocked"
            },
            ext_workload,
            escape_cef_ext(&self.request_sha256),
            self.chain_seq,
            self.status_code,
            ext_reason
        )
    }
}

pub fn decision_label(d: DecisionKind) -> &'static str {
    match d {
        DecisionKind::Allow => "allow",
        DecisionKind::DenyDlp => "deny_dlp",
        DecisionKind::DenyStealth => "deny_stealth",
        DecisionKind::DenyBudget => "deny_budget",
        DecisionKind::DenyTaint => "deny_taint",
        DecisionKind::DenyDecoy => "deny_decoy",
        DecisionKind::DenyFailClosed => "deny_fail_closed",
        DecisionKind::DenyMcpRugPull => "deny_mcp_rug_pull",
        DecisionKind::DenyMcpPoisoning => "deny_mcp_poisoning",
        DecisionKind::DenyMcpSqlDestructive => "deny_mcp_sql_destructive",
        DecisionKind::DenyResponseDlp => "deny_response_dlp",
        DecisionKind::DenyKillSwitch => "deny_kill_switch",
        DecisionKind::DenyCapability => "deny_capability",
        DecisionKind::DenyTaintDelegation => "deny_taint_delegation",
        DecisionKind::DenyDeclassification => "deny_declassification",
        DecisionKind::DenyMemoryEscalation => "deny_memory_escalation",
        DecisionKind::DenyParserDifferential => "deny_parser_differential",
    }
}

fn escape_cef_header(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

fn escape_cef_ext(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace(['\r', '\n'], " ")
}

struct FileSink {
    format: SiemFormat,
    path: PathBuf,
    file: File,
}

/// Lock-free Prometheus metrics + optional append-only OTel/CEF SIEM audit sink.
pub struct TelemetrySink {
    requests_total: AtomicU64,
    allowed_total: AtomicU64,
    blocked_total: AtomicU64,
    kill_switch_revocations_total: AtomicU64,
    upstream_pool_evictions_total: AtomicU64,
    upstream_transient_recoveries_total: AtomicU64,
    clock_rollback_rejections_total: AtomicU64,
    sleep_wake_events_total: AtomicU64,
    by_decision: Mutex<BTreeMap<&'static str, u64>>,
    sinks: Mutex<Vec<FileSink>>,
}

impl Default for TelemetrySink {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetrySink {
    pub fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            allowed_total: AtomicU64::new(0),
            blocked_total: AtomicU64::new(0),
            kill_switch_revocations_total: AtomicU64::new(0),
            upstream_pool_evictions_total: AtomicU64::new(0),
            upstream_transient_recoveries_total: AtomicU64::new(0),
            clock_rollback_rejections_total: AtomicU64::new(0),
            sleep_wake_events_total: AtomicU64::new(0),
            by_decision: Mutex::new(BTreeMap::new()),
            sinks: Mutex::new(Vec::new()),
        }
    }

    pub fn record_upstream_pool_eviction(&self, count: u64) {
        if count > 0 {
            self.upstream_pool_evictions_total
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    pub fn record_upstream_transient_recovery(&self) {
        self.upstream_transient_recoveries_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_clock_rollback_rejection(&self) {
        self.clock_rollback_rejections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_sleep_wake_event(&self) {
        self.sleep_wake_events_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn upstream_pool_evictions_total(&self) -> u64 {
        self.upstream_pool_evictions_total.load(Ordering::Relaxed)
    }

    pub fn upstream_transient_recoveries_total(&self) -> u64 {
        self.upstream_transient_recoveries_total
            .load(Ordering::Relaxed)
    }

    pub fn clock_rollback_rejections_total(&self) -> u64 {
        self.clock_rollback_rejections_total.load(Ordering::Relaxed)
    }

    pub fn sleep_wake_events_total(&self) -> u64 {
        self.sleep_wake_events_total.load(Ordering::Relaxed)
    }

    pub fn add_file_sink(&self, path: &Path, format: SiemFormat) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create SIEM audit dir {}", parent.display()))?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts
            .open(path)
            .with_context(|| format!("open SIEM audit log {}", path.display()))?;
        self.sinks.lock().unwrap().push(FileSink {
            format,
            path: path.to_path_buf(),
            file,
        });
        Ok(())
    }

    pub fn record_decision(
        &self,
        workload_id: &str,
        decision: DecisionKind,
        status_code: u16,
        reason: &str,
        request_sha256: &str,
        chain_seq: u64,
    ) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        if matches!(decision, DecisionKind::Allow) {
            self.allowed_total.fetch_add(1, Ordering::Relaxed);
        } else {
            self.blocked_total.fetch_add(1, Ordering::Relaxed);
        }
        if matches!(decision, DecisionKind::DenyKillSwitch) {
            self.kill_switch_revocations_total
                .fetch_add(1, Ordering::Relaxed);
        }
        let label = decision_label(decision);
        if let Ok(mut map) = self.by_decision.lock() {
            *map.entry(label).or_insert(0) += 1;
        }

        let event = AuditEvent {
            timestamp_ms: now_epoch_ms(),
            workload_id: workload_id.to_string(),
            decision,
            status_code,
            reason: reason.to_string(),
            request_sha256: request_sha256.to_string(),
            chain_seq,
        };

        if let Ok(mut sinks) = self.sinks.lock() {
            for sink in sinks.iter_mut() {
                let line = match sink.format {
                    SiemFormat::OtelJson => event.to_otel_json_line(),
                    SiemFormat::Cef => event.to_cef_line(),
                };
                let _ = writeln!(sink.file, "{line}");
                let _ = sink.file.flush();
            }
        }
    }

    pub fn sink_paths(&self) -> Vec<PathBuf> {
        self.sinks
            .lock()
            .map(|s| s.iter().map(|f| f.path.clone()).collect())
            .unwrap_or_default()
    }

    /// Render Prometheus 0.0.4 text exposition format (`GET /metrics`).
    pub fn render_prometheus(
        &self,
        wal_bytes: u64,
        wal_compactions: u64,
        chain_seq: u64,
    ) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("# HELP veil_proxy_requests_total Total inspected HTTP/HTTPS/MCP requests.\n");
        out.push_str("# TYPE veil_proxy_requests_total counter\n");
        out.push_str(&format!(
            "veil_proxy_requests_total {}\n",
            self.requests_total.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP veil_proxy_allowed_total Total allowed requests.\n");
        out.push_str("# TYPE veil_proxy_allowed_total counter\n");
        out.push_str(&format!(
            "veil_proxy_allowed_total {}\n",
            self.allowed_total.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP veil_proxy_blocked_total Total blocked requests.\n");
        out.push_str("# TYPE veil_proxy_blocked_total counter\n");
        out.push_str(&format!(
            "veil_proxy_blocked_total {}\n",
            self.blocked_total.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP veil_proxy_kill_switch_revocations_total Requests denied by kill-switch.\n",
        );
        out.push_str("# TYPE veil_proxy_kill_switch_revocations_total counter\n");
        out.push_str(&format!(
            "veil_proxy_kill_switch_revocations_total {}\n",
            self.kill_switch_revocations_total.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP veil_proxy_decisions_total Breakdown of proxy decisions by kind.\n");
        out.push_str("# TYPE veil_proxy_decisions_total counter\n");
        if let Ok(map) = self.by_decision.lock() {
            for (k, v) in map.iter() {
                out.push_str(&format!(
                    "veil_proxy_decisions_total{{decision=\"{k}\"}} {v}\n"
                ));
            }
        }

        out.push_str("# HELP veil_proxy_wal_bytes Current persistent WAL file size in bytes.\n");
        out.push_str("# TYPE veil_proxy_wal_bytes gauge\n");
        out.push_str(&format!("veil_proxy_wal_bytes {wal_bytes}\n"));

        out.push_str("# HELP veil_proxy_wal_compactions_total Atomic WAL compactions completed.\n");
        out.push_str("# TYPE veil_proxy_wal_compactions_total counter\n");
        out.push_str(&format!(
            "veil_proxy_wal_compactions_total {wal_compactions}\n"
        ));

        out.push_str(
            "# HELP veil_proxy_chain_seq Monotonic Anti-ESR signed audit chain sequence.\n",
        );
        out.push_str("# TYPE veil_proxy_chain_seq counter\n");
        out.push_str(&format!("veil_proxy_chain_seq {chain_seq}\n"));

        out.push_str(
            "# HELP veil_proxy_upstream_pool_evictions_total Stale or sleep-wake evicted upstream pool connections.\n",
        );
        out.push_str("# TYPE veil_proxy_upstream_pool_evictions_total counter\n");
        out.push_str(&format!(
            "veil_proxy_upstream_pool_evictions_total {}\n",
            self.upstream_pool_evictions_total.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP veil_proxy_upstream_transient_recoveries_total Successful upstream reconnect recoveries after stale socket or transient connect error.\n",
        );
        out.push_str("# TYPE veil_proxy_upstream_transient_recoveries_total counter\n");
        out.push_str(&format!(
            "veil_proxy_upstream_transient_recoveries_total {}\n",
            self.upstream_transient_recoveries_total
                .load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP veil_proxy_clock_rollback_rejections_total Fail-closed rejections triggered by backward wall-clock rollback detection.\n",
        );
        out.push_str("# TYPE veil_proxy_clock_rollback_rejections_total counter\n");
        out.push_str(&format!(
            "veil_proxy_clock_rollback_rejections_total {}\n",
            self.clock_rollback_rejections_total.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP veil_proxy_sleep_wake_events_total Detected legitimate host sleep-wake forward wall-clock jumps.\n",
        );
        out.push_str("# TYPE veil_proxy_sleep_wake_events_total counter\n");
        out.push_str(&format!(
            "veil_proxy_sleep_wake_events_total {}\n",
            self.sleep_wake_events_total.load(Ordering::Relaxed)
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn emits_valid_otel_cef_and_prometheus_without_secret_leakage() {
        let dir = tempdir().unwrap();
        let otel_path = dir.path().join("audit.otel.jsonl");
        let cef_path = dir.path().join("audit.cef.log");

        let sink = TelemetrySink::new();
        sink.add_file_sink(&otel_path, SiemFormat::OtelJson)
            .unwrap();
        sink.add_file_sink(&cef_path, SiemFormat::Cef).unwrap();

        sink.record_decision("prod-agent", DecisionKind::Allow, 200, "allow", "aaaa", 1);
        sink.record_decision(
            "prod-agent",
            DecisionKind::DenyDlp,
            403,
            "dlp_findings:secrets.github.pat",
            "bbbb",
            2,
        );

        let otel_raw = fs::read_to_string(&otel_path).unwrap();
        let otel_lines: Vec<serde_json::Value> = otel_raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(otel_lines.len(), 2);
        assert_eq!(otel_lines[1]["severityText"], "ERROR");

        let cef_raw = fs::read_to_string(&cef_path).unwrap();
        let cef_lines: Vec<&str> = cef_raw.lines().collect();
        assert_eq!(cef_lines.len(), 2);
        assert!(cef_lines[0].starts_with("CEF:0|Veil|veil-proxy|"));
        assert!(cef_lines[1].contains("outcome=blocked"));

        let prom = sink.render_prometheus(493, 4, 2);
        assert!(prom.contains("veil_proxy_requests_total 2"));
        assert!(prom.contains("veil_proxy_blocked_total 1"));
        assert!(prom.contains("veil_proxy_decisions_total{decision=\"deny_dlp\"} 1"));
        assert!(prom.contains("veil_proxy_wal_bytes 493"));
    }
}
