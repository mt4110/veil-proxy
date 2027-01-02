//! External TOML configuration loader for production drop-in operation (`veil-proxy serve --config`).
//!
//! Security contract:
//! - Loopback-only listen address is enforced.
//! - Upstream URL must be fixed `https://` (or loopback `http://` only when explicitly permitted).
//! - Userinfo (`user:pass@host`) in upstream URL is rejected.
//! - Brokered secrets are loaded strictly by environment variable name (`secret_env`) — never
//!   stored as plaintext in the TOML file and never echoed in validation errors.

use crate::broker::{BrokerEntry, CredentialBroker};
use crate::gateway::{GatewayConfig, UpstreamTlsConfig};
use crate::mcp::{McpGateConfig, DEFAULT_MAX_TOOL_ARGS_BYTES};
use crate::persistence::BudgetPolicy;
use crate::scanner::{
    RuleProfile, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_JSON_DEPTH, DEFAULT_SCAN_TIMEOUT_MS,
};
use crate::telemetry::SiemFormat;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use veil_formal_model::{
    clamp_persistence_u64, PersistenceBudgetLimits, DEFAULT_WAL_COMPACT_BYTES,
    DEFAULT_WAL_WARN_BYTES, MAX_WAL_COMPACT_BYTES, MAX_WAL_WARN_BYTES, MIN_WAL_COMPACT_BYTES,
    MIN_WAL_WARN_BYTES,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyConfigFile {
    pub server: ServerSection,
    pub upstream: UpstreamSection,
    #[serde(default)]
    pub dlp: DlpSection,
    #[serde(default)]
    pub mcp: McpSection,
    #[serde(default)]
    pub persistence: PersistenceSection,
    #[serde(default)]
    pub telemetry: TelemetrySection,
    #[serde(default)]
    pub os_defense: OsDefenseSection,
    #[serde(default)]
    pub broker: Vec<BrokerSectionEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerSection {
    pub listen_addr: SocketAddr,
    pub local_auth_token_env: Option<String>,
    #[serde(default = "default_workload_id")]
    pub workload_id: String,
    #[serde(default)]
    pub reuse_port: bool,
    #[serde(default = "default_graceful_shutdown_secs")]
    pub graceful_shutdown_secs: u64,
    #[serde(default)]
    pub handoff_socket_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpstreamSection {
    pub base_url: String,
    pub id: Option<String>,
    pub ca_cert_pem_path: Option<PathBuf>,
    #[serde(default)]
    pub allow_insecure_http_loopback: bool,
    #[serde(default = "default_true")]
    pub reject_redirects: bool,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DlpSection {
    #[serde(default = "default_profile")]
    pub profile: RuleProfile,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_max_json_depth")]
    pub max_json_depth: usize,
    #[serde(default = "default_scan_timeout_ms")]
    pub scan_timeout_ms: u64,
    #[serde(default = "default_true")]
    pub require_json: bool,
    #[serde(default = "default_true")]
    pub inspect_responses: bool,
}

impl Default for DlpSection {
    fn default() -> Self {
        Self {
            profile: RuleProfile::GatewayStrict,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
            scan_timeout_ms: DEFAULT_SCAN_TIMEOUT_MS,
            require_json: true,
            inspect_responses: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpSection {
    #[serde(default)]
    pub enabled: bool,
    pub pin_store_path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub block_tool_poisoning: bool,
    #[serde(default = "default_true")]
    pub block_context_leak: bool,
    #[serde(default = "default_true")]
    pub block_destructive_sql: bool,
    #[serde(default)]
    pub lock_new_tools_after_pin: bool,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default = "default_max_tool_args_bytes")]
    pub max_tool_args_bytes: usize,
}

impl Default for McpSection {
    fn default() -> Self {
        Self {
            enabled: false,
            pin_store_path: None,
            block_tool_poisoning: true,
            block_context_leak: true,
            block_destructive_sql: true,
            lock_new_tools_after_pin: false,
            allowed_tools: Vec::new(),
            max_tool_args_bytes: DEFAULT_MAX_TOOL_ARGS_BYTES,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistenceSection {
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_true")]
    pub enable_stealth_and_budget: bool,
    #[serde(default)]
    pub exempt_dedup_lru_capacity: Option<u64>,
    #[serde(default)]
    pub persistent_max_exempt_artifacts: Option<u64>,
    #[serde(default)]
    pub persistent_max_exempt_artifact_bytes: Option<u64>,
    #[serde(default)]
    pub persistent_max_exempt_uuids: Option<u64>,
    #[serde(default)]
    pub persistent_max_exempt_uuid_bytes: Option<u64>,
    #[serde(default)]
    pub max_wal_entries: Option<u64>,
    #[serde(default)]
    pub wal_compact_bytes: Option<u64>,
    #[serde(default)]
    pub wal_warn_bytes: Option<u64>,
}

impl Default for PersistenceSection {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from("./veil-proxy-state"),
            enable_stealth_and_budget: true,
            exempt_dedup_lru_capacity: None,
            persistent_max_exempt_artifacts: None,
            persistent_max_exempt_artifact_bytes: None,
            persistent_max_exempt_uuids: None,
            persistent_max_exempt_uuid_bytes: None,
            max_wal_entries: None,
            wal_compact_bytes: None,
            wal_warn_bytes: None,
        }
    }
}

impl PersistenceSection {
    /// Resolve clamped `[persistence]` TOML budget overrides into a safe `BudgetPolicy`,
    /// returning human-readable warnings whenever any field was clamped or relaxed above
    /// its secure default.
    pub fn effective_budget_policy(&self) -> (BudgetPolicy, Vec<String>) {
        let mut policy = BudgetPolicy::default();
        let mut warnings = Vec::new();

        let mut apply_clamped = |name: &str,
                                 opt: Option<u64>,
                                 default: u64,
                                 min: u64,
                                 max: u64|
         -> Option<u64> {
            let raw = opt?;
            let (effective, was_clamped) = clamp_persistence_u64(raw, min, max);
            if was_clamped {
                warnings.push(format!(
                        "persistence.{name}={raw} clamped to safe range {min}..={max} (effective={effective})"
                    ));
            }
            if effective > default {
                warnings.push(format!(
                    "persistence.{name}={effective} relaxed above secure default {default}"
                ));
            }
            Some(effective)
        };

        if let Some(v) = apply_clamped(
            "exempt_dedup_lru_capacity",
            self.exempt_dedup_lru_capacity,
            PersistenceBudgetLimits::EXEMPT_DEDUP_LRU_CAP_DEFAULT,
            PersistenceBudgetLimits::EXEMPT_DEDUP_LRU_CAP_MIN,
            PersistenceBudgetLimits::EXEMPT_DEDUP_LRU_CAP_MAX,
        ) {
            policy.exempt_dedup_lru_capacity = v as usize;
        }
        if let Some(v) = apply_clamped(
            "persistent_max_exempt_artifacts",
            self.persistent_max_exempt_artifacts,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_DEFAULT,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MIN,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACTS_MAX,
        ) {
            policy.persistent_max_exempt_artifacts = v;
        }
        if let Some(v) = apply_clamped(
            "persistent_max_exempt_artifact_bytes",
            self.persistent_max_exempt_artifact_bytes,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACT_BYTES_DEFAULT,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACT_BYTES_MIN,
            PersistenceBudgetLimits::MAX_EXEMPT_ARTIFACT_BYTES_MAX,
        ) {
            policy.persistent_max_exempt_artifact_bytes = v;
        }
        if let Some(v) = apply_clamped(
            "persistent_max_exempt_uuids",
            self.persistent_max_exempt_uuids,
            PersistenceBudgetLimits::MAX_EXEMPT_UUIDS_DEFAULT,
            PersistenceBudgetLimits::MAX_EXEMPT_UUIDS_MIN,
            PersistenceBudgetLimits::MAX_EXEMPT_UUIDS_MAX,
        ) {
            policy.persistent_max_exempt_uuids = v;
        }
        if let Some(v) = apply_clamped(
            "persistent_max_exempt_uuid_bytes",
            self.persistent_max_exempt_uuid_bytes,
            PersistenceBudgetLimits::MAX_EXEMPT_UUID_BYTES_DEFAULT,
            PersistenceBudgetLimits::MAX_EXEMPT_UUID_BYTES_MIN,
            PersistenceBudgetLimits::MAX_EXEMPT_UUID_BYTES_MAX,
        ) {
            policy.persistent_max_exempt_uuid_bytes = v;
        }
        if let Some(v) = apply_clamped(
            "max_wal_entries",
            self.max_wal_entries,
            PersistenceBudgetLimits::MAX_WAL_ENTRIES_DEFAULT,
            PersistenceBudgetLimits::MAX_WAL_ENTRIES_MIN,
            PersistenceBudgetLimits::MAX_WAL_ENTRIES_MAX,
        ) {
            policy.max_wal_entries = v as usize;
        }
        if let Some(v) = apply_clamped(
            "wal_compact_bytes",
            self.wal_compact_bytes,
            DEFAULT_WAL_COMPACT_BYTES,
            MIN_WAL_COMPACT_BYTES,
            MAX_WAL_COMPACT_BYTES,
        ) {
            policy.wal_compact_bytes = v;
        }
        if let Some(v) = apply_clamped(
            "wal_warn_bytes",
            self.wal_warn_bytes,
            DEFAULT_WAL_WARN_BYTES,
            MIN_WAL_WARN_BYTES,
            MAX_WAL_WARN_BYTES,
        ) {
            policy.wal_warn_bytes = v;
        }

        let min_warn_for_compact = policy
            .wal_compact_bytes
            .saturating_add(64 * 1024)
            .min(MAX_WAL_WARN_BYTES);
        if policy.wal_warn_bytes < min_warn_for_compact {
            let prev = policy.wal_warn_bytes;
            policy.wal_warn_bytes = min_warn_for_compact;
            warnings.push(format!(
                "persistence.wal_warn_bytes={prev} raised to {min_warn_for_compact} to stay at least 64 KiB above wal_compact_bytes={}",
                policy.wal_compact_bytes
            ));
        }

        (policy, warnings)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelemetrySection {
    pub siem_log_path: Option<PathBuf>,
    #[serde(default = "default_siem_format")]
    pub siem_format: SiemFormat,
}

impl Default for TelemetrySection {
    fn default() -> Self {
        Self {
            siem_log_path: None,
            siem_format: SiemFormat::OtelJson,
        }
    }
}

fn default_siem_format() -> SiemFormat {
    SiemFormat::OtelJson
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OsDefenseSection {
    pub policy_path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub require_signed_policy: bool,
    #[serde(default = "default_preferred_linux_backend")]
    pub preferred_linux_backend: String,
    #[serde(default = "default_aegis_mode")]
    pub aegis_mode: String,
    #[serde(default)]
    pub owner_public_key_path: Option<PathBuf>,
    #[serde(default)]
    pub policy_pin_manifest_path: Option<PathBuf>,
    #[serde(default)]
    pub agents_md_path: Option<PathBuf>,
    #[serde(default)]
    pub presign_manifest_path: Option<PathBuf>,
    #[serde(default)]
    pub presign_public_key_path: Option<PathBuf>,
    #[serde(default = "default_presign_min_epoch")]
    pub presign_min_epoch: u64,
    #[serde(default)]
    pub lure_evidence_jsonl_path: Option<PathBuf>,
    #[serde(default)]
    pub lure_expected_canary_path: Option<String>,
    #[serde(default = "default_true")]
    pub enable_fabric_killswitch: bool,
    #[serde(default = "default_killswitch_session_id")]
    pub killswitch_target_session_id: String,
}

impl Default for OsDefenseSection {
    fn default() -> Self {
        Self {
            policy_path: None,
            require_signed_policy: true,
            preferred_linux_backend: default_preferred_linux_backend(),
            aegis_mode: default_aegis_mode(),
            owner_public_key_path: None,
            policy_pin_manifest_path: None,
            agents_md_path: None,
            presign_manifest_path: None,
            presign_public_key_path: None,
            presign_min_epoch: default_presign_min_epoch(),
            lure_evidence_jsonl_path: None,
            lure_expected_canary_path: None,
            enable_fabric_killswitch: true,
            killswitch_target_session_id: default_killswitch_session_id(),
        }
    }
}

fn default_presign_min_epoch() -> u64 {
    1
}

fn default_killswitch_session_id() -> String {
    "default-session".to_string()
}

fn default_preferred_linux_backend() -> String {
    "sandlock".to_string()
}

fn default_aegis_mode() -> String {
    "audit_only_notify".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrokerSectionEntry {
    pub handle: String,
    #[serde(default = "default_auth_header")]
    pub header_name: String,
    #[serde(default = "default_bearer_prefix")]
    pub header_prefix: String,
    /// Name of the environment variable holding the real secret (never inline plaintext).
    pub secret_env: String,
    pub allowed_upstream: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_workload_id() -> String {
    "default-workload".to_string()
}
fn default_graceful_shutdown_secs() -> u64 {
    5
}
fn default_profile() -> RuleProfile {
    RuleProfile::GatewayStrict
}
fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}
fn default_max_json_depth() -> usize {
    DEFAULT_MAX_JSON_DEPTH
}
fn default_scan_timeout_ms() -> u64 {
    DEFAULT_SCAN_TIMEOUT_MS
}
fn default_max_tool_args_bytes() -> usize {
    DEFAULT_MAX_TOOL_ARGS_BYTES
}
fn default_connect_timeout_ms() -> u64 {
    5_000
}
fn default_request_timeout_ms() -> u64 {
    30_000
}
fn default_state_dir() -> PathBuf {
    PathBuf::from("./veil-proxy-state")
}
fn default_auth_header() -> String {
    "authorization".to_string()
}
fn default_bearer_prefix() -> String {
    "Bearer ".to_string()
}

impl ProxyConfigFile {
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .map_err(|e| anyhow!("failed to read config {}: {e}", path.display()))?;
        Self::parse_toml(&raw)
    }

    pub fn parse_toml(raw: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(raw).map_err(|_| anyhow!("invalid TOML config syntax"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if !self.server.listen_addr.ip().is_loopback() {
            return Err(anyhow!(
                "refusing non-loopback listen_addr {}",
                self.server.listen_addr
            ));
        }
        crate::persistence::validate_target_workload_id(&self.server.workload_id)?;
        validate_upstream_url(
            &self.upstream.base_url,
            self.upstream.allow_insecure_http_loopback,
        )?;
        if self.dlp.max_body_bytes == 0 || self.dlp.max_json_depth == 0 {
            return Err(anyhow!("dlp limits must be positive"));
        }
        match self.os_defense.preferred_linux_backend.as_str() {
            "sandlock" | "ebpf_lsm" | "isolated" => {}
            other => {
                return Err(anyhow!(
                    "unsupported os_defense.preferred_linux_backend `{other}`"
                ));
            }
        }
        match self.os_defense.aegis_mode.as_str() {
            "audit_only_notify" | "enforce_pf_existing_anchor" => {}
            other => {
                return Err(anyhow!("unsupported os_defense.aegis_mode `{other}`"));
            }
        }
        Ok(())
    }

    pub fn into_runtime_parts(&self) -> Result<(GatewayConfig, McpGateConfig, CredentialBroker)> {
        self.validate()?;
        let upstream_id = self
            .upstream
            .id
            .clone()
            .unwrap_or_else(|| self.upstream.base_url.clone());

        let local_auth_token = match &self.server.local_auth_token_env {
            Some(env_name) => {
                let val = std::env::var(env_name).map_err(|_| {
                    anyhow!("required local_auth_token_env `{env_name}` is not set")
                })?;
                if val.is_empty() {
                    return Err(anyhow!(
                        "required local_auth_token_env `{env_name}` is empty"
                    ));
                }
                Some(val)
            }
            None => None,
        };

        let custom_ca_pem =
            match &self.upstream.ca_cert_pem_path {
                Some(path) => Some(fs::read(path).map_err(|e| {
                    anyhow!("failed to read upstream CA PEM {}: {e}", path.display())
                })?),
                None => None,
            };

        let mut broker = CredentialBroker::new();
        for entry in &self.broker {
            if let Ok(secret) = std::env::var(&entry.secret_env) {
                if !secret.is_empty() {
                    broker.register_credential(BrokerEntry::new(
                        entry.handle.clone(),
                        entry.header_name.clone(),
                        entry.header_prefix.clone(),
                        secret,
                        entry
                            .allowed_upstream
                            .clone()
                            .unwrap_or_else(|| upstream_id.clone()),
                    ));
                }
            }
        }

        let (budget_policy, _budget_warnings) = self.persistence.effective_budget_policy();

        let gw_cfg = GatewayConfig {
            listen_addr: self.server.listen_addr,
            upstream_base_url: self.upstream.base_url.trim_end_matches('/').to_string(),
            upstream_id,
            local_auth_token,
            require_json: self.dlp.require_json,
            enable_stealth_and_budget: self.persistence.enable_stealth_and_budget,
            workload_id: self.server.workload_id.clone(),
            inspect_responses: self.dlp.inspect_responses,
            tls: UpstreamTlsConfig {
                custom_ca_pem,
                reject_redirects: self.upstream.reject_redirects,
                connect_timeout: Duration::from_millis(self.upstream.connect_timeout_ms),
                request_timeout: Duration::from_millis(self.upstream.request_timeout_ms),
            },
            budget_policy,
            allow_synthetic_clock_for_tests: false,
        };

        let mcp_cfg = McpGateConfig {
            enabled: self.mcp.enabled,
            pin_store_path: self
                .mcp
                .pin_store_path
                .clone()
                .or_else(|| Some(self.persistence.state_dir.join("mcp-pins.json"))),
            block_tool_poisoning: self.mcp.block_tool_poisoning,
            block_context_leak: self.mcp.block_context_leak,
            block_destructive_sql: self.mcp.block_destructive_sql,
            inspect_responses: self.dlp.inspect_responses,
            lock_new_tools_after_pin: self.mcp.lock_new_tools_after_pin,
            allowed_tools: self.mcp.allowed_tools.clone(),
            max_tool_args_bytes: self.mcp.max_tool_args_bytes,
        };

        Ok((gw_cfg, mcp_cfg, broker))
    }
}

pub fn validate_upstream_url(url: &str, allow_insecure_http_loopback: bool) -> Result<()> {
    let uri: http::Uri = url
        .parse()
        .map_err(|_| anyhow!("invalid upstream_base_url"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("upstream_base_url missing scheme"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("upstream_base_url missing authority"))?;
    veil_formal_model::validate_upstream_url_parts(
        scheme,
        authority.as_str(),
        authority.host(),
        allow_insecure_http_loopback,
    )
    .map_err(|reason| anyhow!("{reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_bind_and_plaintext_remote_upstream() {
        let bad_bind = r#"
[server]
listen_addr = "0.0.0.0:18080"
[upstream]
base_url = "https://api.example.invalid"
"#;
        assert!(ProxyConfigFile::parse_toml(bad_bind).is_err());

        let bad_http = r#"
[server]
listen_addr = "127.0.0.1:18080"
[upstream]
base_url = "http://api.example.invalid"
allow_insecure_http_loopback = true
"#;
        assert!(ProxyConfigFile::parse_toml(bad_http).is_err());

        let good_https = r#"
[server]
listen_addr = "127.0.0.1:18080"
[upstream]
base_url = "https://127.0.0.1:19443"
[mcp]
enabled = true
"#;
        let parsed = ProxyConfigFile::parse_toml(good_https).unwrap();
        assert!(parsed.mcp.enabled);
    }

    #[test]
    fn persistence_budget_toml_clamps_out_of_range_and_warns_on_relaxation() {
        // Defaults produce zero warnings and keep exact secure defaults.
        let default_toml = r#"
[server]
listen_addr = "127.0.0.1:18080"
[upstream]
base_url = "https://127.0.0.1:19443"
"#;
        let def_cfg = ProxyConfigFile::parse_toml(default_toml).unwrap();
        let (def_pol, def_warns) = def_cfg.persistence.effective_budget_policy();
        assert!(def_warns.is_empty());
        assert_eq!(def_pol.exempt_dedup_lru_capacity, 256);
        assert_eq!(def_pol.persistent_max_exempt_artifacts, 544);
        assert_eq!(def_pol.persistent_max_exempt_artifact_bytes, 32_768);
        assert_eq!(def_pol.persistent_max_exempt_uuids, 1_200);
        assert_eq!(def_pol.persistent_max_exempt_uuid_bytes, 45_056);
        assert_eq!(def_pol.max_wal_entries, 4_096);
        assert_eq!(def_pol.wal_compact_bytes, DEFAULT_WAL_COMPACT_BYTES);
        assert_eq!(def_pol.wal_warn_bytes, DEFAULT_WAL_WARN_BYTES);

        // Stricter-than-default values within range produce zero warnings.
        let strict_toml = r#"
[server]
listen_addr = "127.0.0.1:18080"
[upstream]
base_url = "https://127.0.0.1:19443"
[persistence]
exempt_dedup_lru_capacity = 0
persistent_max_exempt_artifacts = 128
persistent_max_exempt_artifact_bytes = 8192
persistent_max_exempt_uuids = 256
persistent_max_exempt_uuid_bytes = 16384
max_wal_entries = 1024
wal_compact_bytes = 131072
wal_warn_bytes = 262144
"#;
        let strict_cfg = ProxyConfigFile::parse_toml(strict_toml).unwrap();
        let (strict_pol, strict_warns) = strict_cfg.persistence.effective_budget_policy();
        assert!(strict_warns.is_empty());
        assert_eq!(strict_pol.exempt_dedup_lru_capacity, 0);
        assert_eq!(strict_pol.persistent_max_exempt_artifacts, 128);
        assert_eq!(strict_pol.max_wal_entries, 1024);
        assert_eq!(strict_pol.wal_compact_bytes, 131_072);
        assert_eq!(strict_pol.wal_warn_bytes, 262_144);

        // Extreme values clamp into safe upper/lower bounds and emit warnings; plumbed into GatewayConfig.
        let extreme_toml = r#"
[server]
listen_addr = "127.0.0.1:18080"
[upstream]
base_url = "https://127.0.0.1:19443"
[persistence]
exempt_dedup_lru_capacity = 999999
persistent_max_exempt_artifacts = 1
persistent_max_exempt_artifact_bytes = 9999999
persistent_max_exempt_uuids = 999999
persistent_max_exempt_uuid_bytes = 10
max_wal_entries = 999999
wal_compact_bytes = 999999999
wal_warn_bytes = 100
"#;
        let ext_cfg = ProxyConfigFile::parse_toml(extreme_toml).unwrap();
        let (ext_pol, ext_warns) = ext_cfg.persistence.effective_budget_policy();
        assert_eq!(ext_pol.exempt_dedup_lru_capacity, 4_096);
        assert_eq!(ext_pol.persistent_max_exempt_artifacts, 64);
        assert_eq!(ext_pol.persistent_max_exempt_artifact_bytes, 262_144);
        assert_eq!(ext_pol.persistent_max_exempt_uuids, 8_192);
        assert_eq!(ext_pol.persistent_max_exempt_uuid_bytes, 4_096);
        assert_eq!(ext_pol.max_wal_entries, 65_536);
        assert_eq!(ext_pol.wal_compact_bytes, MAX_WAL_COMPACT_BYTES);
        assert_eq!(ext_pol.wal_warn_bytes, MAX_WAL_COMPACT_BYTES + 64 * 1024);
        assert!(ext_warns.iter().any(|w| w.contains("clamped")));
        assert!(ext_warns.iter().any(|w| w.contains("relaxed")));
        assert!(ext_warns
            .iter()
            .any(|w| w.contains("wal_warn_bytes") && w.contains("wal_compact_bytes")));

        let (gw_cfg, _, _) = ext_cfg.into_runtime_parts().unwrap();
        assert_eq!(gw_cfg.budget_policy, ext_pol);
        assert!(
            !gw_cfg.allow_synthetic_clock_for_tests,
            "production TOML config must NEVER enable synthetic clock header"
        );
    }
}
