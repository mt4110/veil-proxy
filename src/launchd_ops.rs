//! macOS `launchd` LaunchAgent lifecycle management, XML-safe plist rendering/validation,
//! Spotlight/Time Machine log-directory hygiene, and bounded log rotation (`Lv 43`).
//!
//! Security boundaries:
//! - Defaults to least-privilege non-root LaunchAgent (`~/Library/LaunchAgents/<label>.plist`).
//! - Enforces strict `com.veil.` label allowlisting (`[A-Za-z0-9._-]+`, no path traversal).
//! - Rejects non-loopback socket activation bindings fail-closed via structural plist parsing.
//! - Uses `O_NOFOLLOW`, bounded single-FD reads, and `create_new` + `rename` atomic writes.
//! - Mutations (`install`, `reload`, `uninstall`) default to dry-run and require explicit
//!   `--apply` to invoke `launchctl` or write under `~/Library/LaunchAgents/`.

use anyhow::{anyhow, Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub const MAX_PLIST_BYTES: u64 = 256 * 1024;
const MAX_XML_DEPTH: usize = 32;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchdRole {
    /// Mac mini always-on hub (socket activation + L2 UDS + BFT audit rotation)
    Hub,
    /// MacBook mobile workstation agent gateway (least-privilege user LaunchAgent)
    Agent,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchdProfileSpec {
    pub role: LaunchdRole,
    pub label: String,
    pub binary_path: PathBuf,
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub log_dir: PathBuf,
    pub listen_addr: SocketAddr,
    pub handoff_socket: PathBuf,
    pub l2_alert_uds: Option<PathBuf>,
    pub throttle_interval_secs: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchdValidationReport {
    pub label: String,
    pub plist_path: String,
    pub plutil_checked: bool,
    pub plutil_ok: bool,
    pub checks_passed: Vec<String>,
    pub errors: Vec<String>,
    pub valid: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogRotationReport {
    pub log_dir: String,
    pub rotated_files: Vec<String>,
    pub skipped_files: Vec<String>,
    pub max_bytes: u64,
    pub keep_generations: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchdActionReport {
    pub action: String,
    pub label: String,
    pub applied: bool,
    pub plist_path: String,
    pub commands: Vec<String>,
    pub detail: String,
}

pub fn validate_veil_label(label: &str) -> Result<()> {
    if !label.starts_with("com.veil.") || label.len() > 96 || label.contains("..") {
        return Err(anyhow!(
            "launchd label must start with `com.veil.`, be <= 96 chars, and contain no `..`: {label}"
        ));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(anyhow!(
            "launchd label contains invalid characters: {label}"
        ));
    }
    Ok(())
}

fn contains_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f) || s.chars().any(|c| c.is_control())
}

fn validate_safe_absolute_path(name: &str, path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(anyhow!(
            "{name} must be an absolute path: {}",
            path.display()
        ));
    }
    let s = path
        .to_str()
        .ok_or_else(|| anyhow!("{name} must be valid UTF-8"))?;
    if contains_control_chars(s) {
        return Err(anyhow!("{name} contains forbidden control characters"));
    }
    Ok(())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn validate_spec(spec: &LaunchdProfileSpec) -> Result<()> {
    validate_veil_label(&spec.label)?;
    if !spec.listen_addr.ip().is_loopback() {
        return Err(anyhow!(
            "refusing non-loopback launchd socket activation address {}",
            spec.listen_addr
        ));
    }
    if spec.listen_addr.port() == 0 {
        return Err(anyhow!(
            "launchd socket activation requires an explicit non-zero port"
        ));
    }
    if spec.throttle_interval_secs == 0 || spec.throttle_interval_secs > 300 {
        return Err(anyhow!("throttle_interval_secs must be in 1..=300"));
    }
    for (name, path) in [
        ("binary_path", &spec.binary_path),
        ("config_path", &spec.config_path),
        ("state_dir", &spec.state_dir),
        ("log_dir", &spec.log_dir),
        ("handoff_socket", &spec.handoff_socket),
    ] {
        validate_safe_absolute_path(name, path)?;
    }
    if let Some(uds) = &spec.l2_alert_uds {
        validate_safe_absolute_path("l2_alert_uds", uds)?;
    }
    Ok(())
}

/// Render a hardened, XML-escaped macOS LaunchAgent plist.
///
/// Key hardening properties:
/// - `KeepAlive -> SuccessfulExit = false` (auto-recovers on crash / `SIGKILL`, respects clean stop)
/// - `Umask = 63` (`0o077`, owner-only files by default)
/// - `Sockets.veil_proxy_http` bound strictly to loopback (`127.0.0.1` / `::1`)
/// - `LimitLoadToSessionType`: `["Aqua", "Background"]` for hub (supports `launchctl bootstrap gui/<uid>`
///   on logged-in macOS hosts as well as headless `user/<uid>` background sessions) and `"Aqua"` for agent.
pub fn render_launchd_plist(spec: &LaunchdProfileSpec) -> Result<String> {
    validate_spec(spec)?;
    let sock_family = if spec.listen_addr.is_ipv6() {
        "IPv6"
    } else {
        "IPv4"
    };
    let sock_node = spec.listen_addr.ip().to_string();
    let stdout_log = spec.log_dir.join(format!("{}.stdout.log", spec.label));
    let stderr_log = spec.log_dir.join(format!("{}.stderr.log", spec.label));

    let mut args = vec![
        spec.binary_path.to_string_lossy().into_owned(),
        "serve".to_owned(),
        "--config".to_owned(),
        spec.config_path.to_string_lossy().into_owned(),
        "--handoff-socket".to_owned(),
        spec.handoff_socket.to_string_lossy().into_owned(),
    ];
    if let Some(uds) = &spec.l2_alert_uds {
        args.push("--l2-alert-uds".to_owned());
        args.push(uds.to_string_lossy().into_owned());
    }
    let args_xml: String = args
        .iter()
        .map(|a| format!("    <string>{}</string>\n", xml_escape(a)))
        .collect();

    let session_type_xml = match spec.role {
        LaunchdRole::Hub => concat!(
            "  <key>LimitLoadToSessionType</key>\n",
            "  <array>\n",
            "    <string>Aqua</string>\n",
            "    <string>Background</string>\n",
            "  </array>\n"
        ),
        LaunchdRole::Agent => "  <key>LimitLoadToSessionType</key><string>Aqua</string>\n",
    };

    Ok(format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "  <key>Label</key><string>{label}</string>\n",
            "{session_type_xml}",
            "  <key>ProgramArguments</key>\n",
            "  <array>\n",
            "{args_xml}",
            "  </array>\n",
            "  <key>WorkingDirectory</key><string>{state_dir}</string>\n",
            "  <key>StandardOutPath</key><string>{stdout_log}</string>\n",
            "  <key>StandardErrorPath</key><string>{stderr_log}</string>\n",
            "  <key>Umask</key><integer>63</integer>\n",
            "  <key>RunAtLoad</key><true/>\n",
            "  <key>KeepAlive</key>\n",
            "  <dict>\n",
            "    <key>SuccessfulExit</key><false/>\n",
            "  </dict>\n",
            "  <key>ThrottleInterval</key><integer>{throttle}</integer>\n",
            "  <key>ProcessType</key><string>Background</string>\n",
            "  <key>Sockets</key>\n",
            "  <dict>\n",
            "    <key>veil_proxy_http</key>\n",
            "    <dict>\n",
            "      <key>SockType</key><string>stream</string>\n",
            "      <key>SockFamily</key><string>{sock_family}</string>\n",
            "      <key>SockNodeName</key><string>{sock_node}</string>\n",
            "      <key>SockServiceName</key><string>{port}</string>\n",
            "    </dict>\n",
            "  </dict>\n",
            "</dict>\n",
            "</plist>\n"
        ),
        label = xml_escape(&spec.label),
        session_type_xml = session_type_xml,
        args_xml = args_xml,
        state_dir = xml_escape(&spec.state_dir.to_string_lossy()),
        stdout_log = xml_escape(&stdout_log.to_string_lossy()),
        stderr_log = xml_escape(&stderr_log.to_string_lossy()),
        throttle = spec.throttle_interval_secs,
        sock_family = sock_family,
        sock_node = xml_escape(&sock_node),
        port = spec.listen_addr.port(),
    ))
}

fn unique_tmp_suffix() -> String {
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0u8; 8];
    let rng = SystemRandom::new();
    if rng.fill(&mut rnd).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        rnd = nanos.to_le_bytes();
    }
    format!("{}.{}.{}", std::process::id(), seq, hex::encode(rnd))
}

/// Read a regular non-symlink file from a single `O_NOFOLLOW` descriptor with a strict byte cap.
fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("stat file {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(anyhow!(
            "refusing symlink or non-regular file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts
        .open(path)
        .with_context(|| format!("open file {}", path.display()))?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(anyhow!("refusing non-regular file {}", path.display()));
    }
    if fmeta.len() > max_bytes {
        return Err(anyhow!(
            "file {} exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("read file {}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(anyhow!(
            "file {} exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    Ok(buf)
}

/// Atomically write a plist file (`0644`) using `create_new` + `O_NOFOLLOW` + `sync_all` + `rename`,
/// refusing symlink parent directories or symlink destination paths.
pub fn write_plist_atomic(dst: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(anyhow!(
                    "refusing symlink or non-directory parent {}",
                    parent.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
        }
        Err(e) => return Err(e.into()),
    }
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(anyhow!(
            "refusing symlink or non-directory parent {}",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(anyhow!(
                "refusing to overwrite symlink or non-regular plist {}",
                dst.display()
            ));
        }
    }
    let name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid plist filename {}", dst.display()))?;
    let tmp = parent.join(format!(".{name}.{}.tmp", unique_tmp_suffix()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    let mut file = opts
        .open(&tmp)
        .with_context(|| format!("create temp plist {}", tmp.display()))?;
    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// Ensure a state/log directory is owner-only (`0700`), not a symlink, excluded from Spotlight
/// (`.metadata_never_index`), and excluded from Time Machine on macOS (`tmutil addexclusion`).
pub fn harden_service_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(anyhow!(
                    "refusing symlink or non-directory service dir {}",
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                let mut b = fs::DirBuilder::new();
                b.recursive(true).mode(0o700);
                b.create(dir)?;
            }
            #[cfg(not(unix))]
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(anyhow!(
            "refusing symlink or non-directory service dir {}",
            dir.display()
        ));
    }
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;

    let no_index = dir.join(".metadata_never_index");
    if let Ok(m) = fs::symlink_metadata(&no_index) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err(anyhow!(
                "refusing symlink .metadata_never_index at {}",
                no_index.display()
            ));
        }
    } else {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let f = opts.open(&no_index)?;
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/tmutil").exists() {
            let _ = Command::new("/usr/bin/tmutil")
                .arg("addexclusion")
                .arg("--")
                .arg(dir)
                .output();
        }
    }
    Ok(())
}

/// Strip XML `<!-- ... -->` comments strictly (rejecting unclosed comments).
fn strip_xml_comments(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 4..];
        let Some(end) = after_open.find("-->") else {
            return Err(anyhow!("unclosed XML comment in plist"));
        };
        rest = &after_open[end + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

fn unescape_xml(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            return Err(anyhow!("unterminated XML entity in plist"));
        };
        let ent = &after[..semi];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                let cp = u32::from_str_radix(&ent[2..], 16)
                    .map_err(|_| anyhow!("invalid hex XML entity &{ent};"))?;
                let ch = char::from_u32(cp)
                    .ok_or_else(|| anyhow!("invalid Unicode scalar in &{ent};"))?;
                out.push(ch);
            }
            _ if ent.starts_with('#') => {
                let cp = ent[1..]
                    .parse::<u32>()
                    .map_err(|_| anyhow!("invalid decimal XML entity &{ent};"))?;
                let ch = char::from_u32(cp)
                    .ok_or_else(|| anyhow!("invalid Unicode scalar in &{ent};"))?;
                out.push(ch);
            }
            _ => return Err(anyhow!("unsupported XML entity &{ent};")),
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

struct XmlPlistParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlPlistParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rem(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() && bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn skip_prolog(&mut self) -> Result<()> {
        loop {
            self.skip_ws();
            let rem = self.rem();
            if rem.starts_with("<?") {
                let end = rem
                    .find("?>")
                    .ok_or_else(|| anyhow!("unclosed XML processing instruction"))?;
                self.pos += end + 2;
            } else if rem.starts_with("<!DOCTYPE") {
                let end = rem
                    .find('>')
                    .ok_or_else(|| anyhow!("unclosed DOCTYPE declaration"))?;
                self.pos += end + 1;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn read_tag(&mut self) -> Result<(String, bool, bool)> {
        self.skip_ws();
        let rem = self.rem();
        if !rem.starts_with('<') {
            return Err(anyhow!("expected XML tag at byte offset {}", self.pos));
        }
        let end = rem
            .find('>')
            .ok_or_else(|| anyhow!("unclosed XML tag at byte offset {}", self.pos))?;
        let inner = rem[1..end].trim();
        self.pos += end + 1;
        if let Some(closing) = inner.strip_prefix('/') {
            let name = closing.trim().to_owned();
            return Ok((name, true, false));
        }
        let self_closing = inner.ends_with('/');
        let body = if self_closing {
            inner[..inner.len() - 1].trim()
        } else {
            inner
        };
        let name = body
            .split_whitespace()
            .next()
            .ok_or_else(|| anyhow!("empty XML tag"))?
            .to_owned();
        Ok((name, false, self_closing))
    }

    fn read_text_until_close(&mut self, expected_tag: &str) -> Result<String> {
        let rem = self.rem();
        let close_needle = format!("</{expected_tag}>");
        let end = rem
            .find(&close_needle)
            .ok_or_else(|| anyhow!("missing closing </{expected_tag}> tag"))?;
        let raw_text = &rem[..end];
        if raw_text.contains('<') {
            return Err(anyhow!("unexpected nested tag inside <{expected_tag}>"));
        }
        self.pos += end + close_needle.len();
        unescape_xml(raw_text)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_XML_DEPTH {
            return Err(anyhow!("plist XML nesting exceeds max depth"));
        }
        let (tag, is_close, self_closing) = self.read_tag()?;
        if is_close {
            return Err(anyhow!("unexpected closing tag </{tag}>"));
        }
        match tag.as_str() {
            "true" => {
                if !self_closing {
                    let text = self.read_text_until_close("true")?;
                    if !text.trim().is_empty() {
                        return Err(anyhow!("<true> must be empty"));
                    }
                }
                Ok(Value::Bool(true))
            }
            "false" => {
                if !self_closing {
                    let text = self.read_text_until_close("false")?;
                    if !text.trim().is_empty() {
                        return Err(anyhow!("<false> must be empty"));
                    }
                }
                Ok(Value::Bool(false))
            }
            "string" => {
                if self_closing {
                    Ok(Value::String(String::new()))
                } else {
                    Ok(Value::String(self.read_text_until_close("string")?))
                }
            }
            "integer" => {
                if self_closing {
                    return Err(anyhow!("empty <integer/> element"));
                }
                let text = self.read_text_until_close("integer")?;
                let n: i64 = text
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("invalid <integer> value: {}", text.trim()))?;
                Ok(Value::Number(Number::from(n)))
            }
            "real" => {
                if self_closing {
                    return Err(anyhow!("empty <real/> element"));
                }
                let text = self.read_text_until_close("real")?;
                let f: f64 = text
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("invalid <real> value: {}", text.trim()))?;
                let num = Number::from_f64(f)
                    .ok_or_else(|| anyhow!("non-finite <real> value in plist"))?;
                Ok(Value::Number(num))
            }
            "array" => {
                if self_closing {
                    return Ok(Value::Array(Vec::new()));
                }
                let mut items = Vec::new();
                loop {
                    self.skip_ws();
                    if self.rem().starts_with("</array>") {
                        self.pos += "</array>".len();
                        break;
                    }
                    items.push(self.parse_value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            "dict" => {
                if self_closing {
                    return Ok(Value::Object(Map::new()));
                }
                let mut map = Map::new();
                loop {
                    self.skip_ws();
                    if self.rem().starts_with("</dict>") {
                        self.pos += "</dict>".len();
                        break;
                    }
                    let (ktag, kclose, kself) = self.read_tag()?;
                    if kclose || kself || ktag != "key" {
                        return Err(anyhow!("expected <key> in <dict>, found <{ktag}>"));
                    }
                    let key = self.read_text_until_close("key")?;
                    if map.contains_key(&key) {
                        return Err(anyhow!("duplicate plist <dict> key: {key}"));
                    }
                    let val = self.parse_value(depth + 1)?;
                    map.insert(key, val);
                }
                Ok(Value::Object(map))
            }
            other => Err(anyhow!("unsupported plist XML element <{other}>")),
        }
    }
}

/// Pure-Rust strict XML plist parser (strips XML comments and validates tag structure).
fn parse_xml_plist_to_json(xml: &str) -> Result<Value> {
    let cleaned = strip_xml_comments(xml)?;
    let mut parser = XmlPlistParser::new(&cleaned);
    parser.skip_prolog()?;
    let (root_tag, is_close, self_closing) = parser.read_tag()?;
    if is_close || self_closing || root_tag != "plist" {
        return Err(anyhow!("expected root <plist> element"));
    }
    let val = parser.parse_value(0)?;
    let (end_tag, end_close, _) = parser.read_tag()?;
    if !end_close || end_tag != "plist" {
        return Err(anyhow!("expected closing </plist> tag"));
    }
    parser.skip_ws();
    if !parser.rem().is_empty() {
        return Err(anyhow!("unexpected trailing content after </plist>"));
    }
    Ok(val)
}

#[cfg(target_os = "macos")]
fn convert_plist_bytes_via_plutil(bytes: &[u8]) -> Result<Value> {
    let mut child = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("execute /usr/bin/plutil -convert json -o - -")?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("failed to open stdin for plutil"))?;
    let output = std::thread::scope(|s| -> Result<std::process::Output> {
        let writer = s.spawn(move || -> std::io::Result<()> {
            stdin.write_all(bytes)?;
            stdin.flush()?;
            drop(stdin);
            Ok(())
        });
        let out = child
            .wait_with_output()
            .context("wait for /usr/bin/plutil")?;
        let _ = writer.join();
        Ok(out)
    })?;
    if !output.status.success() {
        let msg = String::from_utf8_lossy(&output.stdout);
        let err = String::from_utf8_lossy(&output.stderr);
        let detail = if !err.trim().is_empty() {
            err.trim().to_owned()
        } else {
            msg.trim().to_owned()
        };
        return Err(anyhow!("plutil -convert json failed: {detail}"));
    }
    let val: Value =
        serde_json::from_slice(&output.stdout).context("parse JSON emitted by plutil")?;
    Ok(val)
}

fn validate_socket_entry(
    sock_name: &str,
    entry: &Value,
    loopback_nodes: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    let Some(obj) = entry.as_object() else {
        errors.push(format!(
            "Sockets.{sock_name} must be a dictionary of socket options"
        ));
        return;
    };
    if obj.contains_key("SockPathName") {
        errors.push(format!(
            "Sockets.{sock_name} uses SockPathName instead of loopback SockNodeName"
        ));
        return;
    }
    match obj.get("SockNodeName").and_then(Value::as_str) {
        Some(node) if node == "127.0.0.1" || node == "::1" => {
            loopback_nodes.push(format!("{sock_name}={node}"));
        }
        Some(node) => {
            errors.push(format!(
                "non-loopback SockNodeName rejected in Sockets.{sock_name}: {node}"
            ));
        }
        None => {
            errors.push(format!(
                "missing SockNodeName in Sockets.{sock_name} stanza"
            ));
        }
    }
    match obj.get("SockServiceName").and_then(Value::as_str) {
        Some(port_str) => match port_str.parse::<u16>() {
            Ok(port) if port >= 1 && port_str == port.to_string() => {}
            _ => {
                errors.push(format!(
                    "invalid SockServiceName in Sockets.{sock_name}: expected port string in 1..=65535, got {port_str:?}"
                ));
            }
        },
        None => {
            errors.push(format!(
                "missing string SockServiceName in Sockets.{sock_name} stanza"
            ));
        }
    }
}

const ALLOWED_TOP_LEVEL_KEYS: &[&str] = &[
    "Label",
    "LimitLoadToSessionType",
    "ProgramArguments",
    "WorkingDirectory",
    "StandardOutPath",
    "StandardErrorPath",
    "Umask",
    "RunAtLoad",
    "KeepAlive",
    "ThrottleInterval",
    "ProcessType",
    "Sockets",
];

fn validate_plist_value(
    root: &Value,
    plist_path: &Path,
    plutil_checked: bool,
    plutil_ok: bool,
    mut checks_passed: Vec<String>,
    mut errors: Vec<String>,
) -> LaunchdValidationReport {
    let mut label = String::new();
    let Some(dict) = root.as_object() else {
        errors.push("plist root must be a dictionary".to_owned());
        return LaunchdValidationReport {
            label,
            plist_path: plist_path.display().to_string(),
            plutil_checked,
            plutil_ok,
            checks_passed,
            valid: false,
            errors,
        };
    };

    // 0. Strict top-level key allowlist (rejects Program, EnvironmentVariables, UserName,
    // GroupName, RootDirectory, InetdCompatibility, StartCalendarInterval, WatchPaths,
    // QueueDirectories, and any other unapproved launchd directives fail-closed).
    for key in dict.keys() {
        if !ALLOWED_TOP_LEVEL_KEYS.contains(&key.as_str()) {
            errors.push(format!("disallowed top-level plist key rejected: {key}"));
        }
    }

    // 1. Label
    match dict.get("Label").and_then(Value::as_str) {
        Some(l) => {
            label = l.to_owned();
            if let Err(err) = validate_veil_label(l) {
                errors.push(err.to_string());
            } else {
                checks_passed.push(format!("label_allowed:{l}"));
            }
        }
        None => errors.push("missing string Label".to_owned()),
    }

    // 2. Sockets.*.SockNodeName (every socket entry must be strictly loopback)
    match dict.get("Sockets").and_then(Value::as_object) {
        Some(sockets) if !sockets.is_empty() => {
            let mut loopback_nodes = Vec::new();
            let err_before = errors.len();
            for (sock_name, sock_val) in sockets {
                if let Some(arr) = sock_val.as_array() {
                    if arr.is_empty() {
                        errors.push(format!("Sockets.{sock_name} array must not be empty"));
                    }
                    for item in arr {
                        validate_socket_entry(sock_name, item, &mut loopback_nodes, &mut errors);
                    }
                } else {
                    validate_socket_entry(sock_name, sock_val, &mut loopback_nodes, &mut errors);
                }
            }
            if errors.len() == err_before && !loopback_nodes.is_empty() {
                checks_passed.push(format!(
                    "loopback_socket_activation:{}",
                    loopback_nodes.join(",")
                ));
            }
        }
        _ => errors.push("missing or empty Sockets dictionary".to_owned()),
    }

    // 3. Umask == 63 (0o077)
    if dict.get("Umask").and_then(Value::as_i64) == Some(63) {
        checks_passed.push("umask_077_enforced".to_owned());
    } else {
        errors.push("missing hardened Umask=63 (0o077)".to_owned());
    }

    // 4. KeepAlive.SuccessfulExit == false
    if dict
        .get("KeepAlive")
        .and_then(Value::as_object)
        .and_then(|ka| ka.get("SuccessfulExit"))
        .and_then(Value::as_bool)
        == Some(false)
    {
        checks_passed.push("crash_only_keepalive".to_owned());
    } else {
        errors.push("missing KeepAlive SuccessfulExit=false".to_owned());
    }

    // 5. ProgramArguments (non-empty string array, absolute argv[0], no control chars)
    match dict.get("ProgramArguments").and_then(Value::as_array) {
        Some(args) if !args.is_empty() => {
            let mut args_ok = true;
            for (idx, item) in args.iter().enumerate() {
                match item.as_str() {
                    Some(s) if !s.is_empty() && !contains_control_chars(s) => {
                        if idx == 0 && !Path::new(s).is_absolute() {
                            errors
                                .push(format!("ProgramArguments[0] must be an absolute path: {s}"));
                            args_ok = false;
                        }
                    }
                    _ => {
                        errors.push(format!(
                            "ProgramArguments[{idx}] must be a non-empty string without control chars"
                        ));
                        args_ok = false;
                    }
                }
            }
            if args_ok {
                checks_passed.push("program_arguments_valid".to_owned());
            }
        }
        _ => errors.push("missing or empty ProgramArguments array".to_owned()),
    }

    LaunchdValidationReport {
        label,
        plist_path: plist_path.display().to_string(),
        plutil_checked,
        plutil_ok,
        checks_passed,
        valid: errors.is_empty() && plutil_ok,
        errors,
    }
}

fn validate_plist_bytes(bytes: &[u8], plist_path: &Path) -> Result<LaunchdValidationReport> {
    let mut checks_passed = Vec::new();
    let mut errors = Vec::new();

    if bytes.starts_with(b"bplist") {
        errors
            .push("binary plist format (bplist) is rejected; UTF-8 XML plist required".to_owned());
        return Ok(LaunchdValidationReport {
            label: String::new(),
            plist_path: plist_path.display().to_string(),
            plutil_checked: false,
            plutil_ok: false,
            checks_passed,
            valid: false,
            errors,
        });
    }

    let xml_parsed = match std::str::from_utf8(bytes)
        .map_err(|e| anyhow!("plist is not valid UTF-8: {e}"))
        .and_then(parse_xml_plist_to_json)
    {
        Ok(v) => {
            checks_passed.push("strict_xml_plist_ok".to_owned());
            v
        }
        Err(err) => {
            errors.push(err.to_string());
            return Ok(LaunchdValidationReport {
                label: String::new(),
                plist_path: plist_path.display().to_string(),
                plutil_checked: false,
                plutil_ok: false,
                checks_passed,
                valid: false,
                errors,
            });
        }
    };

    #[cfg(target_os = "macos")]
    let (plutil_checked, plutil_ok) = if Path::new("/usr/bin/plutil").exists() {
        match convert_plist_bytes_via_plutil(bytes) {
            Ok(plutil_val) if plutil_val == xml_parsed => {
                checks_passed.push("plutil_json_ok".to_owned());
                (true, true)
            }
            Ok(_) => {
                errors.push(
                    "plutil JSON conversion diverged from strict XML plist parser".to_owned(),
                );
                (true, false)
            }
            Err(err) => {
                errors.push(err.to_string());
                (true, false)
            }
        }
    } else {
        (false, true)
    };

    #[cfg(not(target_os = "macos"))]
    let (plutil_checked, plutil_ok) = (false, true);

    Ok(validate_plist_value(
        &xml_parsed,
        plist_path,
        plutil_checked,
        plutil_ok,
        checks_passed,
        errors,
    ))
}

/// Validate an existing launchd plist file using a single bounded `O_NOFOLLOW` read and
/// structural plist parsing (`/usr/bin/plutil -convert json` on macOS, strict XML parser
/// with comment stripping elsewhere).
pub fn validate_plist_file(plist_path: &Path) -> Result<LaunchdValidationReport> {
    let bytes = read_regular_file_bounded(plist_path, MAX_PLIST_BYTES)?;
    validate_plist_bytes(&bytes, plist_path)
}

fn ensure_absent_or_regular_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing symlink or non-regular file during log rotation: {}",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn parse_backup_generation(file_name: &str) -> Option<(&str, usize)> {
    let (base, suffix) = file_name.rsplit_once('.')?;
    if !(base.ends_with(".log") || base.ends_with(".jsonl")) {
        return None;
    }
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let gen: usize = suffix.parse().ok()?;
    (gen >= 1).then_some((base, gen))
}

fn recreate_or_harden_rotated_log(path: &Path) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    match opts.open(path) {
        Ok(mut fresh) => {
            #[cfg(unix)]
            fresh.set_permissions(fs::Permissions::from_mode(0o600))?;
            fresh.flush()?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut existing_opts = OpenOptions::new();
            existing_opts.read(true);
            #[cfg(unix)]
            existing_opts.custom_flags(libc::O_NOFOLLOW);
            let existing = existing_opts.open(path).with_context(|| {
                format!("open concurrently recreated log file {}", path.display())
            })?;
            let emeta = existing.metadata()?;
            if !emeta.is_file() {
                return Err(anyhow!(
                    "recreated log path is not a regular file: {}",
                    path.display()
                ));
            }
            #[cfg(unix)]
            if (emeta.permissions().mode() & 0o777) != 0o600 {
                existing.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Rotate regular `.log` / `.jsonl` files exceeding `max_bytes`, keeping `keep_generations`
/// numbered backups (`.1` .. `.N`), pruning any stale backups beyond `keep_generations`,
/// enforcing `0600` on rotated `.1` and recreated log files, and rejecting symlinks/directories.
pub fn rotate_logs(
    log_dir: &Path,
    max_bytes: u64,
    keep_generations: usize,
) -> Result<LogRotationReport> {
    if max_bytes < 1024 {
        return Err(anyhow!("max_bytes must be >= 1024"));
    }
    if !(1..=20).contains(&keep_generations) {
        return Err(anyhow!("keep_generations must be in 1..=20"));
    }
    let dir_meta = fs::symlink_metadata(log_dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(anyhow!("refusing symlink log_dir {}", log_dir.display()));
    }

    let mut log_candidates: Vec<(PathBuf, String, u64)> = Vec::new();
    let mut excess_backups: Vec<PathBuf> = Vec::new();

    for entry in fs::read_dir(log_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        if let Some((_, gen)) = parse_backup_generation(name) {
            if gen > keep_generations {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(anyhow!(
                        "refusing symlink or non-regular excess backup {}",
                        path.display()
                    ));
                }
                excess_backups.push(path);
            }
            continue;
        }

        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if name.ends_with(".log") || name.ends_with(".jsonl") {
            let owned_name = name.to_owned();
            log_candidates.push((path, owned_name, meta.len()));
        }
    }

    let mut rotated_files = Vec::new();
    let mut skipped_files = Vec::new();

    for (path, name, len) in log_candidates {
        if len <= max_bytes {
            skipped_files.push(name);
            continue;
        }

        // Shift generations backwards: .(N-1) -> .N with non-symlink/non-dir checks and error propagation.
        for gen in (1..keep_generations).rev() {
            let src = log_dir.join(format!("{name}.{gen}"));
            let dst = log_dir.join(format!("{name}.{}", gen + 1));
            if ensure_absent_or_regular_file(&src)? {
                let _ = ensure_absent_or_regular_file(&dst)?;
                fs::rename(&src, &dst).with_context(|| {
                    format!(
                        "rename log generation {} -> {}",
                        src.display(),
                        dst.display()
                    )
                })?;
            }
        }

        let first = log_dir.join(format!("{name}.1"));
        let _ = ensure_absent_or_regular_file(&first)?;
        fs::rename(&path, &first)
            .with_context(|| format!("rotate {} -> {}", path.display(), first.display()))?;

        // Enforce 0600 on rotated .1 via O_NOFOLLOW + fchmod.
        #[cfg(unix)]
        {
            let mut ropts = OpenOptions::new();
            ropts.read(true).custom_flags(libc::O_NOFOLLOW);
            let rotated_fd = ropts
                .open(&first)
                .with_context(|| format!("open rotated log {}", first.display()))?;
            let rmeta = rotated_fd.metadata()?;
            if !rmeta.is_file() {
                return Err(anyhow!(
                    "rotated path is not a regular file: {}",
                    first.display()
                ));
            }
            if (rmeta.permissions().mode() & 0o777) != 0o600 {
                rotated_fd.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
        }

        // Recreate fresh owner-only log file (or harden an already-recreated regular file on race).
        recreate_or_harden_rotated_log(&path)?;
        rotated_files.push(name);
    }

    // Remove all existing backups beyond keep_generations (e.g. .4, .5, ...).
    for stale in excess_backups {
        if ensure_absent_or_regular_file(&stale)? {
            fs::remove_file(&stale)
                .with_context(|| format!("remove excess backup {}", stale.display()))?;
        }
    }

    Ok(LogRotationReport {
        log_dir: log_dir.display().to_string(),
        rotated_files,
        skipped_files,
        max_bytes,
        keep_generations,
    })
}

pub fn user_launch_agent_path(label: &str) -> Result<PathBuf> {
    validate_veil_label(label)?;
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{label}.plist")))
}

#[cfg(unix)]
fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Install or dry-run a non-root macOS LaunchAgent (`launchctl bootstrap gui/<uid>`).
/// Reads and validates the source plist from a single bounded `O_NOFOLLOW` descriptor before
/// atomically installing the exact validated bytes.
pub fn install_launch_agent(source_plist: &Path, apply: bool) -> Result<LaunchdActionReport> {
    let bytes = read_regular_file_bounded(source_plist, MAX_PLIST_BYTES)?;
    let validation = validate_plist_bytes(&bytes, source_plist)?;
    if !validation.valid {
        return Err(anyhow!(
            "refusing to install invalid plist: {}",
            validation.errors.join("; ")
        ));
    }
    let dst = user_launch_agent_path(&validation.label)?;
    #[cfg(unix)]
    let domain = format!("gui/{}", current_uid());
    #[cfg(not(unix))]
    let domain = "gui/0".to_owned();

    let commands = vec![
        format!(
            "install -m 0644 {} {}",
            source_plist.display(),
            dst.display()
        ),
        format!("/bin/launchctl bootstrap {domain} {}", dst.display()),
    ];
    if !apply {
        return Ok(LaunchdActionReport {
            action: "install".to_owned(),
            label: validation.label,
            applied: false,
            plist_path: dst.display().to_string(),
            commands,
            detail: "dry-run only (pass --apply to install and bootstrap LaunchAgent)".to_owned(),
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(anyhow!("launchctl bootstrap is only supported on macOS"))
    }
    #[cfg(target_os = "macos")]
    {
        let agents_dir = dst
            .parent()
            .ok_or_else(|| anyhow!("LaunchAgent destination has no parent directory"))?;
        if let Some(lib_dir) = agents_dir.parent() {
            if let Ok(lib_meta) = fs::symlink_metadata(lib_dir) {
                if lib_meta.file_type().is_symlink() || !lib_meta.is_dir() {
                    return Err(anyhow!(
                        "refusing symlink Library directory {}",
                        lib_dir.display()
                    ));
                }
            }
        }
        match fs::symlink_metadata(agents_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(anyhow!(
                        "refusing symlink LaunchAgents directory {}",
                        agents_dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(agents_dir)?;
            }
            Err(e) => return Err(e.into()),
        }
        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing symlink or non-regular LaunchAgent destination {}",
                    dst.display()
                ));
            }
        }
        write_plist_atomic(&dst, &bytes)?;
        let out = Command::new("/bin/launchctl")
            .args(["bootstrap", &domain, &dst.to_string_lossy()])
            .output()
            .context("execute /bin/launchctl bootstrap")?;
        if !out.status.success() {
            return Err(anyhow!(
                "launchctl bootstrap failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(LaunchdActionReport {
            action: "install".to_owned(),
            label: validation.label,
            applied: true,
            plist_path: dst.display().to_string(),
            commands,
            detail: "LaunchAgent installed and bootstrapped".to_owned(),
        })
    }
}

/// Uninstall or dry-run a non-root macOS LaunchAgent (`launchctl bootout` + plist removal).
pub fn uninstall_launch_agent(label: &str, apply: bool) -> Result<LaunchdActionReport> {
    validate_veil_label(label)?;
    let dst = user_launch_agent_path(label)?;
    #[cfg(unix)]
    let target = format!("gui/{}/{label}", current_uid());
    #[cfg(not(unix))]
    let target = format!("gui/0/{label}");

    let commands = vec![
        format!("/bin/launchctl bootout {target}"),
        format!("rm -f {}", dst.display()),
    ];
    if !apply {
        return Ok(LaunchdActionReport {
            action: "uninstall".to_owned(),
            label: label.to_owned(),
            applied: false,
            plist_path: dst.display().to_string(),
            commands,
            detail: "dry-run only (pass --apply to bootout and remove LaunchAgent)".to_owned(),
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(anyhow!("launchctl bootout is only supported on macOS"))
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(agents_dir) = dst.parent() {
            if let Ok(meta) = fs::symlink_metadata(agents_dir) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(anyhow!(
                        "refusing symlink LaunchAgents directory {}",
                        agents_dir.display()
                    ));
                }
            }
        }
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &target])
            .output();
        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                fs::remove_file(&dst)?;
            }
        }
        Ok(LaunchdActionReport {
            action: "uninstall".to_owned(),
            label: label.to_owned(),
            applied: true,
            plist_path: dst.display().to_string(),
            commands,
            detail: "LaunchAgent booted out and plist removed".to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(root: &Path) -> LaunchdProfileSpec {
        LaunchdProfileSpec {
            role: LaunchdRole::Hub,
            label: "com.veil.proxy.hub".to_owned(),
            binary_path: PathBuf::from("/Users/test/.local/bin/veil-proxy"),
            config_path: root.join("a&b").join("veil-proxy.toml"),
            state_dir: root.join("state"),
            log_dir: root.join("logs"),
            listen_addr: "127.0.0.1:18080".parse().unwrap(),
            handoff_socket: root.join("state/handoff.sock"),
            l2_alert_uds: Some(root.join("state/l2-alerts.sock")),
            throttle_interval_secs: 2,
        }
    }

    #[test]
    fn renders_and_validates_xml_escaped_launchd_plist_and_rejects_bad_labels_or_non_loopback() {
        let tmp = tempfile::tempdir().unwrap();
        let spec = sample_spec(tmp.path());
        let xml = render_launchd_plist(&spec).unwrap();
        assert!(xml.contains("a&amp;b/veil-proxy.toml"));
        assert!(xml.contains("--l2-alert-uds"));
        assert!(xml.contains("<key>Umask</key><integer>63</integer>"));

        let plist_path = tmp.path().join("com.veil.proxy.hub.plist");
        write_plist_atomic(&plist_path, xml.as_bytes()).unwrap();
        #[cfg(unix)]
        assert_eq!(
            fs::symlink_metadata(&plist_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        let report = validate_plist_file(&plist_path).unwrap();
        assert!(report.valid, "validation errors: {:?}", report.errors);

        // Also validate via fallback XML parser directly.
        let parsed = parse_xml_plist_to_json(&xml).unwrap();
        let fallback_rep =
            validate_plist_value(&parsed, &plist_path, false, true, Vec::new(), Vec::new());
        assert!(fallback_rep.valid, "{:?}", fallback_rep.errors);

        // Non-veil label must fail closed.
        let mut bad_label = spec.clone();
        bad_label.label = "com.apple.evil".to_owned();
        assert!(render_launchd_plist(&bad_label).is_err());

        // Non-loopback bind must fail closed.
        let mut bad_addr = spec.clone();
        bad_addr.listen_addr = "0.0.0.0:18080".parse().unwrap();
        assert!(render_launchd_plist(&bad_addr).is_err());

        // Control chars (\n, \r, \0) in spec paths must fail closed.
        let mut bad_ctrl = spec.clone();
        bad_ctrl.config_path = PathBuf::from("/tmp/evil\nconfig.toml");
        assert!(validate_spec(&bad_ctrl).is_err());
        let mut bad_cr = spec.clone();
        bad_cr.state_dir = PathBuf::from("/tmp/evil\rstate");
        assert!(validate_spec(&bad_cr).is_err());
        let mut bad_nul = spec.clone();
        bad_nul.log_dir = PathBuf::from("/tmp/evil\0logs");
        assert!(validate_spec(&bad_nul).is_err());

        // Dry-run install/uninstall must never mutate host.
        let dry_install = install_launch_agent(&plist_path, false).unwrap();
        assert!(!dry_install.applied);
        let dry_uninstall = uninstall_launch_agent("com.veil.proxy.hub", false).unwrap();
        assert!(!dry_uninstall.applied);
    }

    #[test]
    fn rejects_xml_comment_spoofing_and_accepts_multiline_formatted_plist() {
        let tmp = tempfile::tempdir().unwrap();

        // XML comment spoofing attack: puts fake hardened invariants in XML comments while
        // real values are insecure (Umask=0, SockNodeName=0.0.0.0, SuccessfulExit=true).
        let spoofed_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <!--
  <key>Label</key><string>com.veil.proxy.hub</string>
  <key>Umask</key><integer>63</integer>
  <key>SuccessfulExit</key><false/>
  <key>SockNodeName</key><string>127.0.0.1</string>
  -->
  <key>Label</key><string>com.veil.proxy.hub</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/veil-proxy</string>
  </array>
  <key>Umask</key><integer>0</integer>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key><true/>
  </dict>
  <key>Sockets</key>
  <dict>
    <key>veil_proxy_http</key>
    <dict>
      <key>SockNodeName</key><string>0.0.0.0</string>
    </dict>
  </dict>
</dict>
</plist>
"#;
        let spoofed_path = tmp.path().join("spoofed.plist");
        fs::write(&spoofed_path, spoofed_xml).unwrap();
        let rep = validate_plist_file(&spoofed_path).unwrap();
        assert!(
            !rep.valid,
            "XML comment spoofing must be rejected: {:?}",
            rep.checks_passed
        );
        assert!(rep.errors.iter().any(|e| e.contains("non-loopback")));
        assert!(rep.errors.iter().any(|e| e.contains("Umask=63")));
        assert!(rep
            .errors
            .iter()
            .any(|e| e.contains("SuccessfulExit=false")));

        // Verify fallback XML parser also rejects XML comment spoofing.
        let parsed_spoof = parse_xml_plist_to_json(spoofed_xml).unwrap();
        let fallback_rep = validate_plist_value(
            &parsed_spoof,
            &spoofed_path,
            false,
            true,
            Vec::new(),
            Vec::new(),
        );
        assert!(!fallback_rep.valid);

        // Multi-line formatted valid plist (newlines between <key> and value tags) must pass.
        let multiline_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.veil.proxy.hub</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/veil-proxy</string>
    <string>serve</string>
  </array>
  <key>Umask</key>
  <integer>63</integer>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>Sockets</key>
  <dict>
    <key>veil_proxy_http</key>
    <dict>
      <key>SockNodeName</key>
      <string>127.0.0.1</string>
      <key>SockServiceName</key>
      <string>18080</string>
    </dict>
  </dict>
</dict>
</plist>
"#;
        let multi_path = tmp.path().join("multiline.plist");
        fs::write(&multi_path, multiline_xml).unwrap();
        let multi_rep = validate_plist_file(&multi_path).unwrap();
        assert!(
            multi_rep.valid,
            "multiline plist should pass: {:?}",
            multi_rep.errors
        );

        // Second socket with non-loopback SockNodeName must also be rejected.
        let dual_sock_xml = multiline_xml.replace(
            "</dict>\n  </dict>\n</dict>",
            "</dict>\n    <key>sneaky</key><dict><key>SockNodeName</key><string>0.0.0.0</string><key>SockServiceName</key><string>18081</string></dict>\n  </dict>\n</dict>",
        );
        let dual_path = tmp.path().join("dual.plist");
        fs::write(&dual_path, dual_sock_xml).unwrap();
        let dual_rep = validate_plist_file(&dual_path).unwrap();
        assert!(!dual_rep.valid);
    }

    #[test]
    fn rejects_dangerous_top_level_keys_duplicate_keys_binary_plist_and_invalid_port() {
        let tmp = tempfile::tempdir().unwrap();
        let spec = sample_spec(tmp.path());
        let base_xml = render_launchd_plist(&spec).unwrap();

        // 1. Disallowed top-level keys (Program, EnvironmentVariables, UserName, WatchPaths, etc.)
        for (key, snippet) in [
            ("Program", "  <key>Program</key><string>/bin/sh</string>\n"),
            (
                "EnvironmentVariables",
                "  <key>EnvironmentVariables</key><dict><key>DYLD_INSERT_LIBRARIES</key><string>/tmp/evil.dylib</string></dict>\n",
            ),
            ("UserName", "  <key>UserName</key><string>root</string>\n"),
            (
                "WatchPaths",
                "  <key>WatchPaths</key><array><string>/tmp</string></array>\n",
            ),
        ] {
            let injected = base_xml.replacen("<dict>\n", &format!("<dict>\n{snippet}"), 1);
            let p = tmp.path().join(format!("bad_{key}.plist"));
            fs::write(&p, injected).unwrap();
            let rep = validate_plist_file(&p).unwrap();
            assert!(!rep.valid, "disallowed key {key} must be rejected");
            assert!(
                rep.errors.iter().any(|e| e.contains(key)),
                "expected error mentioning {key}, got {:?}",
                rep.errors
            );
        }

        // 2. Duplicate <key>Umask</key> must be rejected even on macOS (strict XML parser runs first).
        let dup_umask = base_xml.replacen(
            "<key>Umask</key><integer>63</integer>",
            "<key>Umask</key><integer>0</integer>\n  <key>Umask</key><integer>63</integer>",
            1,
        );
        let dup_path = tmp.path().join("dup_umask.plist");
        fs::write(&dup_path, dup_umask).unwrap();
        let dup_rep = validate_plist_file(&dup_path).unwrap();
        assert!(
            !dup_rep.valid,
            "duplicate <key>Umask</key> must be rejected"
        );
        assert!(
            dup_rep
                .errors
                .iter()
                .any(|e| e.contains("duplicate plist <dict> key: Umask")),
            "unexpected errors: {:?}",
            dup_rep.errors
        );

        // 3. Binary plist (bplist00) must be rejected fail-closed even on macOS.
        let bplist_path = tmp.path().join("binary.plist");
        fs::write(&bplist_path, b"bplist00\x00\x01\x02\x03").unwrap();
        let bin_rep = validate_plist_file(&bplist_path).unwrap();
        assert!(!bin_rep.valid, "binary plist must be rejected");
        assert!(
            bin_rep.errors.iter().any(|e| e.contains("bplist")),
            "unexpected errors: {:?}",
            bin_rep.errors
        );

        // 4. Invalid or missing SockServiceName must be rejected.
        for bad_port in ["0", "65536", "http", "018080", ""] {
            let bad_port_xml = base_xml.replacen(
                "<key>SockServiceName</key><string>18080</string>",
                &format!("<key>SockServiceName</key><string>{bad_port}</string>"),
                1,
            );
            let p = tmp.path().join(format!("bad_port_{bad_port}.plist"));
            fs::write(&p, bad_port_xml).unwrap();
            let rep = validate_plist_file(&p).unwrap();
            assert!(!rep.valid, "SockServiceName={bad_port:?} must be rejected");
        }
        let missing_port_xml =
            base_xml.replacen("<key>SockServiceName</key><string>18080</string>", "", 1);
        let mp = tmp.path().join("missing_port.plist");
        fs::write(&mp, missing_port_xml).unwrap();
        let mrep = validate_plist_file(&mp).unwrap();
        assert!(!mrep.valid, "missing SockServiceName must be rejected");
    }

    #[test]
    fn recreate_or_harden_handles_already_exists_race_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let existing = tmp.path().join("active.log");
        fs::write(&existing, b"concurrent-append\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o644)).unwrap();

        recreate_or_harden_rotated_log(&existing).unwrap();
        assert_eq!(fs::read(&existing).unwrap(), b"concurrent-append\n");
        #[cfg(unix)]
        assert_eq!(
            fs::symlink_metadata(&existing)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        #[cfg(unix)]
        {
            let target = tmp.path().join("target.log");
            fs::write(&target, b"keep").unwrap();
            let link = tmp.path().join("link.log");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(recreate_or_harden_rotated_log(&link).is_err());
        }
    }

    #[test]
    fn hardens_service_dir_rotates_logs_prunes_excess_enforces_0600_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let log_dir = tmp.path().join("logs");
        harden_service_dir(&log_dir).unwrap();
        assert!(log_dir.join(".metadata_never_index").is_file());
        #[cfg(unix)]
        {
            let mode = fs::metadata(&log_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        let log_file = log_dir.join("com.veil.proxy.hub.stdout.log");
        fs::write(&log_file, vec![b'x'; 2048]).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&log_file, fs::Permissions::from_mode(0o644)).unwrap();

        // Pre-seed stale backups exceeding keep_generations (3): .4 and .5 must be pruned!
        fs::write(log_dir.join("com.veil.proxy.hub.stdout.log.4"), b"old4").unwrap();
        fs::write(log_dir.join("com.veil.proxy.hub.stdout.log.5"), b"old5").unwrap();

        let rot = rotate_logs(&log_dir, 1024, 3).unwrap();
        assert_eq!(rot.rotated_files, vec!["com.veil.proxy.hub.stdout.log"]);
        assert_eq!(fs::metadata(&log_file).unwrap().len(), 0);
        let gen1 = log_dir.join("com.veil.proxy.hub.stdout.log.1");
        assert_eq!(fs::metadata(&gen1).unwrap().len(), 2048);
        #[cfg(unix)]
        {
            assert_eq!(
                fs::symlink_metadata(&gen1).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::symlink_metadata(&log_file)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert!(!log_dir.join("com.veil.proxy.hub.stdout.log.4").exists());
        assert!(!log_dir.join("com.veil.proxy.hub.stdout.log.5").exists());

        // Symlink or directory at a rotation destination (.2) must fail closed.
        fs::write(&log_file, vec![b'y'; 2048]).unwrap();
        let bad_dst = log_dir.join("com.veil.proxy.hub.stdout.log.2");
        fs::create_dir(&bad_dst).unwrap();
        assert!(rotate_logs(&log_dir, 1024, 3).is_err());
        fs::remove_dir(&bad_dst).unwrap();

        #[cfg(unix)]
        {
            let target = tmp.path().join("outside");
            fs::write(&target, b"keep").unwrap();
            std::os::unix::fs::symlink(&target, &bad_dst).unwrap();
            assert!(rotate_logs(&log_dir, 1024, 3).is_err());
            assert_eq!(fs::read(&target).unwrap(), b"keep");
        }
    }
}
