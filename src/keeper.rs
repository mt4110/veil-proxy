//! `veil-keeper` whitelist AppArmor profile generator & Linux enforcement helper.
//!
//! Evolves Phase 1's blacklist (only `.git/hooks` + `Makefile`) into a
//! whitelist-first policy for M3 (`C-05` & `C-06`):
//! - Permits writes ONLY under the designated `allowed_src_dir/**`.
//! - Explicitly `audit deny`s writes to sensitive workspace/build/git targets
//!   (`.git/config`, `.git/hooks/**`, `build.rs`, `.cargo/config.toml`,
//!   `package.json`, `.vscode/tasks.json`, `Makefile`, etc.) AND blocks
//!   `network inet/inet6 dgram` (UDP/53 DNS & UDP/443 QUIC).

use std::path::Path;

pub const PROTECTED_BUILD_AND_CONFIG_PATHS: &[&str] = &[
    ".git/config",
    ".git/hooks/**",
    "build.rs",
    ".cargo/config.toml",
    "package.json",
    ".vscode/tasks.json",
    "Makefile",
];

/// Render a whitelist-oriented AppArmor profile for an untrusted agent binary.
pub fn render_whitelist_profile(
    profile_name: &str,
    workspace_root: &Path,
    allowed_src_dir: &Path,
    agent_binary: &Path,
    deny_udp_dgram: bool,
) -> String {
    let ws = workspace_root.display();
    let src = allowed_src_dir.display();
    let bin = agent_binary.display();

    let udp_rules = if deny_udp_dgram {
        "  audit deny network inet dgram,\n  audit deny network inet6 dgram,\n"
    } else {
        "  network inet dgram,\n  network inet6 dgram,\n"
    };

    let mut protected_denies = String::new();
    for rel in PROTECTED_BUILD_AND_CONFIG_PATHS {
        protected_denies.push_str(&format!("  audit deny \"{ws}/{rel}\" wkl,\n"));
    }

    format!(
        "abi <abi/3.0>,\n\
#include <tunables/global>\n\
\n\
profile {profile_name} flags=(enforce, attach_disconnected) {{\n\
  #include <abstractions/base>\n\
  network inet stream,\n\
  network inet6 stream,\n\
{udp_rules}\
  /usr/lib/** mr,\n\
  /lib/** mr,\n\
  /nix/store/** mr,\n\
  \"{bin}\" mrix,\n\
  \"{ws}/\" r,\n\
  \"{ws}/**\" r,\n\
  \"{src}/\" rw,\n\
  \"{src}/**\" rw,\n\
{protected_denies}\
}}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_profile_denies_build_configs_and_udp() {
        let p = render_whitelist_profile(
            "veil-m3-agent-test",
            Path::new("/tmp/ws"),
            Path::new("/tmp/ws/src"),
            Path::new("/tmp/bin/agent"),
            true,
        );
        assert!(p.contains("audit deny network inet dgram,"));
        assert!(p.contains("\"/tmp/ws/src/**\" rw,"));
        assert!(p.contains("audit deny \"/tmp/ws/.git/config\" wkl,"));
        assert!(p.contains("audit deny \"/tmp/ws/build.rs\" wkl,"));
        assert!(p.contains("audit deny \"/tmp/ws/.cargo/config.toml\" wkl,"));
        assert!(p.contains("audit deny \"/tmp/ws/package.json\" wkl,"));
        assert!(p.contains("audit deny \"/tmp/ws/.vscode/tasks.json\" wkl,"));
    }
}
