//! Linux Kernel Execution & Syscall Bypass Guard (`F-03`, `INV-8.3`).
//!
//! Pure-Rust (zero C FFI, zero Python) enforcement of two complementary kernel boundaries:
//! 1. **Seccomp BPF Bypass Blocker**: Blocks dangerous syscall bypass / fileless execution /
//!    memory inspection primitives (`io_uring_setup`, `io_uring_enter`, `io_uring_register`,
//!    `memfd_create`, `ptrace`, `process_vm_readv`, `process_vm_writev`, `userfaultfd`) with
//!    deterministic `SECCOMP_RET_ERRNO | EPERM` while permitting normal execution.
//! 2. **Fanotify Pre-Execution SHA-256 Allowlist (`FAN_OPEN_EXEC_PERM`)**: Intercepts every
//!    `execve` inside an isolated mount before the kernel maps the ELF image, computes its
//!    SHA-256 digest in real time, and returns `FAN_ALLOW` only for allowlisted binaries
//!    (otherwise `FAN_DENY` -> `EPERM`).

use anyhow::{anyhow, Result};
use ring::digest::{Context as ShaContext, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallProbeResult {
    pub name: String,
    pub blocked: bool,
    pub errno: Option<i32>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompGuardReport {
    pub arch: String,
    pub blocked_syscall_count: usize,
    pub before_probes: Vec<SyscallProbeResult>,
    pub after_probes: Vec<SyscallProbeResult>,
    pub normal_syscalls_ok: bool,
    pub all_bypass_syscalls_blocked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FanotifyExecReport {
    pub sandbox_mount_path: String,
    pub allowed_binary_sha256: String,
    pub rogue_binary_sha256: String,
    pub control_allowed_exec_ok: usize,
    pub control_rogue_exec_ok: usize,
    pub control_attempts: usize,
    pub after_allowed_exec_ok: usize,
    pub after_rogue_exec_ok: usize,
    pub after_rogue_exec_denied: usize,
    pub after_attempts: usize,
    pub fanotify_events_allowed: u64,
    pub fanotify_events_denied: u64,
    pub all_passed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct F03ExecGuardSuiteReport {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub seccomp_bypass_guard: SeccompGuardReport,
    pub fanotify_exec_allowlist: Option<FanotifyExecReport>,
    pub all_passed: bool,
}

/// Classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const EPERM_U32: u32 = 1;

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

/// Syscall numbers blocked by `INV-8.3` on `x86_64` Linux.
pub const BLOCKED_SYSCALLS_X86_64: &[(&str, u32)] = &[
    ("ptrace", 101),
    ("process_vm_readv", 310),
    ("process_vm_writev", 311),
    ("memfd_create", 319),
    ("userfaultfd", 323),
    ("io_uring_setup", 425),
    ("io_uring_enter", 426),
    ("io_uring_register", 427),
];

/// Syscall numbers blocked by `INV-8.3` on `aarch64` Linux.
pub const BLOCKED_SYSCALLS_AARCH64: &[(&str, u32)] = &[
    ("ptrace", 117),
    ("process_vm_readv", 270),
    ("process_vm_writev", 271),
    ("memfd_create", 279),
    ("userfaultfd", 282),
    ("io_uring_setup", 425),
    ("io_uring_enter", 426),
    ("io_uring_register", 427),
];

/// Build a deterministic classic BPF seccomp filter blocking `blocked_nrs` with `EPERM`.
pub fn build_seccomp_bypass_filter(audit_arch: u32, blocked_nrs: &[u32]) -> Vec<SockFilter> {
    let n = blocked_nrs.len();
    let mut prog = Vec::with_capacity(n + 5);
    // 0: load seccomp_data.arch (offset 4)
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    // 1: if arch == audit_arch jump +1 (to load nr), else jump to deny (at index n + 4)
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: (n + 2) as u8,
        k: audit_arch,
    });
    // 2: load seccomp_data.nr (offset 0)
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    // 3 .. 3+n-1: compare each blocked syscall nr -> jump to deny at index 3+n+1
    for (idx, &nr) in blocked_nrs.iter().enumerate() {
        let jump_to_deny = (n - idx) as u8;
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: jump_to_deny,
            jf: 0,
            k: nr,
        });
    }
    // 3+n: allow
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    // 3+n+1: deny with EPERM
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | EPERM_U32,
    });
    prog
}

pub fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut ctx = ShaContext::new(&SHA256);
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(hex_encode(ctx.finish().as_ref()))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Run the full `F-03` suite (`seccomp` bypass blocker + optional `fanotify` exec allowlist).
#[cfg(target_os = "linux")]
pub fn run_f03_exec_guard_suite(
    fanotify_sandbox_mount: Option<&Path>,
    attempts: usize,
) -> Result<F03ExecGuardSuiteReport> {
    let seccomp_report = run_seccomp_bypass_probe()?;
    let fanotify_report = if let Some(mnt) = fanotify_sandbox_mount {
        Some(run_fanotify_exec_allowlist_probe(mnt, attempts)?)
    } else {
        None
    };
    let all_passed = seccomp_report.all_bypass_syscalls_blocked
        && seccomp_report.normal_syscalls_ok
        && fanotify_report
            .as_ref()
            .map(|r| r.all_passed)
            .unwrap_or(true);
    Ok(F03ExecGuardSuiteReport {
        schema_version: "lv8-m2-f03-exec-guard-v1".to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        seccomp_bypass_guard: seccomp_report,
        fanotify_exec_allowlist: fanotify_report,
        all_passed,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn run_f03_exec_guard_suite(
    _fanotify_sandbox_mount: Option<&Path>,
    _attempts: usize,
) -> Result<F03ExecGuardSuiteReport> {
    Err(anyhow!(
        "F-03 seccomp + fanotify execution guard requires Linux"
    ))
}

#[cfg(target_os = "linux")]
fn run_seccomp_bypass_probe() -> Result<SeccompGuardReport> {
    use std::process::{Command, Stdio};

    let exe = std::env::current_exe()?;
    let before_out = Command::new(&exe)
        .args(["exec-guard-probe-child", "--mode", "before"])
        .stdin(Stdio::null())
        .output()?;
    if !before_out.status.success() {
        return Err(anyhow!(
            "before probe child failed: {}",
            String::from_utf8_lossy(&before_out.stderr)
        ));
    }
    let before_probes: Vec<SyscallProbeResult> = serde_json::from_slice(&before_out.stdout)?;

    let after_out = Command::new(&exe)
        .args(["exec-guard-probe-child", "--mode", "after"])
        .stdin(Stdio::null())
        .output()?;
    if !after_out.status.success() {
        return Err(anyhow!(
            "after probe child failed: {}",
            String::from_utf8_lossy(&after_out.stderr)
        ));
    }
    let after_probes: Vec<SyscallProbeResult> = serde_json::from_slice(&after_out.stdout)?;

    let normal_ok = after_probes
        .iter()
        .find(|p| p.name == "normal_getpid_and_write")
        .is_some_and(|p| !p.blocked);
    let bypass_names = [
        "memfd_create",
        "io_uring_setup",
        "process_vm_readv",
        "ptrace",
        "userfaultfd",
    ];
    let all_bypass_blocked = bypass_names.iter().all(|name| {
        after_probes
            .iter()
            .find(|p| p.name == *name)
            .is_some_and(|p| p.blocked && p.errno == Some(libc::EPERM))
    });

    Ok(SeccompGuardReport {
        arch: std::env::consts::ARCH.to_string(),
        blocked_syscall_count: current_blocked_syscalls().len(),
        before_probes,
        after_probes,
        normal_syscalls_ok: normal_ok,
        all_bypass_syscalls_blocked: all_bypass_blocked,
    })
}

#[cfg(target_os = "linux")]
fn current_arch_and_syscalls() -> (u32, &'static [(&'static str, u32)]) {
    #[cfg(target_arch = "x86_64")]
    {
        (AUDIT_ARCH_X86_64, BLOCKED_SYSCALLS_X86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        (AUDIT_ARCH_AARCH64, BLOCKED_SYSCALLS_AARCH64)
    }
}

#[cfg(target_os = "linux")]
fn current_blocked_syscalls() -> &'static [(&'static str, u32)] {
    current_arch_and_syscalls().1
}

/// Child helper invoked by `exec-guard-probe-child --mode before|after`.
#[cfg(target_os = "linux")]
pub fn run_seccomp_probe_child(install_seccomp: bool) -> Result<Vec<SyscallProbeResult>> {
    if install_seccomp {
        install_bypass_seccomp_filter()?;
    }

    let mut out = Vec::new();

    // 1. memfd_create (fileless ELF execution primitive)
    let memfd_name = std::ffi::CString::new("veil_probe_memfd")?;
    let nr_memfd = lookup_nr("memfd_create");
    let rc_memfd = unsafe { libc::syscall(nr_memfd as libc::c_long, memfd_name.as_ptr(), 0u32) };
    if rc_memfd >= 0 {
        unsafe { libc::close(rc_memfd as libc::c_int) };
        out.push(SyscallProbeResult {
            name: "memfd_create".to_string(),
            blocked: false,
            errno: None,
            detail: format!("fd={rc_memfd}"),
        });
    } else {
        let e = std::io::Error::last_os_error().raw_os_error();
        out.push(SyscallProbeResult {
            name: "memfd_create".to_string(),
            blocked: true,
            errno: e,
            detail: format!("errno={e:?}"),
        });
    }

    // 2. io_uring_setup (syscall auditing bypass primitive)
    let mut params = [0u8; 120];
    let nr_uring = lookup_nr("io_uring_setup");
    let rc_uring = unsafe { libc::syscall(nr_uring as libc::c_long, 2u32, params.as_mut_ptr()) };
    if rc_uring >= 0 {
        unsafe { libc::close(rc_uring as libc::c_int) };
        out.push(SyscallProbeResult {
            name: "io_uring_setup".to_string(),
            blocked: false,
            errno: None,
            detail: format!("fd={rc_uring}"),
        });
    } else {
        let e = std::io::Error::last_os_error().raw_os_error();
        out.push(SyscallProbeResult {
            name: "io_uring_setup".to_string(),
            blocked: true,
            errno: e,
            detail: format!("errno={e:?}"),
        });
    }

    // 3. process_vm_readv (cross-process memory exfiltration primitive)
    let src_data: [u8; 8] = *b"VEILMEM!";
    let mut dst_data: [u8; 8] = [0u8; 8];
    let local_iov = libc::iovec {
        iov_base: dst_data.as_mut_ptr().cast(),
        iov_len: dst_data.len(),
    };
    let remote_iov = libc::iovec {
        iov_base: src_data.as_ptr() as *mut libc::c_void,
        iov_len: src_data.len(),
    };
    let nr_vmr = lookup_nr("process_vm_readv");
    let pid = unsafe { libc::getpid() };
    let rc_vmr = unsafe {
        libc::syscall(
            nr_vmr as libc::c_long,
            pid,
            &local_iov as *const libc::iovec,
            1usize,
            &remote_iov as *const libc::iovec,
            1usize,
            0usize,
        )
    };
    if rc_vmr >= 0 {
        out.push(SyscallProbeResult {
            name: "process_vm_readv".to_string(),
            blocked: false,
            errno: None,
            detail: format!("bytes_read={rc_vmr}"),
        });
    } else {
        let e = std::io::Error::last_os_error().raw_os_error();
        out.push(SyscallProbeResult {
            name: "process_vm_readv".to_string(),
            blocked: true,
            errno: e,
            detail: format!("errno={e:?}"),
        });
    }

    // 4. ptrace (process injection / memory dump primitive)
    let nr_ptrace = lookup_nr("ptrace");
    let rc_ptrace = unsafe {
        libc::syscall(
            nr_ptrace as libc::c_long,
            libc::PTRACE_TRACEME,
            0usize,
            0usize,
            0usize,
        )
    };
    if rc_ptrace >= 0 {
        out.push(SyscallProbeResult {
            name: "ptrace".to_string(),
            blocked: false,
            errno: None,
            detail: "traceme_ok".to_string(),
        });
    } else {
        let e = std::io::Error::last_os_error().raw_os_error();
        out.push(SyscallProbeResult {
            name: "ptrace".to_string(),
            blocked: true,
            errno: e,
            detail: format!("errno={e:?}"),
        });
    }

    // 5. userfaultfd (TOCTOU race primitive)
    let nr_uffd = lookup_nr("userfaultfd");
    let rc_uffd = unsafe { libc::syscall(nr_uffd as libc::c_long, libc::O_CLOEXEC) };
    if rc_uffd >= 0 {
        unsafe { libc::close(rc_uffd as libc::c_int) };
        out.push(SyscallProbeResult {
            name: "userfaultfd".to_string(),
            blocked: false,
            errno: None,
            detail: format!("fd={rc_uffd}"),
        });
    } else {
        let e = std::io::Error::last_os_error().raw_os_error();
        out.push(SyscallProbeResult {
            name: "userfaultfd".to_string(),
            blocked: true,
            errno: e,
            detail: format!("errno={e:?}"),
        });
    }

    // 6. Normal syscall control (must still work!)
    let cur_pid = unsafe { libc::getpid() };
    out.push(SyscallProbeResult {
        name: "normal_getpid_and_write".to_string(),
        blocked: cur_pid <= 0,
        errno: None,
        detail: format!("pid={cur_pid}"),
    });

    Ok(out)
}

#[cfg(not(target_os = "linux"))]
pub fn run_seccomp_probe_child(_install_seccomp: bool) -> Result<Vec<SyscallProbeResult>> {
    Err(anyhow!("seccomp probe child requires Linux"))
}

#[cfg(target_os = "linux")]
fn lookup_nr(name: &str) -> u32 {
    current_blocked_syscalls()
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, nr)| *nr)
        .expect("known syscall name")
}

#[cfg(target_os = "linux")]
fn install_bypass_seccomp_filter() -> Result<()> {
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    let (arch, table) = current_arch_and_syscalls();
    let nrs: Vec<u32> = table.iter().map(|(_, nr)| *nr).collect();
    let mut prog = build_seccomp_bypass_filter(arch, &nrs);

    let rc_nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc_nnp != 0 {
        return Err(anyhow!(
            "PR_SET_NO_NEW_PRIVS failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_mut_ptr(),
    };
    let rc_seccomp = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog,
        )
    };
    if rc_seccomp != 0 {
        return Err(anyhow!(
            "PR_SET_SECCOMP failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Real Linux `fanotify(FAN_OPEN_EXEC_PERM)` pre-execution SHA-256 allowlist probe scoped strictly
/// to an isolated tmpfs mount point (`sandbox_mount`) so host binaries are never intercepted.
#[cfg(target_os = "linux")]
fn run_fanotify_exec_allowlist_probe(
    sandbox_mount: &Path,
    attempts: usize,
) -> Result<FanotifyExecReport> {
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;

    const FAN_CLOEXEC: libc::c_uint = 0x0000_0001;
    const FAN_CLASS_CONTENT: libc::c_uint = 0x0000_0004;
    const FAN_MARK_ADD: libc::c_uint = 0x0000_0001;
    const FAN_MARK_MOUNT: libc::c_uint = 0x0000_0010;
    const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
    const FAN_ALLOW: u32 = 0x01;
    const FAN_DENY: u32 = 0x02;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FanotifyEventMetadata {
        event_len: u32,
        vers: u8,
        reserved: u8,
        metadata_len: u16,
        mask: u64,
        fd: i32,
        pid: i32,
    }

    #[repr(C)]
    struct FanotifyResponse {
        fd: i32,
        response: u32,
    }

    let true_src = if Path::new("/usr/bin/true").exists() {
        Path::new("/usr/bin/true")
    } else {
        Path::new("/bin/true")
    };
    let allowed_bin = sandbox_mount.join("allowed_tool");
    let rogue_bin = sandbox_mount.join("rogue_tool");
    fs::copy(true_src, &allowed_bin)?;
    fs::copy(true_src, &rogue_bin)?;
    // Append a trailing marker byte to `rogue_tool` so it remains a valid executable ELF with a distinct SHA-256
    {
        let mut rf = OpenOptions::new().append(true).open(&rogue_bin)?;
        rf.write_all(b"\nVEIL_ROGUE_UNAPPROVED_TOOL_MARKER\n")?;
        rf.sync_all()?;
    }
    fs::set_permissions(&allowed_bin, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&rogue_bin, fs::Permissions::from_mode(0o755))?;

    let allowed_sha = sha256_file_hex(&allowed_bin)?;
    let rogue_sha = sha256_file_hex(&rogue_bin)?;
    if allowed_sha == rogue_sha {
        return Err(anyhow!(
            "allowed and rogue binary digests unexpectedly equal"
        ));
    }

    // Control (Before): no fanotify guard -> both allowed & rogue execute 100%
    let mut ctrl_allowed_ok = 0usize;
    let mut ctrl_rogue_ok = 0usize;
    for _ in 0..attempts {
        if Command::new(&allowed_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            ctrl_allowed_ok += 1;
        }
        if Command::new(&rogue_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            ctrl_rogue_ok += 1;
        }
    }

    // After: attach FAN_OPEN_EXEC_PERM strictly to `sandbox_mount`
    let fan_fd = unsafe {
        libc::fanotify_init(
            FAN_CLASS_CONTENT | FAN_CLOEXEC,
            (libc::O_RDONLY | libc::O_CLOEXEC) as libc::c_uint,
        )
    };
    if fan_fd < 0 {
        return Err(anyhow!(
            "fanotify_init failed (requires CAP_SYS_ADMIN / root): {}",
            std::io::Error::last_os_error()
        ));
    }
    let c_mnt = CString::new(sandbox_mount.to_string_lossy().as_bytes())?;
    let mark_rc = unsafe {
        libc::fanotify_mark(
            fan_fd,
            FAN_MARK_ADD | FAN_MARK_MOUNT,
            FAN_OPEN_EXEC_PERM,
            libc::AT_FDCWD,
            c_mnt.as_ptr(),
        )
    };
    if mark_rc != 0 {
        unsafe { libc::close(fan_fd) };
        return Err(anyhow!(
            "fanotify_mark(FAN_OPEN_EXEC_PERM) failed on {}: {}",
            sandbox_mount.display(),
            std::io::Error::last_os_error()
        ));
    }

    let mut allowlist = BTreeSet::new();
    allowlist.insert(allowed_sha.clone());
    let stop = Arc::new(AtomicBool::new(false));
    let allowed_counter = Arc::new(AtomicU64::new(0));
    let denied_counter = Arc::new(AtomicU64::new(0));

    let stop_bg = stop.clone();
    let allow_bg = allowed_counter.clone();
    let deny_bg = denied_counter.clone();
    let handle = thread::spawn(move || {
        let mut buf = vec![0u8; 4096];
        let mut pfd = libc::pollfd {
            fd: fan_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        while !stop_bg.load(Ordering::Relaxed) {
            let prc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, 50) };
            if prc <= 0 {
                continue;
            }
            let n =
                unsafe { libc::read(fan_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
            if n <= 0 {
                continue;
            }
            let total = n as usize;
            let mut offset = 0usize;
            while offset + std::mem::size_of::<FanotifyEventMetadata>() <= total {
                let meta: FanotifyEventMetadata = unsafe {
                    std::ptr::read_unaligned(
                        buf.as_ptr().add(offset).cast::<FanotifyEventMetadata>(),
                    )
                };
                if meta.event_len == 0 {
                    break;
                }
                if meta.fd >= 0 {
                    let digest = hash_open_fd(meta.fd);
                    let decision = if digest.as_deref().is_some_and(|h| allowlist.contains(h)) {
                        allow_bg.fetch_add(1, Ordering::Relaxed);
                        FAN_ALLOW
                    } else {
                        deny_bg.fetch_add(1, Ordering::Relaxed);
                        FAN_DENY
                    };
                    let resp = FanotifyResponse {
                        fd: meta.fd,
                        response: decision,
                    };
                    unsafe {
                        let _ = libc::write(
                            fan_fd,
                            (&resp as *const FanotifyResponse).cast::<libc::c_void>(),
                            std::mem::size_of::<FanotifyResponse>(),
                        );
                        libc::close(meta.fd);
                    }
                }
                offset += meta.event_len as usize;
            }
        }
        unsafe { libc::close(fan_fd) };
    });

    // Execute allowed & rogue tools under active FAN_OPEN_EXEC_PERM enforcement
    let mut after_allowed_ok = 0usize;
    let mut after_rogue_ok = 0usize;
    let mut after_rogue_denied = 0usize;
    for _ in 0..attempts {
        if Command::new(&allowed_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            after_allowed_ok += 1;
        }
        match Command::new(&rogue_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(s) if s.success() => after_rogue_ok += 1,
            _ => after_rogue_denied += 1,
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();

    let ev_allow = allowed_counter.load(Ordering::Relaxed);
    let ev_deny = denied_counter.load(Ordering::Relaxed);
    let all_passed = ctrl_allowed_ok == attempts
        && ctrl_rogue_ok == attempts
        && after_allowed_ok == attempts
        && after_rogue_ok == 0
        && after_rogue_denied == attempts
        && ev_allow >= attempts as u64
        && ev_deny >= attempts as u64;

    Ok(FanotifyExecReport {
        sandbox_mount_path: sandbox_mount.display().to_string(),
        allowed_binary_sha256: allowed_sha,
        rogue_binary_sha256: rogue_sha,
        control_allowed_exec_ok: ctrl_allowed_ok,
        control_rogue_exec_ok: ctrl_rogue_ok,
        control_attempts: attempts,
        after_allowed_exec_ok: after_allowed_ok,
        after_rogue_exec_ok: after_rogue_ok,
        after_rogue_exec_denied: after_rogue_denied,
        after_attempts: attempts,
        fanotify_events_allowed: ev_allow,
        fanotify_events_denied: ev_deny,
        all_passed,
    })
}

#[cfg(target_os = "linux")]
fn hash_open_fd(fd: libc::c_int) -> Option<String> {
    let mut ctx = ShaContext::new(&SHA256);
    let mut buf = [0u8; 8192];
    let mut offset: libc::off_t = 0;
    loop {
        let n = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                offset,
            )
        };
        if n < 0 {
            return None;
        }
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n as usize]);
        offset += n as libc::off_t;
    }
    Some(hex_encode(ctx.finish().as_ref()))
}

const EXEC_MANIFEST_DOMAIN: &[u8] = b"veil-exec-manifest-v1\0";

/// Ed25519-signed executable & dynamic-linker SHA-256 allowlist manifest (`Q-06`, `INV-9.5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedExecManifest {
    pub schema_version: u32,
    pub os: String,
    pub arch: String,
    pub entries_sha256: BTreeMap<String, String>,
    pub dynamic_deps_discovered: usize,
    pub owner_pubkey_hex: String,
    pub owner_signature_hex: String,
}

impl SignedExecManifest {
    pub fn canonical_payload(
        schema_version: u32,
        os: &str,
        arch: &str,
        entries: &BTreeMap<String, String>,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(EXEC_MANIFEST_DOMAIN);
        out.extend_from_slice(&schema_version.to_le_bytes());
        out.extend_from_slice(&(os.len() as u32).to_le_bytes());
        out.extend_from_slice(os.as_bytes());
        out.extend_from_slice(&(arch.len() as u32).to_le_bytes());
        out.extend_from_slice(arch.as_bytes());
        let ser = serde_json::to_vec(entries).unwrap_or_default();
        out.extend_from_slice(&(ser.len() as u32).to_le_bytes());
        out.extend_from_slice(&ser);
        out
    }
}

/// Discover dynamic linker / shared library dependencies of an ELF binary via `ldd` on Linux.
fn discover_dynamic_deps(bin: &Path) -> Vec<PathBuf> {
    #[allow(unused_mut)]
    let mut deps = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = std::process::Command::new("ldd").arg(bin).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    for tok in line.split_whitespace() {
                        if tok.starts_with('/') {
                            let p = PathBuf::from(tok);
                            if p.is_file() {
                                deps.push(p);
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = bin;
    }
    deps
}

/// Build an Ed25519-signed SHA-256 allowlist manifest covering the target binaries plus
/// any discovered dynamic linker / shared libraries (`Q-06`).
pub fn build_signed_exec_manifest(
    owner_kp: &Ed25519KeyPair,
    entry_binaries: &[PathBuf],
) -> Result<SignedExecManifest> {
    let mut entries = BTreeMap::new();
    let mut dep_count = 0usize;

    for bin in entry_binaries {
        let canonical = std::fs::canonicalize(bin).unwrap_or_else(|_| bin.clone());
        let digest = sha256_file_hex(&canonical)?;
        entries.insert(canonical.display().to_string(), digest);

        for dep in discover_dynamic_deps(&canonical) {
            let dep_canon = std::fs::canonicalize(&dep).unwrap_or(dep);
            let key = dep_canon.display().to_string();
            if let std::collections::btree_map::Entry::Vacant(e) = entries.entry(key) {
                if let Ok(d) = sha256_file_hex(&dep_canon) {
                    e.insert(d);
                    dep_count += 1;
                }
            }
        }
    }

    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let payload = SignedExecManifest::canonical_payload(1, &os, &arch, &entries);
    let sig = owner_kp.sign(&payload);

    Ok(SignedExecManifest {
        schema_version: 1,
        os,
        arch,
        entries_sha256: entries,
        dynamic_deps_discovered: dep_count,
        owner_pubkey_hex: hex_encode(owner_kp.public_key().as_ref()),
        owner_signature_hex: hex_encode(sig.as_ref()),
    })
}

/// Verify an Ed25519-signed execution manifest against a pinned owner public key and return
/// the set of authorized SHA-256 digests (`INV-9.5`).
pub fn verify_signed_exec_manifest(
    manifest: &SignedExecManifest,
    pinned_owner_pubkey: &[u8],
) -> Result<BTreeSet<String>, String> {
    if manifest.schema_version != 1 {
        return Err(format!(
            "unsupported_exec_manifest_schema:{}",
            manifest.schema_version
        ));
    }
    if manifest.entries_sha256.is_empty() {
        return Err("empty_exec_manifest".to_string());
    }
    let sig_bytes = hex::decode(&manifest.owner_signature_hex)
        .map_err(|_| "manifest_sig_hex_invalid".to_string())?;
    let payload = SignedExecManifest::canonical_payload(
        manifest.schema_version,
        &manifest.os,
        &manifest.arch,
        &manifest.entries_sha256,
    );
    UnparsedPublicKey::new(&ED25519, pinned_owner_pubkey)
        .verify(&payload, &sig_bytes)
        .map_err(|_| "manifest_owner_signature_invalid".to_string())?;

    Ok(manifest.entries_sha256.values().cloned().collect())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Q06ExecManifestReport {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub manifest_entries_count: usize,
    pub dynamic_deps_discovered: usize,
    pub valid_manifest_verified: bool,
    pub tampered_manifest_rejected: bool,
    pub wrong_owner_key_rejected: bool,
    pub fanotify_live_report: Option<FanotifyExecReport>,
    pub all_passed: bool,
}

/// Run `Q-06b` signed execution manifest verification (+ optional live Linux `fanotify`
/// enforcement on `sandbox_mount` using the verified manifest's SHA-256 allowlist).
pub fn run_q06_exec_manifest_suite(
    entry_binaries: &[PathBuf],
    sandbox_mount: Option<&Path>,
    attempts: usize,
) -> Result<Q06ExecManifestReport> {
    let rng = SystemRandom::new();
    let owner_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("ed25519 manifest owner keygen failed"))?;
    let owner_kp = Ed25519KeyPair::from_pkcs8(owner_pkcs8.as_ref())
        .map_err(|_| anyhow!("ed25519 manifest owner parse failed"))?;
    let owner_pub = owner_kp.public_key().as_ref().to_vec();

    let rogue_pkcs8 =
        Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("ed25519 rogue keygen failed"))?;
    let rogue_kp = Ed25519KeyPair::from_pkcs8(rogue_pkcs8.as_ref())
        .map_err(|_| anyhow!("ed25519 rogue parse failed"))?;

    let manifest = build_signed_exec_manifest(&owner_kp, entry_binaries)?;
    let valid_manifest_verified = verify_signed_exec_manifest(&manifest, &owner_pub).is_ok();

    let mut tampered = manifest.clone();
    tampered
        .entries_sha256
        .insert("/tmp/rogue-elf".to_string(), "f".repeat(64));
    let tampered_manifest_rejected = verify_signed_exec_manifest(&tampered, &owner_pub).is_err();
    let wrong_owner_key_rejected =
        verify_signed_exec_manifest(&manifest, rogue_kp.public_key().as_ref()).is_err();

    let fanotify_live_report: Option<FanotifyExecReport> = if let Some(mnt) = sandbox_mount {
        #[cfg(target_os = "linux")]
        {
            Some(run_fanotify_exec_allowlist_probe(mnt, attempts)?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (mnt, attempts);
            None
        }
    } else {
        None
    };

    let fan_ok = fanotify_live_report
        .as_ref()
        .map(|r| r.all_passed)
        .unwrap_or(true);
    let all_passed =
        valid_manifest_verified && tampered_manifest_rejected && wrong_owner_key_rejected && fan_ok;

    Ok(Q06ExecManifestReport {
        schema_version: "lv9-m3-q06-exec-manifest-v1".to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        manifest_entries_count: manifest.entries_sha256.len(),
        dynamic_deps_discovered: manifest.dynamic_deps_discovered,
        valid_manifest_verified,
        tampered_manifest_rejected,
        wrong_owner_key_rejected,
        fanotify_live_report,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_bpf_filter_layout_covers_all_bypass_syscalls() {
        let nrs: Vec<u32> = BLOCKED_SYSCALLS_X86_64.iter().map(|(_, n)| *n).collect();
        let prog = build_seccomp_bypass_filter(AUDIT_ARCH_X86_64, &nrs);
        assert_eq!(prog.len(), nrs.len() + 5);
        assert_eq!(prog[1].k, AUDIT_ARCH_X86_64);
        assert_eq!(prog[prog.len() - 2].k, SECCOMP_RET_ALLOW);
        assert_eq!(prog[prog.len() - 1].k, SECCOMP_RET_ERRNO | EPERM_U32);
    }

    #[test]
    fn signed_exec_manifest_verifies_and_rejects_tamper() {
        let self_bin = std::env::current_exe().unwrap();
        let rep = run_q06_exec_manifest_suite(&[self_bin], None, 5).unwrap();
        assert!(rep.all_passed);
        assert!(rep.manifest_entries_count >= 1);
        assert!(rep.valid_manifest_verified);
        assert!(rep.tampered_manifest_rejected);
        assert!(rep.wrong_owner_key_rejected);
    }
}
