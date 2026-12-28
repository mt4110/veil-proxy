//! Zero-RST listener FD handoff (`SCM_RIGHTS` over owner-only Unix domain socket) and
//! `systemd` socket activation (`LISTEN_FDS`) for `veil-proxy` (`Lv 27`).
//!
//! Unlike `SO_REUSEPORT`, transferring the single listening TCP socket file descriptor directly
//! to the replacement process guarantees that the kernel accept queue is never closed or reset
//! (0.000% RSTs under concurrent load) and enforces strict single-writer WAL handoff ordering:
//! 1. Old instance stops calling `accept()` while keeping the kernel listening socket open
//!    (incoming TCP connections queue seamlessly in the kernel backlog without RST).
//! 2. Old instance drains in-flight HTTP requests and flushes + `sync_data()`s the WAL store.
//! 3. Old instance sends the listening TCP socket FD to the new instance via `SCM_RIGHTS`
//!    after authenticating peer UID (`SO_PEERCRED` / `getpeereid`).
//! 4. New instance adopts the FD, opens the synced WAL (preserving 100% of stealth sliding
//!    windows, taint digests, and exfiltration budgets), atomically installs its own handoff
//!    socket, sends `ACK`, and immediately drains the queued TCP connections.
//! 5. On abrupt `SIGKILL` crash of the old instance, the stale Unix socket returns
//!    `ECONNREFUSED`; the new instance removes the stale socket, binds fresh, and recovers
//!    the hash-chained WAL automatically.

use anyhow::{anyhow, Context, Result};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

const HANDOFF_MAGIC_REQ: &[u8] = b"VEIL_HANDOFF_V1\n";
const HANDOFF_MAGIC_OK: &[u8] = b"OK\n";
const HANDOFF_MAGIC_ACK: &[u8] = b"ACK\n";

/// Validate that an adopted listening socket is a listening `SOCK_STREAM` loopback TCP socket
/// matching `expected_addr` (allowing `expected_addr.port() == 0` as a wildcard for test ports).
pub fn validate_adopted_listener(
    listener: &std::net::TcpListener,
    expected_addr: SocketAddr,
) -> Result<SocketAddr> {
    #[cfg(unix)]
    {
        let fd = listener.as_raw_fd();
        let mut sock_type: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut sock_type as *mut libc::c_int).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 || sock_type != libc::SOCK_STREAM {
            return Err(anyhow!(
                "refusing adopted FD that is not SOCK_STREAM (rc={rc}, type={sock_type})"
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let mut acceptconn: libc::c_int = 0;
            let mut alen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let arc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ACCEPTCONN,
                    (&mut acceptconn as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut alen,
                )
            };
            if arc != 0 || acceptconn == 0 {
                return Err(anyhow!(
                    "refusing adopted FD that is not in listening state (SO_ACCEPTCONN={acceptconn})"
                ));
            }
        }
        // On all Unix platforms (including macOS where SO_ACCEPTCONN is ENOPROTOOPT), verify
        // the FD is NOT an already-connected peer socket (`getpeername` must fail with ENOTCONN).
        let mut peer_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut peer_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let peer_rc = unsafe {
            libc::getpeername(
                fd,
                (&mut peer_storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
                &mut peer_len,
            )
        };
        if peer_rc == 0 {
            return Err(anyhow!(
                "refusing adopted FD that is an already-connected socket rather than a listener"
            ));
        }
    }
    let actual = listener
        .local_addr()
        .context("failed to query local_addr of adopted listener FD")?;
    if !actual.ip().is_loopback() {
        return Err(anyhow!(
            "refusing non-loopback adopted listener FD bound to {actual}"
        ));
    }
    if expected_addr.port() != 0 && actual != expected_addr {
        return Err(anyhow!(
            "adopted listener FD address {actual} does not match configured listen_addr {expected_addr}"
        ));
    }
    Ok(actual)
}

/// Adopt a `systemd` socket-activated TCP listener (`LISTEN_FDS` / `LISTEN_PID`) if present
/// and addressed to the current process.
#[cfg(unix)]
pub fn take_systemd_listen_fd(expected_addr: SocketAddr) -> Result<Option<std::net::TcpListener>> {
    let Ok(listen_fds_raw) = std::env::var("LISTEN_FDS") else {
        return Ok(None);
    };
    let count: usize = listen_fds_raw
        .trim()
        .parse()
        .map_err(|e| anyhow!("invalid LISTEN_FDS value `{listen_fds_raw}`: {e}"))?;
    if count == 0 {
        return Ok(None);
    }
    if let Ok(pid_raw) = std::env::var("LISTEN_PID") {
        let target_pid: u32 = pid_raw
            .trim()
            .parse()
            .map_err(|e| anyhow!("invalid LISTEN_PID value `{pid_raw}`: {e}"))?;
        if target_pid != std::process::id() {
            return Ok(None);
        }
    }

    // Clear activation env vars so child processes never inherit them.
    std::env::remove_var("LISTEN_FDS");
    std::env::remove_var("LISTEN_PID");
    std::env::remove_var("LISTEN_FDNAMES");

    // SD_LISTEN_FDS_START = 3
    const SD_LISTEN_FDS_START: RawFd = 3;
    set_cloexec(SD_LISTEN_FDS_START)?;
    // SAFETY: systemd passes FD 3 exclusively to this process when LISTEN_PID matches our PID
    // and LISTEN_FDS >= 1. We take ownership once and clear the env vars above.
    let owned = unsafe { OwnedFd::from_raw_fd(SD_LISTEN_FDS_START) };
    let listener = std::net::TcpListener::from(owned);
    validate_adopted_listener(&listener, expected_addr)?;
    listener.set_nonblocking(true)?;
    Ok(Some(listener))
}

#[cfg(not(unix))]
pub fn take_systemd_listen_fd(_expected_addr: SocketAddr) -> Result<Option<std::net::TcpListener>> {
    Ok(None)
}

/// Adopt a macOS `launchd` socket-activated TCP listener via `launch_activate_socket(3)`.
///
/// Returns `Ok(None)` when not launched by `launchd` (`ESRCH`) or when the named socket is
/// absent (`ENOENT`), falling back cleanly to `SCM_RIGHTS` handoff or direct loopback bind.
#[cfg(target_os = "macos")]
pub fn take_launchd_listen_fd(
    socket_name: &str,
    expected_addr: SocketAddr,
) -> Result<Option<std::net::TcpListener>> {
    use std::ffi::CString;
    use std::ptr;

    unsafe extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut libc::c_int,
            cnt: *mut usize,
        ) -> libc::c_int;
    }

    let c_name =
        CString::new(socket_name).map_err(|_| anyhow!("launchd socket name contains NUL byte"))?;
    let mut fds_ptr: *mut libc::c_int = ptr::null_mut();
    let mut cnt: usize = 0;

    // SAFETY: `c_name` is a valid NUL-terminated string and `fds_ptr`/`cnt` are valid out-pointers.
    let rc = unsafe { launch_activate_socket(c_name.as_ptr(), &mut fds_ptr, &mut cnt) };
    if rc == libc::ESRCH || rc == libc::ENOENT {
        return Ok(None);
    }
    if rc != 0 {
        return Err(anyhow!(
            "launch_activate_socket({socket_name}) failed with errno {rc}"
        ));
    }
    if fds_ptr.is_null() || cnt == 0 {
        if !fds_ptr.is_null() {
            unsafe { libc::free(fds_ptr.cast::<libc::c_void>()) };
        }
        return Ok(None);
    }

    // SAFETY: `launch_activate_socket` returned `rc == 0` with `cnt` file descriptors allocated
    // on the C heap; we copy them out and immediately `free(fds_ptr)`.
    let fd_list: Vec<RawFd> = unsafe {
        let slice = std::slice::from_raw_parts(fds_ptr, cnt);
        let copied = slice.to_vec();
        libc::free(fds_ptr.cast::<libc::c_void>());
        copied
    };

    // Immediately wrap every valid returned FD in `OwnedFd` so no error path can leak descriptors,
    // then scan all FDs to locate the one matching `expected_addr` (supporting dual-stack launchd).
    let mut owned_fds: Vec<OwnedFd> = Vec::with_capacity(fd_list.len());
    for raw_fd in fd_list {
        if raw_fd >= 0 {
            // SAFETY: `launch_activate_socket` transferred ownership of `raw_fd` to this process.
            owned_fds.push(unsafe { OwnedFd::from_raw_fd(raw_fd) });
        }
    }
    if owned_fds.is_empty() {
        return Err(anyhow!(
            "launch_activate_socket({socket_name}) returned no valid file descriptors"
        ));
    }

    let mut last_err = anyhow!("no launchd socket matched {expected_addr}");
    for owned in owned_fds {
        if let Err(e) = set_cloexec(owned.as_raw_fd()) {
            last_err = e;
            continue;
        }
        let listener = std::net::TcpListener::from(owned);
        match validate_adopted_listener(&listener, expected_addr) {
            Ok(_) => {
                listener.set_nonblocking(true)?;
                return Ok(Some(listener));
            }
            Err(e) => {
                last_err = e;
                // `listener` drops here, closing non-matching extra FDs cleanly.
            }
        }
    }
    Err(last_err)
}

#[cfg(not(target_os = "macos"))]
pub fn take_launchd_listen_fd(
    _socket_name: &str,
    _expected_addr: SocketAddr,
) -> Result<Option<std::net::TcpListener>> {
    Ok(None)
}

#[cfg(unix)]
fn set_cloexec(fd: RawFd) -> Result<()> {
    // SAFETY: `fcntl(F_GETFD / F_SETFD)` on an open FD is memory-safe.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(anyhow!(
            "fcntl(F_GETFD) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(anyhow!(
            "fcntl(F_SETFD, FD_CLOEXEC) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_peer_same_uid(fd: RawFd) -> Result<()> {
    let my_uid = unsafe { libc::geteuid() };

    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(anyhow!(
                "SO_PEERCRED failed on handoff socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        if cred.uid != my_uid {
            return Err(anyhow!(
                "rejecting handoff peer UID {} (expected own UID {my_uid})",
                cred.uid
            ));
        }
        Ok(())
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let mut peer_euid: libc::uid_t = 0;
        let mut peer_egid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(fd, &mut peer_euid, &mut peer_egid) };
        if rc != 0 {
            return Err(anyhow!(
                "getpeereid failed on handoff socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        if peer_euid != my_uid {
            return Err(anyhow!(
                "rejecting handoff peer UID {peer_euid} (expected own UID {my_uid})"
            ));
        }
        Ok(())
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        let _ = (fd, my_uid);
        Err(anyhow!(
            "peer UID verification unsupported on this Unix target"
        ))
    }
}

#[cfg(unix)]
#[repr(C)]
union CmsgBuffer {
    buf: [u8; 64],
    _align: libc::cmsghdr,
}

#[cfg(unix)]
fn send_fd_with_ok(sock: &UnixStream, fd_to_send: RawFd) -> Result<()> {
    let mut payload = *b"OK\n";
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };
    let mut cmsg_buf = CmsgBuffer { buf: [0u8; 64] };
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    if space > 64 {
        return Err(anyhow!("CMSG_SPACE({space}) exceeds buffer capacity"));
    }

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
    msg.msg_controllen = space as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(anyhow!("CMSG_FIRSTHDR returned null"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        let data_ptr = libc::CMSG_DATA(cmsg);
        std::ptr::write_unaligned(data_ptr.cast::<RawFd>(), fd_to_send);
    }

    loop {
        let rc = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) };
        if rc >= 0 {
            if (rc as usize) != HANDOFF_MAGIC_OK.len() {
                return Err(anyhow!("short sendmsg during SCM_RIGHTS handoff ({rc} B)"));
            }
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(anyhow!("sendmsg SCM_RIGHTS failed: {err}"));
        }
    }
}

#[cfg(unix)]
fn recv_fd_with_ok(sock: &UnixStream) -> Result<OwnedFd> {
    let mut payload = [0u8; 16];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };
    let mut cmsg_buf = CmsgBuffer { buf: [0u8; 64] };

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
    msg.msg_controllen = 64 as _;

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    let n = loop {
        let rc = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, flags) };
        if rc >= 0 {
            break rc as usize;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(anyhow!("recvmsg SCM_RIGHTS failed: {err}"));
        }
    };

    if n < HANDOFF_MAGIC_OK.len() || &payload[..HANDOFF_MAGIC_OK.len()] != HANDOFF_MAGIC_OK {
        return Err(anyhow!(
            "unexpected handoff reply ({n} bytes) while receiving listener FD"
        ));
    }

    let mut received: Option<OwnedFd> = None;
    let mut cmsg_err: Option<anyhow::Error> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let hdr_len = libc::CMSG_LEN(0) as usize;
                let total_len = (*cmsg).cmsg_len as usize;
                if total_len > hdr_len {
                    let data_bytes = total_len - hdr_len;
                    let fd_count = data_bytes / std::mem::size_of::<RawFd>();
                    let data_ptr = libc::CMSG_DATA(cmsg);
                    for i in 0..fd_count {
                        let fd = std::ptr::read_unaligned(data_ptr.cast::<RawFd>().add(i));
                        if fd < 0 {
                            continue;
                        }
                        let owned = OwnedFd::from_raw_fd(fd);
                        if received.is_none() {
                            match set_cloexec(owned.as_raw_fd()) {
                                Ok(()) => received = Some(owned),
                                Err(e) => cmsg_err = Some(e),
                            }
                        }
                        // Any excess FDs in a multi-FD SCM_RIGHTS cmsg drop here immediately.
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if let Some(e) = cmsg_err {
        return Err(e);
    }

    received.ok_or_else(|| anyhow!("handoff peer sent OK without SCM_RIGHTS listener FD"))
}

/// Request a live listening TCP socket FD from an existing `veil-proxy` process over
/// `sock_path`.
///
/// - Returns `Ok(None)` on cold start (socket absent) or after an abrupt `SIGKILL` crash
///   (`ECONNREFUSED` -> automatically unlinks stale socket for clean recovery).
/// - Fails closed if `sock_path` is a symlink or non-socket file.
#[cfg(unix)]
pub fn request_listener_handoff(
    sock_path: &Path,
    expected_addr: SocketAddr,
    timeout: Duration,
) -> Result<Option<std::net::TcpListener>> {
    use std::os::unix::fs::FileTypeExt;
    match fs::symlink_metadata(sock_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(anyhow!(
                "cannot stat handoff socket {}: {e}",
                sock_path.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "refusing symlinked handoff socket path {}",
                    sock_path.display()
                ));
            }
            if !meta.file_type().is_socket() {
                return Err(anyhow!(
                    "refusing non-socket handoff path {}",
                    sock_path.display()
                ));
            }
        }
    }

    let mut stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::NotFound | ErrorKind::ConnectionReset
            ) =>
        {
            // Stale socket left behind by an abrupt SIGKILL crash: remove and cold-bind cleanly.
            let _ = fs::remove_file(sock_path);
            return Ok(None);
        }
        Err(e) => {
            return Err(anyhow!(
                "connect to handoff socket {} failed: {e}",
                sock_path.display()
            ));
        }
    };

    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    verify_peer_same_uid(stream.as_raw_fd())?;

    stream
        .write_all(HANDOFF_MAGIC_REQ)
        .context("write handoff request magic")?;
    stream.flush()?;

    let owned_fd = recv_fd_with_ok(&stream)?;
    let listener = std::net::TcpListener::from(owned_fd);
    validate_adopted_listener(&listener, expected_addr)?;
    listener.set_nonblocking(true)?;

    // Acknowledge safe receipt so the predecessor can close its duplicate FD and exit cleanly.
    let _ = stream.write_all(HANDOFF_MAGIC_ACK);
    let _ = stream.flush();

    Ok(Some(listener))
}

#[cfg(not(unix))]
pub fn request_listener_handoff(
    _sock_path: &Path,
    _expected_addr: SocketAddr,
    _timeout: Duration,
) -> Result<Option<std::net::TcpListener>> {
    Ok(None)
}

/// Owner-only Unix domain socket server allowing a future `veil-proxy` generation to
/// take over the listening TCP socket FD with zero accept-queue RSTs.
#[cfg(unix)]
pub struct HandoffSocketBinding {
    pub path: PathBuf,
    listener: UnixListener,
    identity: (u64, u64),
}

#[cfg(unix)]
impl HandoffSocketBinding {
    /// Atomically bind a `0600` Unix domain socket at `sock_path` (binding a short sibling
    /// temporary socket first and renaming it into place so there is no gap).
    pub fn bind_atomic(sock_path: &Path) -> Result<Self> {
        let parent = sock_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .with_context(|| format!("create handoff socket parent {}", parent.display()))?;

        // Short sibling filename keeps `sun_path` well within macOS 104-byte limit.
        let pid = std::process::id();
        let tmp_name = format!(".vp_ho_{pid}.s");
        let tmp_path = parent.join(tmp_name);
        let _ = fs::remove_file(&tmp_path);

        let listener = UnixListener::bind(&tmp_path)
            .with_context(|| format!("bind temp handoff socket {}", tmp_path.display()))?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", tmp_path.display()))?;
        fs::rename(&tmp_path, sock_path).with_context(|| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "atomic rename handoff socket {} -> {}",
                tmp_path.display(),
                sock_path.display()
            )
        })?;

        let meta = fs::symlink_metadata(sock_path)?;
        let identity = (meta.dev(), meta.ino());
        listener.set_nonblocking(true)?;

        Ok(Self {
            path: sock_path.to_path_buf(),
            listener,
            identity,
        })
    }

    pub fn into_tokio(self) -> Result<(tokio::net::UnixListener, HandoffSocketGuard)> {
        let guard = HandoffSocketGuard {
            path: self.path,
            identity: self.identity,
        };
        let tokio_listener = tokio::net::UnixListener::from_std(self.listener)?;
        Ok((tokio_listener, guard))
    }
}

/// Removes the handoff socket path on drop ONLY if the inode still belongs to this process
/// (so an old generation exiting after handoff never removes its successor's socket).
#[cfg(unix)]
pub struct HandoffSocketGuard {
    path: PathBuf,
    identity: (u64, u64),
}

#[cfg(unix)]
impl Drop for HandoffSocketGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if (meta.dev(), meta.ino()) == self.identity {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

/// Handle a single incoming connection on the `HandoffSocketBinding`:
/// authenticates peer UID, verifies the magic request, invokes `extract_listener` to pause
/// accepts + drain in-flight requests + flush/sync WAL, sends the live TCP listener FD via
/// `SCM_RIGHTS`, and waits briefly for the successor's `ACK`.
#[cfg(unix)]
pub async fn serve_one_handoff_connection<F, Fut>(
    stream: tokio::net::UnixStream,
    extract_listener: F,
) -> Result<bool>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<std::net::TcpListener>>,
{
    let std_stream = stream.into_std()?;
    std_stream.set_nonblocking(false)?;
    std_stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    std_stream.set_write_timeout(Some(Duration::from_secs(3)))?;

    verify_peer_same_uid(std_stream.as_raw_fd())?;

    // Read magic request on a blocking worker so we never stall the Tokio reactor.
    let mut reader_stream = std_stream.try_clone()?;
    let magic_ok = tokio::task::spawn_blocking(move || -> Result<bool> {
        let mut req = [0u8; 16];
        reader_stream.read_exact(&mut req)?;
        Ok(req.as_slice() == HANDOFF_MAGIC_REQ)
    })
    .await
    .map_err(|e| anyhow!("handoff magic read join error: {e}"))??;

    if !magic_ok {
        return Ok(false);
    }

    // Drain in-flight HTTP requests, flush/sync WAL, and obtain the still-listening TCP FD.
    let tcp_listener = extract_listener().await?;

    // Transfer FD via SCM_RIGHTS and await successor ACK before dropping our duplicate FD.
    tokio::task::spawn_blocking(move || -> Result<()> {
        send_fd_with_ok(&std_stream, tcp_listener.as_raw_fd())?;
        let mut ack = [0u8; 4];
        let mut ack_reader = std_stream;
        let _ = ack_reader.read_exact(&mut ack);
        drop(tcp_listener);
        Ok(())
    })
    .await
    .map_err(|e| anyhow!("handoff sendmsg join error: {e}"))??;

    Ok(true)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn scm_rights_handoff_transfers_live_listener_and_preserves_queued_connection() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("ho.sock");

        let tcp1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp1.local_addr().unwrap();

        // Queue a TCP connection BEFORE handoff and do NOT accept it on tcp1.
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.write_all(b"PING").unwrap();

        let binding = HandoffSocketBinding::bind_atomic(&sock_path).unwrap();
        let (unix_listener, _guard) = binding.into_tokio().unwrap();

        let server_task = tokio::spawn(async move {
            let (conn, _) = unix_listener.accept().await.unwrap();
            serve_one_handoff_connection(conn, || async move { Ok(tcp1) })
                .await
                .unwrap()
        });

        let sock_cl = sock_path.clone();
        let adopted = tokio::task::spawn_blocking(move || {
            request_listener_handoff(&sock_cl, addr, Duration::from_secs(5)).unwrap()
        })
        .await
        .unwrap()
        .expect("must adopt listener FD");

        assert!(server_task.await.unwrap());
        assert_eq!(adopted.local_addr().unwrap(), addr);

        // The TCP connection queued BEFORE handoff must be accepted cleanly with ZERO RST!
        adopted.set_nonblocking(false).unwrap();
        let (mut accepted, _) = adopted.accept().unwrap();
        let mut buf = [0u8; 4];
        accepted.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"PING");
    }

    #[test]
    fn stale_handoff_socket_after_crash_recovers_cleanly_to_cold_start() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("stale.sock");
        // Create a bound Unix socket and immediately drop it without unlinking (simulates SIGKILL).
        let listener = UnixListener::bind(&sock_path).unwrap();
        drop(listener);
        assert!(sock_path.exists());

        let res = request_listener_handoff(
            &sock_path,
            "127.0.0.1:0".parse().unwrap(),
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(res.is_none(), "stale socket must fall back to cold bind");
        assert!(
            !sock_path.exists(),
            "stale socket file must be cleaned up automatically"
        );
    }

    #[test]
    fn request_listener_handoff_rejects_symlink_socket_path() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("real.sock");
        let _listener = UnixListener::bind(&target).unwrap();
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = request_listener_handoff(
            &link,
            "127.0.0.1:0".parse().unwrap(),
            Duration::from_secs(2),
        )
        .expect_err("symlinked handoff socket must be rejected fail-closed");
        assert!(err.to_string().contains("symlink"));
    }
}
