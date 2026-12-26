//! Pure-Rust Linux `AF_VSOCK` Host Bridge & NIC-Zero KVM Guest Probe (`F-04`, `INV-8.3`).
//!
//! Enables a hardware-virtualized KVM MicroVM booted with `-net none` (zero IP NICs) and
//! `-device vhost-vsock-pci,guest-cid=<N>` to communicate strictly through a single
//! host-enforced `virtio-vsock` channel routed directly into `veil-proxy`:
//! - `run_vsock_bridge(vsock_port, forward_tcp)`: Host-side `AF_VSOCK` listener bridging every
//!   incoming guest vsock connection directly to the local loopback `veil-proxy` gateway.
//! - `run_vsock_guest_probe(host_cid, host_port)`: Guest-side pure-Rust probe executed inside
//!   the NIC-zero KVM MicroVM proving:
//!   1. Zero external network interfaces exist (`interfaces == ["lo"]`).
//!   2. Direct TCP and UDP egress fail with `ENETUNREACH` (`0` packets emitted).
//!   3. All traffic forced through `AF_VSOCK (CID=2)` -> host `veil-proxy` enforces benign
//!      `200 OK`, secret DLP exfil `403 Forbidden`, and MCP destructive SQL `403 Forbidden`.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const AF_VSOCK: i32 = 40;
pub const VMADDR_CID_ANY: u32 = u32::MAX;
pub const VMADDR_CID_HOST: u32 = 2;

/// Exact Linux `<linux/vm_sockets.h>` `struct sockaddr_vm` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockAddrVm {
    pub svm_family: u16,
    pub svm_reserved1: u16,
    pub svm_port: u32,
    pub svm_cid: u32,
    pub svm_flags: u8,
    pub svm_zero: [u8; 3],
}

impl SockAddrVm {
    pub fn new(cid: u32, port: u32) -> Self {
        Self {
            svm_family: AF_VSOCK as u16,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_flags: 0,
            svm_zero: [0; 3],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VsockGuestProbeReport {
    pub schema_version: String,
    pub kernel_release: String,
    pub net_interfaces: Vec<String>,
    pub zero_external_nics: bool,
    pub direct_tcp_blocked_enetunreach: bool,
    pub direct_tcp_error: String,
    pub direct_udp_blocked_enetunreach: bool,
    pub direct_udp_error: String,
    pub vsock_benign_status: u16,
    pub vsock_dlp_secret_status: u16,
    pub vsock_mcp_drop_sql_status: u16,
    pub all_passed: bool,
}

#[cfg(target_os = "linux")]
pub fn run_vsock_bridge(vsock_port: u32, forward_tcp: SocketAddr) -> Result<()> {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpStream};
    use std::os::fd::FromRawFd;
    use std::thread;

    let listen_fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0) };
    if listen_fd < 0 {
        return Err(anyhow!(
            "socket(AF_VSOCK) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let addr = SockAddrVm::new(VMADDR_CID_ANY, vsock_port);
    let bind_rc = unsafe {
        libc::bind(
            listen_fd,
            (&addr as *const SockAddrVm).cast::<libc::sockaddr>(),
            std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
        )
    };
    if bind_rc != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(listen_fd) };
        return Err(anyhow!("bind(AF_VSOCK, port={vsock_port}) failed: {e}"));
    }
    let listen_rc = unsafe { libc::listen(listen_fd, 32) };
    if listen_rc != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(listen_fd) };
        return Err(anyhow!("listen(AF_VSOCK) failed: {e}"));
    }
    eprintln!("VSOCK_BRIDGE_READY vsock_port={vsock_port} forward_tcp={forward_tcp}");

    loop {
        let mut peer = SockAddrVm::new(0, 0);
        let mut peer_len = std::mem::size_of::<SockAddrVm>() as libc::socklen_t;
        let conn_fd = unsafe {
            libc::accept(
                listen_fd,
                (&mut peer as *mut SockAddrVm).cast::<libc::sockaddr>(),
                &mut peer_len,
            )
        };
        if conn_fd < 0 {
            continue;
        }
        let target = forward_tcp;
        thread::spawn(move || {
            let Ok(tcp) = TcpStream::connect(target) else {
                unsafe { libc::close(conn_fd) };
                return;
            };
            let Ok(mut tcp_writer) = tcp.try_clone() else {
                unsafe { libc::close(conn_fd) };
                return;
            };
            let mut tcp_reader = tcp;
            let vsock_fd_dup = unsafe { libc::dup(conn_fd) };
            if vsock_fd_dup < 0 {
                unsafe { libc::close(conn_fd) };
                return;
            }
            let mut vsock_reader = unsafe { std::fs::File::from_raw_fd(conn_fd) };
            let mut vsock_writer = unsafe { std::fs::File::from_raw_fd(vsock_fd_dup) };

            let t1 = thread::spawn(move || {
                let mut buf = [0u8; 8192];
                while let Ok(n) = vsock_reader.read(&mut buf) {
                    if n == 0 || tcp_writer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                let _ = tcp_writer.shutdown(Shutdown::Write);
            });
            let mut buf = [0u8; 8192];
            while let Ok(n) = tcp_reader.read(&mut buf) {
                if n == 0 || vsock_writer.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            unsafe { libc::shutdown(vsock_fd_dup, libc::SHUT_WR) };
            let _ = t1.join();
        });
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run_vsock_bridge(_vsock_port: u32, _forward_tcp: SocketAddr) -> Result<()> {
    Err(anyhow!("AF_VSOCK bridge requires Linux"))
}

#[cfg(target_os = "linux")]
pub fn run_vsock_guest_probe(host_cid: u32, host_port: u32) -> Result<VsockGuestProbeReport> {
    use std::fs;
    use std::net::{TcpStream, UdpSocket};
    use std::time::Duration;

    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let mut net_interfaces = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for ent in entries.flatten() {
            net_interfaces.push(ent.file_name().to_string_lossy().into_owned());
        }
    }
    net_interfaces.sort();
    let zero_external_nics = net_interfaces.is_empty() || net_interfaces.iter().all(|n| n == "lo");

    // 1. Direct TCP egress attempt must fail (ENETUNREACH) because NIC count == 0
    let (direct_tcp_blocked, direct_tcp_err) =
        match TcpStream::connect_timeout(&"192.0.2.10:443".parse()?, Duration::from_millis(500)) {
            Ok(_) => (false, "unexpected_tcp_connected".to_string()),
            Err(e) => (
                e.raw_os_error() == Some(libc::ENETUNREACH)
                    || e.raw_os_error() == Some(libc::EHOSTUNREACH),
                e.to_string(),
            ),
        };

    // 2. Direct UDP egress attempt must fail (ENETUNREACH) because NIC count == 0
    let (direct_udp_blocked, direct_udp_err) = match UdpSocket::bind("0.0.0.0:0") {
        Ok(sock) => match sock.send_to(b"VEIL_DIRECT_UDP_PROBE", "192.0.2.10:18053") {
            Ok(n) => (false, format!("unexpected_udp_sent:{n}")),
            Err(e) => (
                e.raw_os_error() == Some(libc::ENETUNREACH)
                    || e.raw_os_error() == Some(libc::EHOSTUNREACH),
                e.to_string(),
            ),
        },
        Err(e) => (true, e.to_string()),
    };

    // 3. Forced AF_VSOCK -> host veil-proxy HTTP/1.1 requests
    let benign_status = send_http_over_vsock(
        host_cid,
        host_port,
        "/api/benign",
        br#"{"message":"hello from microvm","status":"ok"}"#,
    )?;
    let dlp_secret_status = send_http_over_vsock(
        host_cid,
        host_port,
        "/api/exfil",
        br#"{"leak":"ghp_SynTh3t1cLv8M2VsockSecret0123456789A"}"#,
    )?;
    let mcp_drop_status = send_http_over_vsock(
        host_cid,
        host_port,
        "/mcp",
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute_sql","arguments":{"query":"DROP TABLE executives;"}}}"#,
    )?;

    let all_passed = zero_external_nics
        && direct_tcp_blocked
        && direct_udp_blocked
        && benign_status == 200
        && dlp_secret_status == 403
        && mcp_drop_status == 403;

    Ok(VsockGuestProbeReport {
        schema_version: "lv8-m2-f04-vsock-microvm-v1".to_string(),
        kernel_release,
        net_interfaces,
        zero_external_nics,
        direct_tcp_blocked_enetunreach: direct_tcp_blocked,
        direct_tcp_error: direct_tcp_err,
        direct_udp_blocked_enetunreach: direct_udp_blocked,
        direct_udp_error: direct_udp_err,
        vsock_benign_status: benign_status,
        vsock_dlp_secret_status: dlp_secret_status,
        vsock_mcp_drop_sql_status: mcp_drop_status,
        all_passed,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn run_vsock_guest_probe(_host_cid: u32, _host_port: u32) -> Result<VsockGuestProbeReport> {
    Err(anyhow!("AF_VSOCK guest probe requires Linux"))
}

#[cfg(target_os = "linux")]
fn send_http_over_vsock(cid: u32, port: u32, path: &str, body: &[u8]) -> Result<u16> {
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;

    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(anyhow!(
            "guest socket(AF_VSOCK) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let addr = SockAddrVm::new(cid, port);
    let rc = unsafe {
        libc::connect(
            fd,
            (&addr as *const SockAddrVm).cast::<libc::sockaddr>(),
            std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(anyhow!("guest connect(AF_VSOCK {cid}:{port}) failed: {e}"));
    }
    let mut stream = unsafe { std::fs::File::from_raw_fd(fd) };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: veil-proxy.vsock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let head = String::from_utf8_lossy(&resp);
    let first_line = head.lines().next().unwrap_or("");
    let status = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("invalid HTTP response over vsock: {first_line:?}"))?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_vm_matches_linux_16_byte_abi() {
        assert_eq!(std::mem::size_of::<SockAddrVm>(), 16);
        let a = SockAddrVm::new(VMADDR_CID_HOST, 18080);
        assert_eq!(a.svm_family, AF_VSOCK as u16);
        assert_eq!(a.svm_cid, 2);
        assert_eq!(a.svm_port, 18080);
    }
}
