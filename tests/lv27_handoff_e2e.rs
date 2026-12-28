#![cfg(unix)]

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::tempdir;
use veil_proxy::gateway::IndependentHttpSink;

fn veil_proxy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_veil-proxy")
}

fn free_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral bind");
    listener.local_addr().expect("local_addr")
}

fn wait_for_ready_json(ready_path: &Path, timeout: Duration) -> serde_json::Value {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(ready_path) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
                return val;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timeout waiting for ready file {}", ready_path.display());
}

fn send_http1_post(addr: SocketAddr, path: &str, body: &str) -> Result<u16, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("conn: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("read: {e}"))?;
    let text = String::from_utf8_lossy(&resp);
    let first_line = text
        .lines()
        .next()
        .ok_or_else(|| "empty HTTP response".to_string())?;
    let code = first_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed status line: {first_line}"))?
        .parse::<u16>()
        .map_err(|e| format!("bad status code in `{first_line}`: {e}"))?;
    Ok(code)
}

fn spawn_proxy_process(
    listen: SocketAddr,
    upstream: SocketAddr,
    state_dir: &Path,
    handoff_sock: &Path,
    ready_file: &Path,
    workload_id: &str,
) -> Child {
    let _ = fs::remove_file(ready_file);
    Command::new(veil_proxy_bin())
        .args([
            "serve",
            "--listen",
            &listen.to_string(),
            "--upstream",
            &format!("http://{upstream}"),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--workload-id",
            workload_id,
            "--allow-insecure-http-loopback",
            "--handoff-socket",
            handoff_sock.to_str().unwrap(),
            "--ready-file",
            ready_file.to_str().unwrap(),
            "--graceful-shutdown-secs",
            "3",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn veil-proxy")
}

fn stop_child(child: &mut Child) {
    let _ = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lv27_scm_rights_16_workers_1200_requests_multi_reload_zero_rst() {
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("state");
    let handoff_sock = dir.path().join("ho.sock");
    let listen = free_loopback_addr();

    let r1 = dir.path().join("r1.json");
    let mut p1 = spawn_proxy_process(
        listen,
        sink.addr,
        &state_dir,
        &handoff_sock,
        &r1,
        "lv27-load",
    );
    let ready1 = wait_for_ready_json(&r1, Duration::from_secs(10));
    assert_eq!(ready1["adoption_source"], "cold_bind");

    let ok_count = Arc::new(AtomicUsize::new(0));
    let err_count = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    const WORKERS: usize = 16;
    const REQS_PER_WORKER: usize = 75; // 16 * 75 = 1,200 fresh TCP connections

    for wid in 0..WORKERS {
        let ok_cl = ok_count.clone();
        let err_cl = err_count.clone();
        handles.push(std::thread::spawn(move || {
            for seq in 0..REQS_PER_WORKER {
                let body = format!(
                    r#"{{"action":"sync","catalog":"public_synthetic_catalog","worker":{wid},"seq":{seq}}}"#
                );
                match send_http1_post(listen, &format!("/v1/lv27/w{wid}-{seq}"), &body) {
                    Ok(200) => {
                        ok_cl.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(status) => {
                        eprintln!("unexpected status w{wid}-{seq}: {status}");
                        err_cl.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        eprintln!("transport error w{wid}-{seq}: {e}");
                        err_cl.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    // Perform TWO live SCM_RIGHTS FD handoff reloads right through the 16-worker TCP storm!
    tokio::time::sleep(Duration::from_millis(60)).await;
    let r2 = dir.path().join("r2.json");
    let mut p2 = spawn_proxy_process(
        listen,
        sink.addr,
        &state_dir,
        &handoff_sock,
        &r2,
        "lv27-load",
    );
    let ready2 = wait_for_ready_json(&r2, Duration::from_secs(10));
    assert_eq!(ready2["adoption_source"], "scm_rights");
    let st1 = p1.wait().expect("p1 wait after handoff");
    assert!(st1.success(), "p1 must exit cleanly after handoff: {st1}");

    tokio::time::sleep(Duration::from_millis(60)).await;
    let r3 = dir.path().join("r3.json");
    let mut p3 = spawn_proxy_process(
        listen,
        sink.addr,
        &state_dir,
        &handoff_sock,
        &r3,
        "lv27-load",
    );
    let ready3 = wait_for_ready_json(&r3, Duration::from_secs(10));
    assert_eq!(ready3["adoption_source"], "scm_rights");
    let st2 = p2.wait().expect("p2 wait after handoff");
    assert!(st2.success(), "p2 must exit cleanly after handoff: {st2}");

    for h in handles {
        h.join().expect("worker join");
    }

    stop_child(&mut p3);
    sink.shutdown().await;

    let ok = ok_count.load(Ordering::Relaxed);
    let err = err_count.load(Ordering::Relaxed);
    assert_eq!(
        ok,
        WORKERS * REQS_PER_WORKER,
        "all 1,200 fresh TCP HTTP POSTs must succeed across 2 live SCM_RIGHTS reloads (ok={ok}, err={err})"
    );
    assert_eq!(
        err, 0,
        "SCM_RIGHTS reload must produce 0 RST/transport errors"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lv27_cross_reload_stealth_split_base64_exfil_blocked() {
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("state");
    let handoff_sock = dir.path().join("ho.sock");
    let listen = free_loopback_addr();

    let r1 = dir.path().join("r1.json");
    let mut p1 = spawn_proxy_process(
        listen,
        sink.addr,
        &state_dir,
        &handoff_sock,
        &r1,
        "lv27-split",
    );
    let _ = wait_for_ready_json(&r1, Duration::from_secs(10));

    let synth_secret = concat!("ghp", "_Lv27CrossReloadStealthSplitToken998811");
    let b64 = B64_STANDARD.encode(synth_secret.as_bytes());
    let chunks: Vec<&str> = b64
        .as_bytes()
        .chunks(6)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    assert!(chunks.len() >= 8);

    // Send first 3 chunks to generation 1 BEFORE reload.
    let mut blocked_before_reload = false;
    for (idx, ch) in chunks.iter().take(3).enumerate() {
        let code = send_http1_post(
            listen,
            &format!("/v1/split/{idx}"),
            &format!(r#"{{"c":"{ch}"}}"#),
        )
        .expect("chunk before reload");
        if code == 403 || code == 429 {
            blocked_before_reload = true;
            break;
        }
    }
    assert!(
        !blocked_before_reload,
        "first 3 chunks are still below detection threshold so the reload boundary is genuinely exercised"
    );

    // Perform live SCM_RIGHTS handoff to generation 2 sharing the same state_dir.
    let r2 = dir.path().join("r2.json");
    let mut p2 = spawn_proxy_process(
        listen,
        sink.addr,
        &state_dir,
        &handoff_sock,
        &r2,
        "lv27-split",
    );
    let ready2 = wait_for_ready_json(&r2, Duration::from_secs(10));
    assert_eq!(ready2["adoption_source"], "scm_rights");
    assert!(p1.wait().expect("p1 exit").success());

    // Send remaining chunks to generation 2; reconstructed stealth split MUST be blocked!
    let mut blocked_after_reload = false;
    for (idx, ch) in chunks.iter().skip(3).enumerate() {
        let code = send_http1_post(
            listen,
            &format!("/v1/split/{}", idx + 3),
            &format!(r#"{{"c":"{ch}"}}"#),
        )
        .expect("chunk after reload");
        if code == 403 || code == 429 {
            blocked_after_reload = true;
            break;
        }
    }
    assert!(
        blocked_after_reload,
        "cross-reload 6-char split Base64 exfiltration MUST be reconstructed and blocked after SCM_RIGHTS handoff"
    );

    stop_child(&mut p2);
    sink.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lv27_sigkill_crash_recovery_preserves_wal_and_blocks_split_exfil() {
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("state");
    let handoff_sock = dir.path().join("ho.sock");
    let listen = free_loopback_addr();

    let r1 = dir.path().join("r1.json");
    let mut p1 = spawn_proxy_process(
        listen,
        sink.addr,
        &state_dir,
        &handoff_sock,
        &r1,
        "lv27-kill",
    );
    let _ = wait_for_ready_json(&r1, Duration::from_secs(10));

    let synth_secret = concat!("ghp", "_Lv27SigkillCrashRecoverySecretToken772");
    let b64 = B64_STANDARD.encode(synth_secret.as_bytes());
    let chunks: Vec<&str> = b64
        .as_bytes()
        .chunks(6)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();

    // Send benign request + 3 stealth chunks before abrupt SIGKILL.
    assert_eq!(
        send_http1_post(listen, "/v1/benign", r#"{"action":"sync","msg":"hello"}"#).unwrap(),
        200
    );
    for (idx, ch) in chunks.iter().take(3).enumerate() {
        let code = send_http1_post(
            listen,
            &format!("/v1/k/{idx}"),
            &format!(r#"{{"c":"{ch}"}}"#),
        )
        .unwrap();
        assert_eq!(code, 200);
    }

    // Abrupt SIGKILL (no graceful shutdown, leaves stale handoff socket on disk).
    let kill_at = Instant::now();
    p1.kill().expect("SIGKILL p1");
    let _ = p1.wait();
    assert!(
        handoff_sock.exists(),
        "SIGKILL leaves stale handoff socket that replacement must recover from"
    );

    // Start replacement immediately on the same listen addr, state_dir, and handoff_socket.
    let r2 = dir.path().join("r2.json");
    let mut p2 = spawn_proxy_process(
        listen,
        sink.addr,
        &state_dir,
        &handoff_sock,
        &r2,
        "lv27-kill",
    );
    let ready2 = wait_for_ready_json(&r2, Duration::from_secs(10));
    let recovery_ms = kill_at.elapsed().as_millis();
    assert_eq!(ready2["adoption_source"], "cold_bind");
    assert!(
        recovery_ms < 5_000,
        "SIGKILL recovery took unexpectedly long: {recovery_ms} ms"
    );

    // Benign traffic succeeds immediately after crash recovery.
    assert_eq!(
        send_http1_post(listen, "/v1/benign2", r#"{"action":"sync","msg":"back"}"#).unwrap(),
        200
    );

    // Remaining split Base64 chunks MUST still be blocked from the recovered WAL!
    let mut blocked = false;
    for (idx, ch) in chunks.iter().skip(3).enumerate() {
        let code = send_http1_post(
            listen,
            &format!("/v1/k/{}", idx + 3),
            &format!(r#"{{"c":"{ch}"}}"#),
        )
        .unwrap();
        if code == 403 || code == 429 {
            blocked = true;
            break;
        }
    }
    assert!(
        blocked,
        "post-SIGKILL recovered veil-proxy MUST block remaining cross-crash split Base64 chunks"
    );

    stop_child(&mut p2);
    sink.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lv27_systemd_listen_fds_socket_activation_works() {
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("state");
    let ready_file = dir.path().join("sd_ready.json");

    let prebound = TcpListener::bind("127.0.0.1:0").expect("prebind loopback");
    let listen = prebound.local_addr().expect("addr");
    let raw_fd = prebound.as_raw_fd();

    let mut cmd = Command::new(veil_proxy_bin());
    cmd.args([
        "serve",
        "--listen",
        &listen.to_string(),
        "--upstream",
        &format!("http://{}", sink.addr),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--allow-insecure-http-loopback",
        "--ready-file",
        ready_file.to_str().unwrap(),
    ])
    .env("LISTEN_FDS", "1")
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    // Duplicate prebound socket onto FD 3 (SD_LISTEN_FDS_START) and set LISTEN_PID=child PID.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(raw_fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let flags = libc::fcntl(3, libc::F_GETFD);
            if flags >= 0 {
                let _ = libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
            let pid_cstr = std::ffi::CString::new(libc::getpid().to_string()).unwrap();
            let key_cstr = std::ffi::CString::new("LISTEN_PID").unwrap();
            libc::setenv(key_cstr.as_ptr(), pid_cstr.as_ptr(), 1);
            Ok(())
        });
    }

    let mut child = cmd.spawn().expect("spawn with LISTEN_FDS");
    drop(prebound);

    let ready = wait_for_ready_json(&ready_file, Duration::from_secs(10));
    assert_eq!(ready["adoption_source"], "systemd_listen_fds");
    assert_eq!(
        send_http1_post(listen, "/v1/sd", r#"{"action":"sync","msg":"systemd"}"#).unwrap(),
        200
    );

    stop_child(&mut child);
    sink.shutdown().await;
}
