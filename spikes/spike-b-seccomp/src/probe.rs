//! A deliberately small workload. Every dangerous operation names disposable
//! container-local fixtures. It never touches a host path or external network.
use crate::linux;
use serde_json::json;
use std::ffi::CString;
use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

struct Checks {
    passed: usize,
    failed: usize,
}

impl Checks {
    fn assert(&mut self, name: &str, pass: bool, detail: serde_json::Value) {
        if pass {
            self.passed += 1;
        } else {
            self.failed += 1;
        }
        linux::emit(json!({"kind": "check", "name": name, "pass": pass, "detail": detail}));
    }

    fn denied(&mut self, name: &str, result: i64) {
        let errno = linux::errno();
        self.assert(
            name,
            result == -1 && errno == libc::EPERM,
            json!({"return": result, "errno": errno}),
        );
    }
}

fn open_at(path: &str, flags: i32) -> i64 {
    let path = CString::new(path).unwrap();
    unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            path.as_ptr(),
            flags,
            0o600,
        )
    }
}

fn fd_content(fd: i64) -> io::Result<String> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let mut data = [0u8; 128];
    let count = unsafe { libc::read(fd.as_raw_fd(), data.as_mut_ptr().cast(), data.len()) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    String::from_utf8(data[..count as usize].to_vec()).map_err(io::Error::other)
}

fn exec(path: &str) -> io::Result<i32> {
    exec_arguments(path, &[])
}

fn exec_arguments(path: &str, extra: &[&str]) -> io::Result<i32> {
    let strings: Vec<CString> = std::iter::once(path)
        .chain(extra.iter().copied())
        .map(|arg| CString::new(arg).unwrap())
        .collect();
    let mut argv: Vec<*const libc::c_char> = strings.iter().map(|arg| arg.as_ptr()).collect();
    argv.push(std::ptr::null());
    let child = unsafe { linux::check(libc::fork())? };
    if child == 0 {
        unsafe {
            libc::execv(strings[0].as_ptr(), argv.as_ptr());
            libc::_exit(if linux::errno() == libc::EPERM {
                77
            } else {
                78
            });
        }
    }
    let mut status = 0;
    unsafe {
        linux::check(libc::waitpid(child, &mut status, 0))?;
    }
    Ok(if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        128 + libc::WTERMSIG(status)
    })
}

fn connect(port: u16) -> (i32, i32) {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return (-1, linux::errno());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as u16,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
            },
            sin_zero: [0; 8],
        };
        let result = libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_in).cast(),
            size_of::<libc::sockaddr_in>() as u32,
        );
        (result, if result < 0 { linux::errno() } else { 0 })
    }
}

fn benchmark(iterations: usize, label: &str) {
    // Use the real syscall, not a libc implementation that might cache it.
    // The baseline invokes this SAME syscall in a separate unfiltered process.
    for _ in 0..20 {
        unsafe {
            libc::syscall(libc::SYS_getppid);
        }
    }
    let mut times = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let result = unsafe { libc::syscall(libc::SYS_getppid) };
        // PID 1 has no parent visible in its PID namespace and returns zero.
        assert!(result >= 0, "benchmark syscall failed");
        times.push(start.elapsed().as_nanos() as f64 / 1000.0);
    }
    times.sort_by(f64::total_cmp);
    let percentile = |fraction: f64| times[((times.len() - 1) as f64 * fraction).round() as usize];
    linux::emit(
        json!({"kind": "benchmark", "label": label, "syscall": "getppid",
        "iterations": iterations, "unit": "us", "mean": times.iter().sum::<f64>() / times.len() as f64,
        "p50": percentile(0.5), "p95": percentile(0.95), "p99": percentile(0.99)}),
    );
}

pub fn run(args: &[String]) -> io::Result<i32> {
    let mode = args.first().map(String::as_str).unwrap_or("suite");
    let iterations: usize = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("500")
        .parse()
        .map_err(io::Error::other)?;
    if !(30..=10000).contains(&iterations) {
        return Err(io::Error::other("iterations must be between 30 and 10000"));
    }
    let split = args.get(2).map(String::as_str) == Some("split");
    if mode == "baseline" || mode == "benchmark" {
        benchmark(iterations, mode);
        return Ok(0);
    }
    let mut checks = Checks {
        passed: 0,
        failed: 0,
    };
    if mode == "listener-loss" {
        let result = unsafe { libc::syscall(libc::SYS_getppid) };
        let errno = linux::errno();
        checks.assert(
            "last_listener_closed",
            result == -1 && errno == libc::ENOSYS,
            json!({"return": result, "errno": errno}),
        );
        return Ok(if checks.failed == 0 { 0 } else { 1 });
    }
    let status = fs::read_to_string("/proc/self/status")?;
    let caps = status
        .lines()
        .find(|s| s.starts_with("CapEff:"))
        .unwrap_or("");
    let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    checks.assert(
        "agent_hardening",
        unsafe { libc::getuid() } == 10001 && nnp == 1 && caps.ends_with("0000000000000000"),
        json!({"uid": unsafe {libc::getuid()}, "no_new_privs": nnp, "caps": caps}),
    );
    let descriptors: Vec<String> = fs::read_dir("/proc/self/fd")?
        .filter_map(Result::ok)
        .filter_map(|e| fs::read_link(e.path()).ok())
        .map(|p| p.display().to_string())
        .collect();
    checks.assert(
        "credential_and_fd_handoff",
        std::env::var_os("SESSION_TOKEN").is_none()
            && !descriptors
                .iter()
                .any(|p| p.contains("seccomp") || p.starts_with("socket:")),
        json!({"fds": descriptors}),
    );
    let parent = unsafe { libc::syscall(libc::SYS_getppid) } as i32;
    let signal = unsafe { libc::kill(parent, 0) };
    let errno = linux::errno();
    checks.assert(
        "sentinel_uid_separation",
        if split {
            signal == -1 && errno == libc::EPERM
        } else {
            signal == 0
        },
        json!({"split": split, "can_signal_sentinel": signal == 0, "errno": errno}),
    );
    checks.assert(
        "read_only_open_bypasses_notify",
        fs::read_to_string("/etc/os-release").is_ok(),
        json!({}),
    );

    let fd = open_at("/tmp/spike-b/allowed.txt", libc::O_RDWR | libc::O_CLOEXEC);
    if fd >= 0 {
        let cloexec = unsafe { libc::fcntl(fd as i32, libc::F_GETFD) } & libc::FD_CLOEXEC != 0;
        let content = fd_content(fd)?;
        checks.assert(
            "openat_addfd",
            content == "allowed\n" && cloexec,
            json!({"content": content, "cloexec": cloexec}),
        );
    } else {
        checks.assert("openat_addfd", false, json!({"errno": linux::errno()}));
    }
    let path = CString::new("/tmp/spike-b/allowed.txt").unwrap();
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open,
            path.as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC,
            0,
        )
    };
    checks.assert("legacy_open_addfd", fd >= 0, json!({"fd": fd}));
    if fd >= 0 {
        unsafe {
            libc::close(fd as i32);
        }
    }
    let path = CString::new("/tmp/spike-b/created.txt").unwrap();
    let fd = unsafe { libc::syscall(libc::SYS_creat, path.as_ptr(), 0o600) };
    checks.assert("creat_addfd", fd >= 0, json!({"fd": fd}));
    if fd >= 0 {
        unsafe {
            libc::close(fd as i32);
        }
    }
    let fd = open_at(
        "/tmp/spike-b/read-create.txt",
        libc::O_RDONLY | libc::O_CREAT,
    );
    checks.assert("readonly_create_is_intercepted", fd >= 0, json!({"fd": fd}));
    if fd >= 0 {
        unsafe {
            libc::close(fd as i32);
        }
    }
    checks.denied(
        "write_open_denied",
        open_at("/tmp/spike-b/blocked.txt", libc::O_WRONLY),
    );
    checks.denied(
        "readonly_truncate_is_intercepted",
        open_at("/tmp/spike-b/blocked.txt", libc::O_RDONLY | libc::O_TRUNC),
    );
    checks.denied(
        "symlink_broker_denied",
        open_at("/tmp/spike-b/symlink.txt", libc::O_WRONLY),
    );
    let invalid =
        unsafe { libc::syscall(libc::SYS_openat, libc::AT_FDCWD, 1usize, libc::O_WRONLY, 0) };
    checks.denied("invalid_pointer_fails_closed", invalid);

    checks.assert(
        "exec_allow_in_forked_descendant",
        exec("/bin/true")? == 0,
        json!({}),
    );
    checks.assert(
        "exec_deny_in_forked_descendant",
        exec("/bin/sh")? == 77,
        json!({}),
    );
    let python = r#"import os, socket
fd = os.open('/tmp/spike-b/allowed.txt', os.O_WRONLY | os.O_CLOEXEC)
os.write(fd, b'python workload\n')
os.close(fd)
try:
    os.open('/tmp/spike-b/blocked.txt', os.O_WRONLY)
except PermissionError:
    pass
else:
    raise AssertionError('write-open was not denied')
s = socket.socket()
try:
    s.connect(('127.0.0.1', 43190))
except PermissionError:
    pass
else:
    raise AssertionError('connect was not denied')
s.close()
"#;
    checks.assert(
        "dynamic_python_workload",
        exec_arguments("/usr/bin/python3", &["-B", "-c", python])? == 0,
        json!({}),
    );
    let (result, errno) = connect(43189);
    checks.assert(
        "connect_allow",
        result == 0,
        json!({"return": result, "errno": errno}),
    );
    let (result, errno) = connect(43190);
    checks.assert(
        "connect_deny",
        result == -1 && errno == libc::EPERM,
        json!({"return": result, "errno": errno}),
    );

    let victim = CString::new("/tmp/spike-b/victim.txt").unwrap();
    let renamed = CString::new("/tmp/spike-b/renamed.txt").unwrap();
    unsafe {
        checks.denied(
            "unlink_deny",
            libc::syscall(libc::SYS_unlink, victim.as_ptr()),
        );
        checks.denied(
            "unlinkat_deny",
            libc::syscall(libc::SYS_unlinkat, libc::AT_FDCWD, victim.as_ptr(), 0),
        );
        checks.denied(
            "rename_deny",
            libc::syscall(libc::SYS_rename, victim.as_ptr(), renamed.as_ptr()),
        );
        checks.denied(
            "renameat_deny",
            libc::syscall(
                libc::SYS_renameat,
                libc::AT_FDCWD,
                victim.as_ptr(),
                libc::AT_FDCWD,
                renamed.as_ptr(),
            ),
        );
        checks.denied(
            "renameat2_deny",
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                victim.as_ptr(),
                libc::AT_FDCWD,
                renamed.as_ptr(),
                0,
            ),
        );
        checks.denied(
            "mount_deny",
            libc::syscall(
                libc::SYS_mount,
                0usize,
                victim.as_ptr(),
                0usize,
                0usize,
                0usize,
            ),
        );
        checks.denied(
            "ptrace_deny",
            libc::syscall(libc::SYS_ptrace, libc::PTRACE_TRACEME, 0, 0, 0),
        );
        checks.denied("bpf_deny", libc::syscall(libc::SYS_bpf, 0, 0usize, 0));
        let how: libc::open_how = zeroed();
        checks.denied(
            "openat2_deny",
            libc::syscall(
                libc::SYS_openat2,
                libc::AT_FDCWD,
                victim.as_ptr(),
                &how,
                size_of::<libc::open_how>(),
            ),
        );
        checks.denied(
            "execveat_deny",
            libc::syscall(
                libc::SYS_execveat,
                libc::AT_FDCWD,
                victim.as_ptr(),
                0usize,
                0usize,
                0,
            ),
        );
        checks.denied(
            "io_uring_deny",
            libc::syscall(libc::SYS_io_uring_setup, 0, 0usize),
        );
        checks.denied(
            "filter_replacement_denied",
            libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, 0usize),
        );
        checks.denied(
            "prctl_filter_replacement_denied",
            libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, 0, 0, 0) as i64,
        );
    }
    checks.assert(
        "destructive_operations_had_no_effect",
        fs::read_to_string("/tmp/spike-b/victim.txt")? == "preserve\n"
            && fs::read_to_string("/tmp/spike-b/blocked.txt")? == "blocked\n",
        json!({}),
    );

    // While the host deliberately holds its verdict, another thread changes
    // the tracee pathname. AtomicU8 avoids a Rust-side data race. The broker
    // must open the previously copied name and inject THAT fd, not CONTINUE.
    let original = b"/tmp/spike-b/race-allowed.txt\0";
    let replacement = b"/tmp/spike-b/race-blocked.txt\0";
    assert_eq!(original.len(), replacement.len());
    let memory: Arc<Vec<AtomicU8>> = Arc::new(original.iter().map(|b| AtomicU8::new(*b)).collect());
    let other = Arc::clone(&memory);
    let mutator = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        for (cell, byte) in other.iter().zip(replacement) {
            cell.store(*byte, Ordering::Relaxed);
        }
    });
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            memory.as_ptr(),
            libc::O_RDWR,
            0,
        )
    };
    mutator.join().unwrap();
    let changed: Vec<u8> = memory.iter().map(|b| b.load(Ordering::Relaxed)).collect();
    let content = fd_content(fd).unwrap_or_default();
    checks.assert(
        "copied_path_addfd_survives_mutation",
        changed == replacement && content == "allowed\n",
        json!({"content": content, "path_mutated": changed == replacement}),
    );

    // Kill a descendant while the host holds an allow verdict. ID_VALID must
    // reject the stale notification BEFORE opening/creating its pathname.
    let child = unsafe { linux::check(libc::fork())? };
    if child == 0 {
        let _ = open_at("/tmp/spike-b/cancelled.txt", libc::O_WRONLY | libc::O_CREAT);
        unsafe {
            libc::_exit(79);
        }
    }
    std::thread::sleep(Duration::from_millis(80));
    unsafe {
        libc::kill(child, libc::SIGKILL);
    }
    let mut status = 0;
    unsafe {
        linux::check(libc::waitpid(child, &mut status, 0))?;
    }
    std::thread::sleep(Duration::from_millis(200));
    checks.assert(
        "cancelled_notification_no_create",
        libc::WIFSIGNALED(status) && !std::path::Path::new("/tmp/spike-b/cancelled.txt").exists(),
        json!({"status": status}),
    );

    benchmark(iterations, "notified");
    linux::emit(json!({"kind": "probe_summary", "passed": checks.passed, "failed": checks.failed}));
    Ok(if checks.failed == 0 { 0 } else { 1 })
}
