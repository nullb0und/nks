use crate::{filter, linux};
use serde_json::{json, Value};
use std::ffi::CString;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::mem::{size_of, zeroed};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::time::{Duration, Instant};

const ROOT: &str = "/tmp/spike-b";
const BINARY: &str = "/spike/spike-b";

struct Supervisor {
    stream: BufReader<TcpStream>,
    token: String,
}

impl Supervisor {
    fn connect(timeout_ms: u64) -> io::Result<Self> {
        let address = std::env::var("SPIKE_SUPERVISOR").map_err(io::Error::other)?;
        let token = std::env::var("SESSION_TOKEN").map_err(io::Error::other)?;
        // The child must inherit neither the credential nor the host socket.
        std::env::remove_var("SESSION_TOKEN");
        std::env::remove_var("SPIKE_SUPERVISOR");
        let stream = TcpStream::connect(address)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
        stream.set_write_timeout(Some(Duration::from_millis(timeout_ms)))?;
        Ok(Self {
            stream: BufReader::new(stream),
            token,
        })
    }

    fn verdict(&mut self, event: &Value) -> io::Result<bool> {
        let mut request = event.clone();
        request["token"] = json!(self.token);
        writeln!(self.stream.get_mut(), "{request}")?;
        self.stream.get_mut().flush()?;
        let mut bytes = Vec::new();
        // Bound the response even if the other endpoint sends an endless line.
        std::io::Read::take(&mut self.stream, 4097).read_until(b'\n', &mut bytes)?;
        if bytes.len() > 4096 || bytes.last() != Some(&b'\n') {
            return Err(io::Error::other("missing, truncated, or oversized verdict"));
        }
        let reply: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let object = reply
            .as_object()
            .ok_or_else(|| io::Error::other("invalid verdict"))?;
        if object.len() != 2 || reply["id"] != event["id"] || !reply["allow"].is_boolean() {
            return Err(io::Error::other("invalid or mismatched verdict"));
        }
        Ok(reply["allow"].as_bool().unwrap())
    }
}

fn fixtures() -> io::Result<OwnedFd> {
    fs::create_dir(ROOT)?;
    fs::set_permissions(ROOT, fs::Permissions::from_mode(0o755))?;
    for (name, content) in [
        ("allowed.txt", "allowed\n"),
        ("blocked.txt", "blocked\n"),
        ("race-allowed.txt", "allowed\n"),
        ("race-blocked.txt", "blocked\n"),
        ("victim.txt", "preserve\n"),
    ] {
        let path = format!("{ROOT}/{name}");
        fs::write(&path, content)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
    }
    symlink("blocked.txt", format!("{ROOT}/symlink.txt"))?;
    let root = CString::new(ROOT).unwrap();
    let fd = unsafe {
        linux::check(libc::open(
            root.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        ))?
    };
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn event(request: &libc::seccomp_notif) -> io::Result<Value> {
    let name = filter::name(request.data.nr);
    let mut event = json!({
        "id": request.id.to_string(), "type": "syscall", "syscall": name,
        "pid": request.pid, "nr": request.data.nr,
    });
    let args = request.data.args;
    let path_index = match name {
        "execve" | "open" | "creat" | "unlink" | "rename" => Some(0),
        "execveat" | "openat" | "openat2" | "unlinkat" | "renameat" | "renameat2" => Some(1),
        _ => None,
    };
    if let Some(index) = path_index {
        event["path"] = json!(linux::read_path(request.pid, args[index])?);
    }
    if ["rename", "renameat", "renameat2"].contains(&name) {
        event["new_path"] = json!(linux::read_path(
            request.pid,
            args[if name == "rename" { 1 } else { 3 }]
        )?);
    }
    if name == "connect" {
        if args[2] != size_of::<libc::sockaddr_in>() as u64 {
            return Err(io::Error::other(
                "only exact AF_INET sockaddr length is supported",
            ));
        }
        let bytes = linux::read_memory(request.pid, args[1], args[2] as usize)?;
        if bytes.len() != size_of::<libc::sockaddr_in>() {
            return Err(io::Error::other("short sockaddr read"));
        }
        let addr = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::sockaddr_in>()) };
        if addr.sin_family != libc::AF_INET as u16 {
            return Err(io::Error::other("only AF_INET is supported"));
        }
        let ip = std::net::Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
        event["destination"] = json!(format!("{ip}:{}", u16::from_be(addr.sin_port)));
    }
    if ["open", "openat", "creat"].contains(&name) {
        let (flags, mode) = match name {
            "open" => (args[1], args[2]),
            "openat" => (args[2], args[3]),
            _ => (
                (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as u64,
                args[1],
            ),
        };
        event["flags"] = json!(flags);
        event["mode"] = json!(mode);
        if name == "openat" && args[0] as i32 != libc::AT_FDCWD {
            return Err(io::Error::other(
                "non-AT_FDCWD openat is outside spike scope",
            ));
        }
    }
    Ok(event)
}

fn inject_open(
    listener: RawFd,
    root: RawFd,
    request: &libc::seccomp_notif,
    event: &Value,
    atomic: bool,
) -> io::Result<()> {
    let path = event["path"].as_str().unwrap_or("");
    let relative = path
        .strip_prefix(&format!("{ROOT}/"))
        .ok_or_else(|| io::Error::other("open is outside the fixture directory"))?;
    let path = CString::new(relative).map_err(io::Error::other)?;
    let flags = event["flags"].as_u64().unwrap_or(0);
    let accepted = (libc::O_ACCMODE
        | libc::O_CREAT
        | libc::O_TRUNC
        | libc::O_APPEND
        // musl's open() adds O_LARGEFILE even for this 64-bit workload.
        | libc::O_LARGEFILE
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW) as u64;
    if flags & !accepted != 0 {
        return Err(io::Error::other("unsupported open flags"));
    }
    // This is a narrowly scoped broker, in the SAME mount namespace as the
    // fixture. It never resumes the tracee's mutable pathname. Symlinks and
    // traversal are constrained by the kernel, not by a string prefix alone.
    let mut how: libc::open_how = unsafe { zeroed() };
    how.flags = flags | libc::O_CLOEXEC as u64;
    how.mode = if flags & libc::O_CREAT as u64 != 0 {
        event["mode"].as_u64().unwrap_or(0) & 0o777
    } else {
        0
    };
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_SYMLINKS;
    if !linux::valid(listener, request.id) {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }
    let source = unsafe {
        linux::check(libc::syscall(
            libc::SYS_openat2,
            root,
            path.as_ptr(),
            &how,
            size_of::<libc::open_how>(),
        ) as i32)?
    };
    let source = unsafe { OwnedFd::from_raw_fd(source) };
    let addfd = libc::seccomp_notif_addfd {
        id: request.id,
        flags: if atomic {
            libc::SECCOMP_ADDFD_FLAG_SEND as u32
        } else {
            0
        },
        srcfd: source.as_raw_fd() as u32,
        newfd: 0,
        newfd_flags: (flags & libc::O_CLOEXEC as u64) as u32,
    };
    let target = unsafe {
        linux::check(libc::ioctl(
            listener,
            libc::SECCOMP_IOCTL_NOTIF_ADDFD,
            &addfd,
        ))?
    };
    if !atomic {
        let resp = libc::seccomp_notif_resp {
            id: request.id,
            val: target as i64,
            error: 0,
            flags: 0,
        };
        unsafe {
            linux::check(libc::ioctl(listener, libc::SECCOMP_IOCTL_NOTIF_SEND, &resp))?;
        }
    }
    Ok(())
}

fn wait_child(child: i32, block: bool) -> io::Result<Option<i32>> {
    let mut status = 0;
    let pid = unsafe { libc::waitpid(child, &mut status, if block { 0 } else { libc::WNOHANG }) };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        return Ok(None);
    }
    Ok(Some(if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        128 + libc::WTERMSIG(status)
    }))
}

fn terminate(child: i32) {
    // Child establishes its own process group before installing the filter.
    // Startup failures before that point are covered by the direct kill too.
    unsafe {
        libc::kill(-child, libc::SIGKILL);
        libc::kill(child, libc::SIGKILL);
    }
    let _ = wait_child(child, true);
}

pub fn run(args: &[String]) -> io::Result<i32> {
    let mode = args.first().map(String::as_str).unwrap_or("suite");
    let policy = args.get(1).map(String::as_str).unwrap_or("cached");
    let iterations = args.get(2).map(String::as_str).unwrap_or("500");
    let atomic = mode != "addfd-separate";
    let timeout = if mode == "supervisor-timeout" {
        100
    } else {
        1000
    };
    let mut supervisor = Supervisor::connect(timeout)?;
    let root = fixtures()?;
    let local_net = TcpListener::bind("127.0.0.1:43189")?;
    let split_uid = unsafe { libc::getuid() == 0 };
    let mut sizes: libc::seccomp_notif_sizes = unsafe { zeroed() };
    unsafe {
        linux::check(libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_NOTIF_SIZES,
            0,
            &mut sizes,
        ) as i32)?;
    }
    if sizes.seccomp_notif_resp as usize != size_of::<libc::seccomp_notif_resp>() {
        return Err(io::Error::other("unsupported kernel response ABI size"));
    }
    let mut notifications = linux::Notification::new(sizes.seccomp_notif as usize)?;
    let mut sockets = [-1; 2];
    unsafe {
        linux::check(libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sockets.as_mut_ptr(),
        ))?;
    }
    let parent_socket = unsafe { OwnedFd::from_raw_fd(sockets[0]) };
    let child_socket = unsafe { OwnedFd::from_raw_fd(sockets[1]) };
    let child = unsafe { linux::check(libc::fork())? };
    if child == 0 {
        // No threads exist before this fork. Only the probe starts threads,
        // after exec, with the already inherited filter installed.
        let launch = || -> io::Result<()> {
            unsafe {
                libc::close(parent_socket.as_raw_fd());
                libc::close(supervisor.stream.get_ref().as_raw_fd());
                libc::close(root.as_raw_fd());
                libc::close(local_net.as_raw_fd());
                linux::check(libc::setpgid(0, 0))?;
                if split_uid {
                    linux::check(libc::setgroups(0, std::ptr::null()))?;
                    linux::check(libc::setgid(10001))?;
                    linux::check(libc::setuid(10001))?;
                }
            }
            let listener = filter::install()?;
            linux::send_fd(child_socket.as_raw_fd(), listener.as_raw_fd())?;
            drop(listener); // Last listener owner after handoff is sentinel.
            unsafe {
                libc::close(child_socket.as_raw_fd());
            }
            let probe_mode = match mode {
                "listener-loss" | "sentinel-death" => "listener-loss",
                "benchmark" => "benchmark",
                _ => "suite",
            };
            let strings: Vec<CString> = [
                BINARY,
                "--probe",
                probe_mode,
                iterations,
                if split_uid { "split" } else { "same" },
            ]
            .into_iter()
            .map(|s| CString::new(s).unwrap())
            .collect();
            let mut pointers: Vec<*const libc::c_char> =
                strings.iter().map(|s| s.as_ptr()).collect();
            pointers.push(std::ptr::null());
            unsafe {
                libc::execv(strings[0].as_ptr(), pointers.as_ptr());
            }
            Err(io::Error::last_os_error())
        };
        if let Err(err) = launch() {
            eprintln!(
                "{}",
                json!({"kind": "launcher_error", "error": err.to_string()})
            );
        }
        unsafe {
            libc::_exit(125);
        }
    }
    drop(child_socket);
    let mut supervised = || -> io::Result<i32> {
        linux::retain_watchdog_caps()?;
        // Socket handoff has a deadline even if the launcher fails before sendmsg.
        let mut poll = libc::pollfd {
            fd: parent_socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { linux::check(libc::poll(&mut poll, 1, 5000))? } == 0 {
            return Err(io::Error::other("listener handoff timed out"));
        }
        let listener = linux::receive_fd(parent_socket.as_raw_fd())?;
        linux::emit(
            json!({"kind": "sentinel_ready", "pid": unsafe {libc::getpid()},
            "uid": unsafe {libc::getuid()}, "split_uid": split_uid,
            "capabilities": fs::read_to_string("/proc/self/status")?.lines()
                .filter(|line| line.starts_with("CapEff:") || line.starts_with("NoNewPrivs:") || line.starts_with("Seccomp:"))
                .collect::<Vec<_>>(),
            "notification_bytes": sizes.seccomp_notif, "response_bytes": sizes.seccomp_notif_resp,
            "atomic_addfd": atomic, "policy": policy}),
        );
        let began = Instant::now();
        let mut count = 0u64;
        let mut cached = 0u64;
        let mut host_count = 0u64;
        loop {
            if let Some(exit) = wait_child(child, false)? {
                linux::emit(json!({"kind": "sentinel_summary", "notifications": count,
                    "cache_hits": cached, "host_requests": host_count, "child_exit": exit}));
                // Reap any remaining fixture descendants on PID-1 exit via Docker.
                return Ok(exit);
            }
            if began.elapsed() > Duration::from_secs(25) {
                return Err(io::Error::other("sentinel session deadline exceeded"));
            }
            let mut poll = libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            unsafe {
                linux::check(libc::poll(&mut poll, 1, 100))?;
            }
            if poll.revents & libc::POLLIN == 0 {
                continue;
            }
            let request = match notifications.receive(listener.as_raw_fd()) {
                Ok(request) => request,
                Err(err)
                    if [Some(libc::ENOENT), Some(libc::EINTR)].contains(&err.raw_os_error()) =>
                {
                    continue
                }
                Err(err) => return Err(err),
            };
            count += 1;
            let name = filter::name(request.data.nr);
            if name == "getppid" && ["listener-loss", "sentinel-death"].contains(&mode) {
                linux::emit(json!({"kind": "fault", "fault": mode, "syscall": name}));
                if mode == "sentinel-death" {
                    // Namespace PID 1 ignores signals from inside its own
                    // namespace. The HOST runner kills it through Docker once
                    // this marker proves an agent syscall is still blocked.
                    std::thread::sleep(Duration::from_secs(5));
                    return Err(io::Error::other("host did not inject sentinel death"));
                }
                drop(listener);
                return wait_child(child, true).map(|exit| exit.unwrap_or(125));
            }
            if name == "getppid" && policy == "cached" {
                // Immutable scalar-only rule; no pathname/destination approvals
                // are cached. The rule never uses the AI judge.
                cached += 1;
                if let Err(err) = linux::reply(listener.as_raw_fd(), request.id, true) {
                    if err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(err);
                    }
                }
                continue;
            }
            let mut event = match event(request) {
                Ok(value) => value,
                Err(err) => {
                    linux::emit(json!({"kind": "notification", "syscall": name,
                        "allow": false, "source": "copy_error", "error": err.to_string()}));
                    let _ = linux::reply(listener.as_raw_fd(), request.id, false);
                    continue;
                }
            };
            // A cancelled syscall makes any copied bytes unusable.
            if !linux::valid(listener.as_raw_fd(), request.id) {
                continue;
            }
            host_count += 1;
            let start = Instant::now();
            let allow = match supervisor.verdict(&event) {
                Ok(allow) => allow,
                Err(err) => {
                    let _ = linux::reply(listener.as_raw_fd(), request.id, false);
                    linux::emit(json!({"kind": "fault", "fault": "supervisor_unavailable",
                        "syscall": name, "error": err.to_string()}));
                    terminate(child);
                    return Ok(124);
                }
            };
            event["kind"] = json!("notification");
            event["allow"] = json!(allow);
            event["host_us"] = json!(start.elapsed().as_micros() as u64);
            if !linux::valid(listener.as_raw_fd(), request.id) {
                event["outcome"] = json!("stale");
                linux::emit(event);
                continue;
            }
            let outcome = if allow && ["open", "openat", "creat"].contains(&name) {
                inject_open(
                    listener.as_raw_fd(),
                    root.as_raw_fd(),
                    request,
                    &event,
                    atomic,
                )
            } else {
                linux::reply(listener.as_raw_fd(), request.id, allow)
            };
            match outcome {
                Ok(()) => {
                    event["outcome"] = json!(if allow {
                        if ["open", "openat", "creat"].contains(&name) {
                            "addfd"
                        } else {
                            "continue"
                        }
                    } else {
                        "deny"
                    })
                }
                Err(err) => {
                    event["outcome"] = json!("emulation_error");
                    event["error"] = json!(err.to_string());
                    let _ = linux::reply(listener.as_raw_fd(), request.id, false);
                }
            }
            linux::emit(event);
        }
    };
    let result = supervised();
    if result.is_err() {
        terminate(child);
    }
    result
}
