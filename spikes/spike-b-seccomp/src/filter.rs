use crate::linux::check;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};

fn instruction(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

pub fn install() -> io::Result<OwnedFd> {
    // seccomp_data offsets on the explicitly supported x86-64 ABI:
    // nr=0, arch=4, args=16. Reject both i386 and the x32 syscall namespace.
    let mut code = vec![
        instruction(0x20, 0, 0, 4), // LD W ABS arch
        instruction(0x15, 1, 0, 0xc000_003e),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        instruction(0x20, 0, 0, 0),           // LD W ABS nr
        instruction(0x35, 0, 1, 0x4000_0000), // JGE x32 bit
        instruction(0x06, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
    ];
    // The agent must not replace notification decisions with a forged errno
    // or an emulated-success filter of higher precedence.
    code.extend([
        instruction(0x15, 0, 1, libc::SYS_seccomp as u32),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        instruction(0x15, 0, 5, libc::SYS_prctl as u32),
        instruction(0x20, 0, 0, 16),
        instruction(0x15, 1, 0, libc::PR_SET_SECCOMP as u32),
        instruction(0x15, 0, 1, libc::PR_SET_DUMPABLE as u32),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        instruction(0x20, 0, 0, 0),
    ]);
    for nr in [
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_connect,
        libc::SYS_unlink,
        libc::SYS_unlinkat,
        libc::SYS_rename,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_creat,
        libc::SYS_openat2,
        libc::SYS_mount,
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_io_uring_setup,
        libc::SYS_getppid,
    ] {
        code.push(instruction(0x15, 0, 1, nr as u32));
        code.push(instruction(0x06, 0, 0, libc::SECCOMP_RET_USER_NOTIF));
    }
    // Read-only opens bypass userspace. O_CREAT and O_TRUNC count as writes
    // even with O_RDONLY. Also catch O_TMPFILE (its non-O_DIRECTORY bit).
    let writes = (libc::O_WRONLY
        | libc::O_RDWR
        | libc::O_CREAT
        | libc::O_TRUNC
        | (libc::O_TMPFILE & !libc::O_DIRECTORY)) as u32;
    for (nr, flags_offset) in [(libc::SYS_open, 24), (libc::SYS_openat, 32)] {
        code.extend([
            instruction(0x15, 0, 4, nr as u32),
            instruction(0x20, 0, 0, flags_offset),
            instruction(0x45, 0, 1, writes), // JSET
            instruction(0x06, 0, 0, libc::SECCOMP_RET_USER_NOTIF),
            instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
        ]);
    }
    code.push(instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW));
    let program = libc::sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    unsafe {
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        let fd = check(libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &program,
        ) as i32)?;
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

pub fn name(nr: i32) -> &'static str {
    match nr as i64 {
        libc::SYS_execve => "execve",
        libc::SYS_execveat => "execveat",
        libc::SYS_connect => "connect",
        libc::SYS_open => "open",
        libc::SYS_openat => "openat",
        libc::SYS_creat => "creat",
        libc::SYS_openat2 => "openat2",
        libc::SYS_unlink => "unlink",
        libc::SYS_unlinkat => "unlinkat",
        libc::SYS_rename => "rename",
        libc::SYS_renameat => "renameat",
        libc::SYS_renameat2 => "renameat2",
        libc::SYS_mount => "mount",
        libc::SYS_ptrace => "ptrace",
        libc::SYS_bpf => "bpf",
        libc::SYS_io_uring_setup => "io_uring_setup",
        libc::SYS_getppid => "getppid",
        _ => "unknown",
    }
}
