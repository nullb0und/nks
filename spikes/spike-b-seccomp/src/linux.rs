use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

pub fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

pub fn emit(value: serde_json::Value) {
    println!("{value}");
}

pub fn errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

// Zeroed, u64-aligned allocation using the kernel-reported size, not just our
// build headers. UAPI ioctls still use libc's fixed command numbers.
pub struct Notification {
    words: Vec<u64>,
}

impl Notification {
    pub fn new(bytes: usize) -> io::Result<Self> {
        if bytes < size_of::<libc::seccomp_notif>() {
            return Err(io::Error::other("kernel notification struct is too small"));
        }
        Ok(Self {
            words: vec![0; bytes.div_ceil(8)],
        })
    }

    pub fn receive(&mut self, fd: RawFd) -> io::Result<&libc::seccomp_notif> {
        self.words.fill(0);
        unsafe {
            check(libc::ioctl(
                fd,
                libc::SECCOMP_IOCTL_NOTIF_RECV,
                self.words.as_mut_ptr(),
            ))?;
            Ok(&*self.words.as_ptr().cast())
        }
    }
}

pub fn valid(fd: RawFd, id: u64) -> bool {
    unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0 }
}

pub fn reply(fd: RawFd, id: u64, allow: bool) -> io::Result<()> {
    let resp = libc::seccomp_notif_resp {
        id,
        val: 0,
        error: if allow { 0 } else { -libc::EPERM },
        flags: if allow {
            libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32
        } else {
            0
        },
    };
    unsafe {
        check(libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_SEND, &resp))?;
    }
    Ok(())
}

pub fn send_fd(socket: RawFd, fd: RawFd) -> io::Result<()> {
    unsafe {
        let mut byte = 1u8;
        let mut iov = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let space = libc::CMSG_SPACE(size_of::<RawFd>() as u32) as usize;
        let mut control = vec![0u64; space.div_ceil(8)];
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
        check(libc::sendmsg(socket, &msg, libc::MSG_NOSIGNAL) as i32)?;
    }
    Ok(())
}

pub fn receive_fd(socket: RawFd) -> io::Result<OwnedFd> {
    unsafe {
        let mut byte = 0u8;
        let mut iov = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let mut control = [0u64; 8];
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control) as _;
        check(libc::recvmsg(socket, &mut msg, libc::MSG_CMSG_CLOEXEC) as i32)?;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || msg.msg_flags & libc::MSG_CTRUNC != 0
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
            || (*cmsg).cmsg_len as usize != libc::CMSG_LEN(size_of::<RawFd>() as u32) as usize
        {
            return Err(io::Error::other("missing or truncated SCM_RIGHTS listener"));
        }
        let fd = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>());
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

pub fn read_memory(pid: u32, address: u64, length: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; length];
    let local = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: length,
    };
    let remote = libc::iovec {
        iov_base: address as *mut libc::c_void,
        iov_len: length,
    };
    let count = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    bytes.truncate(count as usize);
    Ok(bytes)
}

pub fn read_path(pid: u32, address: u64) -> io::Result<String> {
    // Do not cross a tracee page boundary in a single read. A NUL before an
    // unmapped next page is a valid pathname, not an unreadable argument.
    let mut result = Vec::new();
    while result.len() < 4096 {
        let current = address
            .checked_add(result.len() as u64)
            .ok_or_else(|| io::Error::other("pointer overflow"))?;
        let length = (4096 - (current as usize % 4096)).min(4096 - result.len());
        let bytes = read_memory(pid, current, length)?;
        if let Some(end) = bytes.iter().position(|b| *b == 0) {
            result.extend_from_slice(&bytes[..end]);
            return String::from_utf8(result).map_err(io::Error::other);
        }
        if bytes.is_empty() {
            break;
        }
        result.extend_from_slice(&bytes);
    }
    Err(io::Error::other(
        "pathname is not NUL-terminated within 4096 bytes",
    ))
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

pub fn retain_watchdog_caps() -> io::Result<()> {
    let header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    unsafe {
        check(libc::syscall(libc::SYS_capget, &header, data.as_mut_ptr()) as i32)?;
        // CAP_KILL is needed to terminate a child of another uid on timeout;
        // uid 0 alone does not authorize this after all caps were dropped.
        let retained = data[0].permitted & ((1 << 19) | (1 << 5));
        data = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        data[0].effective = retained;
        data[0].permitted = retained;
        check(libc::syscall(libc::SYS_capset, &header, data.as_ptr()) as i32)?;
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0))?;
    }
    Ok(())
}
