use std::{
    ffi::{CString, OsStr},
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
};

type Failure = &'static str;
const INVALID_PATH: Failure = "invalid_path";
const INVALID_TEXT: Failure = "invalid_text";
const FAILED: Failure = "failed";
pub(super) const WORKLOAD_ID: u32 = 10001;

#[derive(Clone)]
pub(super) struct Workspace {
    work: PathBuf,
    host: PathBuf,
    identity: Option<u32>,
}

impl Workspace {
    pub(super) fn container() -> Self {
        Self {
            work: "/workspace".into(),
            host: "/host".into(),
            identity: Some(WORKLOAD_ID),
        }
    }

    pub(super) fn cwd(&self, path: &str) -> Result<File, Failure> {
        let _identity = FsIdentity::enter(self.identity)?;
        let relative = if path == "/workspace" {
            "."
        } else {
            relative(path, "/workspace")?
        };
        let root = open_root(&self.work)?;
        open_beneath(&root, relative, libc::O_PATH | libc::O_DIRECTORY, 0).map_err(|_| INVALID_PATH)
    }

    pub(super) fn log_root(&self) -> io::Result<(File, u64)> {
        // Existing workspaces are private to the workload UID. Resolve the
        // mounted log root there, then use the pinned descriptor as root.
        let _identity = FsIdentity::enter(self.identity).map_err(io::Error::other)?;
        let root = open_root(&self.work).map_err(io::Error::other)?;
        let logs = open_beneath(&root, ".sa", libc::O_PATH | libc::O_DIRECTORY, 0)?;
        Ok((logs, root.metadata()?.dev()))
    }

    pub(super) fn read(
        &self,
        path: &str,
        offset: u64,
        limit: usize,
    ) -> Result<(String, u64, bool), Failure> {
        let _identity = FsIdentity::enter(self.identity)?;
        let (root, relative) = if let Ok(path) = relative(path, "/workspace") {
            (&self.work, path)
        } else {
            (&self.host, relative(path, "/host")?)
        };
        if !(1..=256 * 1024).contains(&limit) {
            return Err("invalid_request");
        }
        let mut file = open_beneath(
            &open_root(root)?,
            relative,
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        )
        .map_err(|_| INVALID_PATH)?;
        let metadata = file.metadata().map_err(|_| FAILED)?;
        if !metadata.is_file() || offset > metadata.len() {
            return Err(INVALID_PATH);
        }
        // Check the prefix even for offset reads, then validate the entire returned range.
        if offset != 0 {
            let mut prefix = Vec::new();
            (&mut file)
                .take(4096)
                .read_to_end(&mut prefix)
                .map_err(|_| FAILED)?;
            text(&prefix, metadata.len() > prefix.len() as u64)?;
        }
        file.seek(SeekFrom::Start(offset)).map_err(|_| FAILED)?;
        let mut bytes = Vec::new();
        file.take((limit + 4) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| FAILED)?;
        let more = bytes.len() == limit + 4 && offset + (bytes.len() as u64) < metadata.len();
        let decoded = text(&bytes, more)?;
        let mut used = decoded.len().min(limit);
        while !decoded.is_char_boundary(used) {
            used -= 1;
        }
        if used == 0 && !bytes.is_empty() {
            return Err(INVALID_TEXT);
        }
        let next = offset + used as u64;
        Ok((decoded[..used].into(), next, !more && used == bytes.len()))
    }

    pub(super) fn write(&self, path: &str, content: &str) -> Result<(), Failure> {
        let relative = relative(path, "/workspace")?;
        if relative.split('/').next() == Some(".sa") {
            return Err(INVALID_PATH);
        }
        if content.len() > 1024 * 1024 {
            return Err("invalid_request");
        }
        text(content.as_bytes(), false)?;
        let _identity = FsIdentity::enter(self.identity)?;
        let (parent, name) = relative.rsplit_once('/').unwrap_or((".", relative));
        let directory = open_beneath(
            &open_root(&self.work)?,
            parent,
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        )
        .map_err(|_| INVALID_PATH)?;
        let mode = match open_beneath(&directory, name, libc::O_PATH, 0) {
            Ok(target) => {
                let metadata = target.metadata().map_err(|_| FAILED)?;
                if !metadata.is_file() {
                    return Err(INVALID_PATH);
                }
                metadata.mode() & 0o777
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0o600,
            Err(_) => return Err(INVALID_PATH),
        };
        let temporary = format!(".sa-write-{}", uuid::Uuid::new_v4());
        let filename = CString::new(name).map_err(|_| INVALID_PATH)?;
        let temporary_name = CString::new(temporary.as_str()).map_err(|_| FAILED)?;
        let mut file = open_beneath(
            &directory,
            &temporary,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
        .map_err(|_| FAILED)?;
        let result = (|| -> io::Result<()> {
            file.write_all(content.as_bytes())?;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
            file.sync_all()?;
            // SAFETY: both names are single components relative to the pinned directory.
            let code = unsafe {
                libc::renameat(
                    directory.as_raw_fd(),
                    temporary_name.as_ptr(),
                    directory.as_raw_fd(),
                    filename.as_ptr(),
                )
            };
            if code != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if result.is_err() {
            // SAFETY: only the temporary name created above is removed.
            unsafe { libc::unlinkat(directory.as_raw_fd(), temporary_name.as_ptr(), 0) };
        }
        result.map_err(|_| FAILED)
    }
}

fn relative<'a>(path: &'a str, root: &str) -> Result<&'a str, Failure> {
    let value = path
        .strip_prefix(root)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or(INVALID_PATH)?;
    if path.len() > 4096
        || value.contains(['\\', '\0'])
        || value.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(INVALID_PATH);
    }
    Ok(value)
}

fn text(bytes: &[u8], allow_partial: bool) -> Result<&str, Failure> {
    let text = match std::str::from_utf8(bytes) {
        Ok(value) => value,
        Err(error) if allow_partial && error.error_len().is_none() => {
            std::str::from_utf8(&bytes[..error.valid_up_to()]).map_err(|_| INVALID_TEXT)?
        }
        Err(_) => return Err(INVALID_TEXT),
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(INVALID_TEXT);
    }
    Ok(text)
}

fn open_root(path: &Path) -> Result<File, Failure> {
    let name = CString::new(path.as_os_str().as_bytes()).map_err(|_| INVALID_PATH)?;
    // SAFETY: name is NUL-terminated and no creation flags are passed.
    from_fd(unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })
    .map_err(|_| INVALID_PATH)
}

fn open_beneath(root: &File, path: &str, flags: i32, mode: u64) -> io::Result<File> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    let name = CString::new(OsStr::new(path).as_bytes())?;
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: the arguments follow openat2's ABI and are valid for the duration of the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    from_fd(fd as i32)
}

fn from_fd(fd: i32) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful open returns a newly owned file descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

// Linux filesystem credentials are per thread. Every operation in this scope
// is synchronous and the guard restores identity before it can return.
struct FsIdentity(Option<(u32, u32)>);
impl FsIdentity {
    fn enter(identity: Option<u32>) -> Result<Self, Failure> {
        let Some(id) = identity else {
            return Ok(Self(None));
        };
        // SAFETY: setfsuid/setfsgid take numerical ids and affect only the calling thread.
        let old = unsafe { (libc::setfsuid(id) as u32, libc::setfsgid(id) as u32) };
        let guard = Self(Some(old));
        if unsafe { libc::setfsuid(u32::MAX) as u32 != id || libc::setfsgid(u32::MAX) as u32 != id }
        {
            return Err(FAILED);
        }
        Ok(guard)
    }
}
impl Drop for FsIdentity {
    fn drop(&mut self) {
        if let Some((uid, gid)) = self.0 {
            // SAFETY: restore the saved credentials while still on the calling thread.
            unsafe {
                libc::setfsgid(gid);
                libc::setfsuid(uid);
            }
        }
    }
}
