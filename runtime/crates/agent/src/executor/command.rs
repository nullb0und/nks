use super::files::{Workspace, WORKLOAD_ID};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    sync::{mpsc, oneshot},
};

use super::Event;
use serde_json::{json, Value};
use uuid::Uuid;

pub(super) const CAPTURE_LIMIT: usize = 10 * 1024 * 1024;
const LOG_LIMIT: u64 = 200 * 1024 * 1024;
const PREVIEW_LIMIT: usize = 30 * 1024;
const PROXY_VARIABLES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "PIP_PROXY",
    "PIP_CACHE_DIR",
    "npm_config_proxy",
    "npm_config_https_proxy",
    "npm_config_cache",
];

pub(super) struct Logs {
    _root: File,
    directory: PathBuf,
    active: Mutex<HashSet<Uuid>>,
}

impl Logs {
    pub(super) fn container(workspace: &Workspace) -> io::Result<Arc<Self>> {
        let (root, workspace_device) = workspace.log_root()?;
        let meta = root.metadata()?;
        if !meta.is_dir()
            || meta.uid() != 0
            || meta.mode() & 0o22 != 0
            || meta.dev() == workspace_device
        {
            return Err(io::Error::other("Missing protected log mount"));
        }
        let directory = PathBuf::from(format!("/proc/self/fd/{}/logs", root.as_raw_fd()));
        match fs::create_dir(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let meta = directory.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o22 != 0 {
            return Err(io::Error::other("Invalid log directory"));
        }
        Ok(Arc::new(Self {
            _root: root,
            directory,
            active: Mutex::new(HashSet::new()),
        }))
    }

    pub(super) fn open(self: &Arc<Self>, id: Uuid) -> io::Result<Log> {
        let mut active = self
            .active
            .lock()
            .map_err(|_| io::Error::other("Invalid log state"))?;
        let mut completed = Vec::new();
        let budget = LOG_LIMIT - (active.len() as u64 + 1) * CAPTURE_LIMIT as u64;
        let mut total = 0;
        for entry in self.directory.read_dir()? {
            let entry = entry?;
            let path = entry.path();
            let Some(request) = path
                .file_stem()
                .and_then(|name| name.to_str())
                .and_then(|name| name.parse::<Uuid>().ok())
            else {
                continue;
            };
            let meta = path.symlink_metadata()?;
            if path.extension().is_some_and(|ext| ext == "txt")
                && meta.is_file()
                && !active.contains(&request)
            {
                total += meta.len();
                completed.push((meta.modified()?, path, meta.len()));
            }
        }
        completed.sort_unstable();
        for (_, path, size) in completed {
            if total <= budget {
                break;
            }
            fs::remove_file(path)?;
            total -= size;
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.directory.join(format!("{id}.txt")))?;
        active.insert(id);
        Ok(Log {
            file,
            id,
            store: Arc::clone(self),
        })
    }
}

pub(super) struct Log {
    file: File,
    id: Uuid,
    store: Arc<Logs>,
}
impl Drop for Log {
    fn drop(&mut self) {
        if let Ok(mut active) = self.store.active.lock() {
            active.remove(&self.id);
        }
    }
}

struct Group(Option<i32>);
impl Group {
    fn kill(&mut self) {
        if let Some(id) = self.0.take() {
            // SAFETY: the positive id came from the child in its own process group.
            unsafe { libc::kill(-id, libc::SIGKILL) };
        }
    }
}
impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
    }
}

#[derive(Default)]
struct Preview {
    head: Vec<u8>,
    tail: Vec<u8>,
    size: usize,
    capture_end_clipped: bool,
}

struct PreviewCut {
    preview_cut: bool,
    head_tail_join_utf8_byte_offset: Option<usize>,
    capture_end_clipped: bool,
}

impl PreviewCut {
    fn payload(&self) -> Value {
        json!({
            "preview_cut": self.preview_cut,
            "head_tail_join_utf8_byte_offset": self.head_tail_join_utf8_byte_offset,
            "capture_end_clipped": self.capture_end_clipped,
        })
    }
}

impl Preview {
    fn append(&mut self, bytes: &[u8]) {
        let head = bytes
            .len()
            .min((PREVIEW_LIMIT / 2).saturating_sub(self.head.len()));
        self.head.extend_from_slice(&bytes[..head]);
        self.tail.extend_from_slice(&bytes[head..]);
        if self.tail.len() > PREVIEW_LIMIT / 2 {
            self.tail.drain(..self.tail.len() - PREVIEW_LIMIT / 2);
        }
        self.size = self.size.saturating_add(bytes.len());
    }

    fn render(&self, budget: usize) -> (String, PreviewCut) {
        let (output, preview_cut, join) = if self.size > budget {
            let first = self.head.len().min(budget / 2);
            let last = self.tail.len().min(budget - first);
            let mut head = String::from_utf8_lossy(&self.head[..first]).into_owned();
            let tail = String::from_utf8_lossy(&self.tail[self.tail.len() - last..]);
            trim_end(&mut head, budget / 2);
            let mut start = tail.len().saturating_sub(budget - head.len());
            while !tail.is_char_boundary(start) {
                start += 1;
            }
            let join = (start < tail.len()).then_some(head.len());
            head.push_str(&tail[start..]);
            (head, true, join)
        } else {
            let mut bytes = self.head.clone();
            bytes.extend_from_slice(&self.tail);
            let mut output = String::from_utf8_lossy(&bytes).into_owned();
            let preview_cut = output.len() > budget;
            trim_end(&mut output, budget);
            (output, preview_cut, None)
        };
        (
            output,
            PreviewCut {
                preview_cut,
                head_tail_join_utf8_byte_offset: join,
                capture_end_clipped: self.capture_end_clipped,
            },
        )
    }
}

fn trim_end(text: &mut String, maximum: usize) {
    let mut end = text.len().min(maximum);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
}

struct Capture {
    log: Log,
    saved: usize,
    streams: [Preview; 2],
}

impl Capture {
    fn append(&mut self, stream: usize, bytes: &[u8]) -> io::Result<()> {
        let keep = bytes.len().min(CAPTURE_LIMIT - self.saved);
        let preview = &mut self.streams[stream];
        preview.capture_end_clipped |= keep < bytes.len();
        if keep != 0 {
            self.log.file.write_all(&bytes[..keep])?;
            preview.append(&bytes[..keep]);
        }
        self.saved += keep;
        Ok(())
    }

    async fn drain(
        &mut self,
        stdout: &mut (impl AsyncRead + Unpin),
        stderr: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<()> {
        let mut buffers = [[0; 4096]; 2];
        let [out, err] = &mut buffers;
        let mut open = [true, true];
        while open[0] || open[1] {
            let (handle, bytes, buffer) = tokio::select! {
                read = stdout.read(out), if open[0] => (0, read?, &out[..]),
                read = stderr.read(err), if open[1] => (1, read?, &err[..]),
            };
            if bytes == 0 {
                open[handle] = false;
            } else {
                self.append(handle, &buffer[..bytes])?;
            }
        }
        Ok(())
    }

    fn render(&self) -> ((String, PreviewCut), (String, PreviewCut)) {
        let [stdout, stderr] = &self.streams;
        let stdout_budget = PREVIEW_LIMIT - stderr.size.min(PREVIEW_LIMIT / 2);
        let stdout = stdout.render(stdout_budget);
        let stderr = stderr.render(PREVIEW_LIMIT - stdout.0.len());
        (stdout, stderr)
    }
}

pub(super) async fn execute(
    id: Uuid,
    command: String,
    cwd: File,
    timeout_s: u64,
    log: Log,
    mut cancel: oneshot::Receiver<()>,
    events: &mpsc::UnboundedSender<Event>,
) -> Result<Value, &'static str> {
    if command.is_empty()
        || command.len() > 65536
        || command.contains('\0')
        || !(1..=600).contains(&timeout_s)
    {
        return Err("invalid_request");
    }
    if !matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
        return Err("cancelled");
    }
    let mut shell = Command::new("/bin/sh");
    shell
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", "/workspace")
        .env("LANG", "C.UTF-8");
    for name in PROXY_VARIABLES {
        if let Some(value) = std::env::var_os(name) {
            shell.env(name, value);
        }
    }
    // SAFETY: the closure uses only async-signal-safe syscalls. The cwd FD
    // is held open and CLOEXEC; the workload never inherits supervisor handles.
    unsafe {
        shell.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(WORKLOAD_ID) != 0
                || libc::setuid(WORKLOAD_ID) != 0
                || libc::fchdir(cwd.as_raw_fd()) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let began = Instant::now();
    let mut child = shell
        .args(["-c", &command])
        .process_group(0)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "failed")?;
    let pid = child.id().ok_or("failed")?;
    let mut group = Group(Some(pid as i32));
    events
        .send(Event(
            "process.started",
            json!({"request_id":id.to_string(),"pid":pid,"pgid":pid}),
        ))
        .map_err(|_| "failed")?;
    let mut stdout = child.stdout.take().ok_or("failed")?;
    let mut stderr = child.stderr.take().ok_or("failed")?;
    let mut capture = Capture {
        log,
        saved: 0,
        streams: [Preview::default(), Preview::default()],
    };
    let code = tokio::select! {
        _ = &mut cancel => 130,
        _ = tokio::time::sleep(Duration::from_secs(timeout_s)) => 124,
        result = async { tokio::try_join!(child.wait(), capture.drain(&mut stdout, &mut stderr)) } => {
            use std::os::unix::process::ExitStatusExt;
            let (status, ()) = result.map_err(|_| "failed")?;
            status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(1))
        }
    };
    group.kill();
    let _ = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        capture.drain(&mut stdout, &mut stderr),
    )
    .await;
    let ((stdout, stdout_cut), (stderr, stderr_cut)) = capture.render();
    let truncated = stdout_cut.preview_cut
        || stderr_cut.preview_cut
        || stdout_cut.capture_end_clipped
        || stderr_cut.capture_end_clipped;
    Ok(json!({
        "request_id":id.to_string(), "exit_code":code, "stdout":stdout, "stderr":stderr,
        "truncated":truncated,
        "preview_cuts":{"stdout":stdout_cut.payload(),"stderr":stderr_cut.payload()},
        "log_path":format!("/workspace/.sa/logs/{id}.txt"), "duration_ms":began.elapsed().as_millis() as u64,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture() -> Capture {
        let file = OpenOptions::new().write(true).open("/dev/null").unwrap();
        let store = Arc::new(Logs {
            _root: file.try_clone().unwrap(),
            directory: PathBuf::new(),
            active: Mutex::new(HashSet::new()),
        });
        Capture {
            log: Log {
                file,
                id: Uuid::new_v4(),
                store,
            },
            saved: 0,
            streams: [Preview::default(), Preview::default()],
        }
    }

    #[test]
    fn short_preview_has_no_cut_or_join() {
        let mut preview = Preview::default();
        preview.append("a🙂z".as_bytes());
        let (output, cut) = preview.render(6);
        assert_eq!(output, "a🙂z");
        assert!(!cut.preview_cut);
        assert_eq!(cut.head_tail_join_utf8_byte_offset, None);
        assert!(!cut.capture_end_clipped);
    }

    #[test]
    fn join_uses_final_utf8_after_raw_cuts_split_characters() {
        let mut preview = Preview::default();
        let input = format!("ab🙂{}🙂cd", "x".repeat(PREVIEW_LIMIT / 2));
        preview.append(input.as_bytes());
        let (output, cut) = preview.render(6);
        assert_eq!(output, "abcd");
        assert!(cut.preview_cut);
        let join = cut.head_tail_join_utf8_byte_offset.unwrap();
        assert!(output.is_char_boundary(join));
        assert_eq!(output.split_at(join), ("ab", "cd"));
    }

    #[test]
    fn adjusted_preview_with_no_retained_tail_has_no_join() {
        let mut preview = Preview::default();
        preview.append(b"short captured output");
        let (output, cut) = preview.render(6);
        assert_eq!(output, "sho");
        assert!(cut.preview_cut);
        assert_eq!(cut.head_tail_join_utf8_byte_offset, None);
    }

    #[test]
    fn lossy_expansion_can_clip_a_preview_without_a_join() {
        let mut preview = Preview::default();
        preview.append(b"a\xff");
        let (output, cut) = preview.render(2);
        assert_eq!(output, "a");
        assert!(cut.preview_cut);
        assert_eq!(cut.head_tail_join_utf8_byte_offset, None);
    }

    #[test]
    fn shared_preview_budget_can_cut_only_stdout() {
        let mut capture = capture();
        capture.append(0, &vec![b'x'; PREVIEW_LIMIT]).unwrap();
        capture.append(1, b"err").unwrap();
        let ((stdout, stdout_cut), (stderr, stderr_cut)) = capture.render();
        assert_eq!(stdout.len() + stderr.len(), PREVIEW_LIMIT);
        assert!(stdout_cut.preview_cut);
        assert_eq!(
            stdout_cut.head_tail_join_utf8_byte_offset,
            Some(stdout.len() / 2)
        );
        assert_eq!(stderr, "err");
        assert!(!stderr_cut.preview_cut);
        assert_eq!(stderr_cut.head_tail_join_utf8_byte_offset, None);
    }

    #[test]
    fn capture_overflow_marks_only_the_stream_with_discarded_bytes() {
        let mut capture = capture();
        capture.saved = CAPTURE_LIMIT - 1;
        capture.append(1, b"xy").unwrap();
        assert_eq!(capture.saved, CAPTURE_LIMIT);
        let ((stdout, stdout_cut), (stderr, stderr_cut)) = capture.render();
        assert!(stdout.is_empty());
        assert!(!stdout_cut.capture_end_clipped);
        assert_eq!(stderr, "x");
        assert!(stderr_cut.capture_end_clipped);
        assert!(!stderr_cut.preview_cut);
    }
}
