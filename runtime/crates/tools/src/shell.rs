#[cfg(unix)]
use crate::channel_tools::{duration, OUTPUT_LIMIT};
use crate::ToolError;
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub struct ManagedCwd {
    #[cfg(target_os = "linux")]
    directory: File,
}

#[cfg(target_os = "linux")]
impl ManagedCwd {
    fn resolved(&self) -> Result<PathBuf, ToolError> {
        // Read the kernel-resolved path without looking it up a second time.
        let path = fs::read_link(format!("/proc/self/fd/{}", self.directory.as_raw_fd()))
            .map_err(|_| ToolError::WorkspaceCwdUnavailable)?;
        let metadata = self
            .directory
            .metadata()
            .map_err(|_| ToolError::WorkspaceCwdUnavailable)?;
        if !path.is_absolute() || metadata.nlink() == 0 {
            return Err(ToolError::WorkspaceCwdUnavailable);
        }
        Ok(path)
    }

    fn prepare(args: &mut Value, root: &Path) -> Result<Self, ToolError> {
        if !root.is_absolute() {
            return Err(ToolError::WorkspaceCwdUnavailable);
        }
        let root = root
            .canonicalize()
            .map_err(|_| ToolError::WorkspaceCwdUnavailable)?;
        let cwd = args["cwd"].as_str().ok_or(ToolError::InvalidArguments)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(Path::new(cwd).join("."))
            .map_err(|_| ToolError::WorkspaceCwdUnavailable)?;
        let prepared = Self { directory };
        let resolved = prepared.resolved()?;
        if !resolved.starts_with(root) {
            return Err(ToolError::WorkspaceCwdOutside);
        }
        args["cwd"] = Value::from(
            resolved
                .to_str()
                .ok_or(ToolError::WorkspaceCwdUnavailable)?,
        );
        Ok(prepared)
    }
}

pub fn prepare_cwd(args: &mut Value) -> Result<Option<ManagedCwd>, ToolError> {
    if std::env::var("SA_MANAGED_EGRESS_PROXY").as_deref() != Ok("1") {
        return Ok(None);
    }
    #[cfg(target_os = "linux")]
    {
        let root =
            std::env::var_os("SA_MANAGED_EXEC_ROOT").ok_or(ToolError::WorkspaceCwdUnavailable)?;
        ManagedCwd::prepare(args, Path::new(&root)).map(Some)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        Err(ToolError::WorkspaceCwdUnavailable)
    }
}

pub fn validate(args: &Value) -> Result<(), ToolError> {
    if !std::path::Path::new(args["cwd"].as_str().ok_or(ToolError::InvalidArguments)?).is_absolute()
        || args["command"]
            .as_str()
            .is_none_or(|value| value.contains('\0'))
    {
        return Err(ToolError::InvalidArguments);
    }
    Ok(())
}

#[cfg(unix)]
pub async fn execute(args: &Value, managed_cwd: Option<ManagedCwd>) -> Result<Value, ToolError> {
    use serde_json::json;
    use std::process::Stdio;
    use tokio::{
        io::{AsyncRead, AsyncReadExt},
        process::Command,
    };

    // Killing the private process group also catches ordinary shell descendants.
    // The owning container remains the boundary for descendants that detach.
    struct Group(i32);
    impl Drop for Group {
        fn drop(&mut self) {
            // SAFETY: positive PID is the private process group created below.
            unsafe {
                libc::kill(-self.0, libc::SIGKILL);
            }
        }
    }
    async fn capture(mut pipe: impl AsyncRead + Unpin) -> std::io::Result<(Vec<u8>, bool)> {
        let mut output = Vec::new();
        let mut buffer = [0; 4096];
        let mut truncated = false;
        loop {
            let count = pipe.read(&mut buffer).await?;
            if count == 0 {
                return Ok((output, truncated));
            }
            let keep = count.min(OUTPUT_LIMIT.saturating_sub(output.len()));
            output.extend_from_slice(&buffer[..keep]);
            truncated |= keep != count;
        }
    }
    let cwd = args["cwd"].as_str().ok_or(ToolError::InvalidArguments)?;
    let mut shell = Command::new("/bin/sh");
    #[cfg(target_os = "linux")]
    if let Some(prepared) = managed_cwd {
        if prepared.resolved()? != Path::new(cwd) {
            return Err(ToolError::WorkspaceCwdUnavailable);
        }
        // SAFETY: fchdir is async-signal-safe. The closure owns the open
        // directory descriptor, so a path replaced after approval is unused.
        unsafe {
            shell.pre_exec(move || {
                if libc::fchdir(prepared.directory.as_raw_fd()) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    } else {
        shell.current_dir(cwd);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = managed_cwd;
        shell.current_dir(cwd);
    }
    let mut child = shell
        .arg("-c")
        .arg(
            args["command"]
                .as_str()
                .ok_or(ToolError::InvalidArguments)?,
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| ToolError::Failed)?;
    let _group = Group(child.id().ok_or(ToolError::Failed)? as i32);
    let stdout = child.stdout.take().ok_or(ToolError::Failed)?;
    let stderr = child.stderr.take().ok_or(ToolError::Failed)?;
    tokio::time::timeout(duration(args)?, async {
        let (status, (stdout, out_truncated), (stderr, err_truncated)) =
            tokio::try_join!(child.wait(), capture(stdout), capture(stderr)).map_err(|_| ToolError::Failed)?;
        Ok(json!({"exit_code":status.code(), "stdout":String::from_utf8_lossy(&stdout),
            "stderr":String::from_utf8_lossy(&stderr), "stdout_truncated":out_truncated, "stderr_truncated":err_truncated}))
    }).await.map_err(|_| ToolError::Timeout)?
}

#[cfg(not(unix))]
pub async fn execute(_args: &Value, _managed_cwd: Option<ManagedCwd>) -> Result<Value, ToolError> {
    // The workload runs in Linux containers; never turn a runtime shell call
    // into an implicit Windows host command during native integration tests.
    Err(ToolError::Unavailable)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::symlink;

    #[tokio::test]
    async fn managed_shell_uses_the_resolved_workspace_directory() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        let inside = workspace.join("sub");
        let outside = root.path().join("workspace-other");
        fs::create_dir_all(&inside).unwrap();
        fs::create_dir_all(outside.join("sub")).unwrap();
        symlink(&inside, workspace.join("inside-link")).unwrap();
        symlink(outside.join("sub"), workspace.join("outside-link")).unwrap();

        for cwd in [inside.clone(), workspace.join("inside-link")] {
            let mut args = json!({"command": "pwd -P", "cwd": cwd});
            let prepared = ManagedCwd::prepare(&mut args, &workspace).unwrap();
            let resolved = inside.canonicalize().unwrap();
            assert_eq!(args["cwd"], json!(resolved));
            let result = execute(&args, Some(prepared)).await.unwrap();
            assert_eq!(result["exit_code"], 0);
            assert_eq!(
                result["stdout"].as_str().unwrap().trim_end(),
                resolved.to_str().unwrap()
            );
        }

        // The '..' case looks in-bounds after lexical normalization, but the
        // kernel resolves '..' relative to the symlink target.
        for cwd in [
            workspace.join("outside-link"),
            workspace.join("outside-link/.."),
        ] {
            let mut args = json!({"command": "pwd -P", "cwd": cwd});
            assert!(matches!(
                ManagedCwd::prepare(&mut args, &workspace),
                Err(ToolError::WorkspaceCwdOutside)
            ));
        }
        let mut args = json!({"command": "pwd -P", "cwd": workspace.join("missing")});
        assert!(matches!(
            ManagedCwd::prepare(&mut args, &workspace),
            Err(ToolError::WorkspaceCwdUnavailable)
        ));
    }

    #[tokio::test]
    async fn managed_shell_denies_a_directory_moved_after_authorization() {
        let workspace = tempfile::tempdir().unwrap();
        let approved = workspace.path().join("approved");
        fs::create_dir(&approved).unwrap();
        let mut args = json!({"command": "pwd -P", "cwd": approved});
        let prepared = ManagedCwd::prepare(&mut args, workspace.path()).unwrap();
        fs::rename(&approved, workspace.path().join("moved")).unwrap();
        fs::create_dir(&approved).unwrap();
        assert_eq!(
            execute(&args, Some(prepared)).await,
            Err(ToolError::WorkspaceCwdUnavailable)
        );
    }
}
