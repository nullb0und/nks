#[cfg(unix)]
use crate::channel_tools::{duration, OUTPUT_LIMIT};
use crate::ToolError;
use serde_json::Value;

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
pub async fn execute(args: &Value) -> Result<Value, ToolError> {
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
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(
            args["command"]
                .as_str()
                .ok_or(ToolError::InvalidArguments)?,
        )
        .current_dir(args["cwd"].as_str().ok_or(ToolError::InvalidArguments)?)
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
pub async fn execute(_args: &Value) -> Result<Value, ToolError> {
    // The workload runs in Linux containers; never turn a runtime shell call
    // into an implicit Windows host command during native integration tests.
    Err(ToolError::Unavailable)
}
