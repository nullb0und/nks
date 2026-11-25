use crate::{http, shell, Tool, ToolError};
use async_trait::async_trait;
use sa_channel::{Client, Error};
use serde_json::Value;
use std::{sync::Arc, time::Duration};

pub const OUTPUT_LIMIT: usize = 64 * 1024;
const MAX_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Broker exchanges require allow followed by a correlated result. The Client
/// adapter owns this transaction; callers cannot interpret a missing reply as allow.
#[async_trait]
pub trait ToolChannel: Send + Sync {
    async fn request(&self, kind: &str, payload: Value, broker: bool) -> Result<Value, ToolError>;
    async fn cancelled(&self) -> ToolError {
        std::future::pending().await
    }
}

fn channel_error(error: Error) -> ToolError {
    match error {
        Error::Denied => ToolError::Denied,
        Error::Timeout => ToolError::Timeout,
        _ => ToolError::Unavailable,
    }
}

#[async_trait]
impl ToolChannel for Client {
    async fn request(&self, kind: &str, payload: Value, broker: bool) -> Result<Value, ToolError> {
        let reply = Client::request(
            self,
            kind,
            payload,
            if broker { "tool.response" } else { "verdict" },
        )
        .await
        .map_err(channel_error)?;
        if broker {
            reply
                .payload
                .get("result")
                .filter(|v| v.is_object())
                .cloned()
                .ok_or(ToolError::Unavailable)
        } else if reply.payload["allow"] == true {
            Ok(serde_json::json!({}))
        } else {
            Err(ToolError::Denied)
        }
    }
    async fn cancelled(&self) -> ToolError {
        Client::cancelled(self).await;
        ToolError::Unavailable
    }
}

pub fn duration(args: &Value) -> Result<Duration, ToolError> {
    let ms = args
        .get("timeout_ms")
        .map_or(Some(DEFAULT_TIMEOUT_MS), Value::as_u64)
        .filter(|ms| *ms > 0 && *ms <= MAX_TIMEOUT_MS)
        .ok_or(ToolError::InvalidArguments)?;
    Ok(Duration::from_millis(ms))
}

struct ChannelTool {
    name: &'static str,
    kind: &'static str,
    channel: Arc<dyn ToolChannel>,
}

pub fn tools(channel: Arc<dyn ToolChannel>) -> Vec<Arc<dyn Tool>> {
    [
        ("shell", "exec.request"),
        ("file_request", "file.request"),
        ("file_list", "file.list"),
        ("file_submit", "file.submit"),
        ("file_delete", "file.delete"),
        ("host_request", "host.request"),
        ("http", "http"),
    ]
    .into_iter()
    .map(|(name, kind)| {
        Arc::new(ChannelTool {
            name,
            kind,
            channel: channel.clone(),
        }) as Arc<dyn Tool>
    })
    .collect()
}

#[async_trait]
impl Tool for ChannelTool {
    fn name(&self) -> &'static str {
        self.name
    }
    fn schema(&self) -> Value {
        sa_protocol::tool_schema(self.kind)
    }
    async fn call(&self, mut args: Value) -> Result<Value, ToolError> {
        if !sa_protocol::valid_tool_args(self.kind, &args)
            || serde_json::to_vec(&args)
                .map_err(|_| ToolError::InvalidArguments)?
                .len()
                > 768 * 1024
        {
            return Err(ToolError::InvalidArguments);
        }
        duration(&args)?;
        let work = async {
            match self.kind {
                "exec.request" => {
                    shell::validate(&args)?;
                    let cwd = shell::prepare_cwd(&mut args)?;
                    self.channel.request(self.kind, args.clone(), false).await?;
                    shell::execute(&args, cwd).await
                }
                "http" => http::execute(&args, self.channel.as_ref()).await,
                _ => self.channel.request(self.kind, args, true).await,
            }
        };
        tokio::select! { biased;
            error = self.channel.cancelled() => Err(error),
            result = work => result,
        }
    }
}
