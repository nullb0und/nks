//! Runtime tools: explicit approval before effects, brokered host operations.
use async_trait::async_trait;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
mod channel_tools;
mod http;
mod shell;

pub use channel_tools::ToolChannel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolError {
    UnknownTool,
    InvalidArguments,
    Denied,
    Unavailable,
    Timeout,
    Failed,
    WorkspaceCwdOutside,
    WorkspaceCwdUnavailable,
}

#[async_trait]
pub trait Tool: Send + Sync {
    fn name(&self) -> &'static str;
    fn schema(&self) -> Value;
    async fn call(&self, args: Value) -> Result<Value, ToolError>;
}

struct Echo;
#[async_trait]
impl Tool for Echo {
    fn name(&self) -> &'static str {
        "echo"
    }
    fn schema(&self) -> Value {
        json!({"type":"object","required":["text"],"additionalProperties":false,"properties":{"text":{"type":"string","maxLength":65536}}})
    }
    async fn call(&self, args: Value) -> Result<Value, ToolError> {
        let obj = args.as_object().ok_or(ToolError::InvalidArguments)?;
        let text = obj
            .get("text")
            .and_then(Value::as_str)
            .filter(|text| text.len() <= 65536)
            .ok_or(ToolError::InvalidArguments)?;
        if obj.len() != 1 {
            return Err(ToolError::InvalidArguments);
        }
        Ok(json!({"text":text}))
    }
}

pub struct Registry {
    tools: BTreeMap<&'static str, Arc<dyn Tool>>,
}
impl Default for Registry {
    fn default() -> Self {
        let echo: Arc<dyn Tool> = Arc::new(Echo);
        Self {
            tools: BTreeMap::from([("echo", echo)]),
        }
    }
}
impl Registry {
    pub fn with_channel(channel: Arc<dyn ToolChannel>) -> Self {
        let mut registry = Self::default();
        for tool in channel_tools::tools(channel) {
            registry.tools.insert(tool.name(), tool);
        }
        registry
    }
    pub fn definitions(&self) -> Value {
        Value::Array(
            self.tools
                .values()
                .map(|tool| json!({"name":tool.name(),"input_schema":tool.schema()}))
                .collect(),
        )
    }
    pub async fn call(&self, name: &str, args: Value) -> Result<Value, ToolError> {
        self.tools
            .get(name)
            .ok_or(ToolError::UnknownTool)?
            .call(args)
            .await
    }
}

#[cfg(test)]
mod channel_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn echo_is_the_only_tool_and_validates_arguments() {
        let registry = Registry::default();
        assert_eq!(
            registry.call("echo", json!({"text":"hello"})).await,
            Ok(json!({"text":"hello"}))
        );
        assert_eq!(
            registry.call("shell", json!({})).await,
            Err(ToolError::UnknownTool)
        );
        assert_eq!(
            registry.call("echo", json!({"text":1})).await,
            Err(ToolError::InvalidArguments)
        );
        assert_eq!(
            registry
                .call("echo", json!({"text":"x","extra":true}))
                .await,
            Err(ToolError::InvalidArguments)
        );
    }
}
