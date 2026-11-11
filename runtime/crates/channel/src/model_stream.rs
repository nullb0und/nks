//! Aggregate only complete, correlated tool calls after a successful stream terminal.
use crate::Error;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};

#[derive(Default)]
pub(super) struct ModelStream {
    started: bool,
    used: bool,
    bytes: usize,
    text: BTreeMap<u64, String>,
    tools: BTreeMap<u64, Value>,
    complete: HashSet<u64>,
}

impl ModelStream {
    pub(super) fn accept(&mut self, event: &Value, request: &str) -> Result<Option<Value>, Error> {
        self.bytes += serde_json::to_vec(event)
            .map_err(|_| Error::Protocol)?
            .len();
        if self.bytes > 2 * 1024 * 1024 {
            return Err(Error::Protocol);
        }
        let kind = event["type"].as_str().ok_or(Error::Protocol)?;
        if !self.started && kind != "message_start" {
            return Err(Error::Protocol);
        }
        match kind {
            "message_start" if !self.started => self.started = true,
            "text_delta" if !self.used => {
                let index = event["index"].as_u64().ok_or(Error::Protocol)?;
                if self.tools.contains_key(&index) {
                    return Err(Error::Protocol);
                }
                self.text
                    .entry(index)
                    .or_default()
                    .push_str(event["text"].as_str().ok_or(Error::Protocol)?);
            }
            "tool_call_delta" if !self.used => {
                let index = event["index"].as_u64().ok_or(Error::Protocol)?;
                if self.complete.contains(&index) || self.text.contains_key(&index) {
                    return Err(Error::Protocol);
                }
                if !self.tools.contains_key(&index) {
                    if self.tools.len() >= 16 || self.tools.values().any(|v| v["id"] == event["id"])
                    {
                        return Err(Error::Protocol);
                    }
                    self.tools.insert(
                        index,
                        json!({"id":event["id"],"name":event["name"],"arguments":""}),
                    );
                }
                let tool = self.tools.get_mut(&index).ok_or(Error::Protocol)?;
                if tool["id"] != event["id"] || tool["name"] != event["name"] {
                    return Err(Error::Protocol);
                }
                let mut arguments = tool["arguments"]
                    .as_str()
                    .ok_or(Error::Protocol)?
                    .to_owned();
                arguments.push_str(event["arguments_delta"].as_str().ok_or(Error::Protocol)?);
                tool["arguments"] = Value::String(arguments);
            }
            "tool_call_complete" if !self.used => {
                let index = event["index"].as_u64().ok_or(Error::Protocol)?;
                let tool = self.tools.get_mut(&index).ok_or(Error::Protocol)?;
                let parsed: Value =
                    serde_json::from_str(tool["arguments"].as_str().ok_or(Error::Protocol)?)
                        .map_err(|_| Error::Protocol)?;
                if !self.complete.insert(index)
                    || tool["id"] != event["id"]
                    || tool["name"] != event["name"]
                    || parsed != event["arguments"]
                {
                    return Err(Error::Protocol);
                }
                tool["arguments"] = event["arguments"].clone();
            }
            "usage" if !self.used => self.used = true,
            "message_stop" => {
                let reason = event["stop_reason"].as_str().ok_or(Error::Protocol)?;
                if !self.used
                    || !matches!(reason, "end_turn" | "tool_use")
                    || (reason == "tool_use") != !self.tools.is_empty()
                    || self.tools.len() != self.complete.len()
                {
                    return Err(Error::Protocol);
                }
                return Ok(Some(
                    json!({"id":request,"content":self.text.values().cloned().collect::<String>(),"tool_calls":self.tools.values().collect::<Vec<_>>()}),
                ));
            }
            _ => return Err(Error::Protocol),
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_are_released_only_after_successful_terminal() {
        let mut stream = ModelStream::default();
        for event in [
            json!({"type":"message_start"}),
            json!({"type":"tool_call_delta","index":0,"id":"call","name":"echo","arguments_delta":"{\"text\":\"hi\"}"}),
            json!({"type":"tool_call_complete","index":0,"id":"call","name":"echo","arguments":{"text":"hi"}}),
            json!({"type":"usage"}),
        ] {
            assert!(stream.accept(&event, "req").unwrap().is_none());
        }
        let result = stream
            .accept(
                &json!({"type":"message_stop","stop_reason":"tool_use"}),
                "req",
            )
            .unwrap()
            .unwrap();
        assert_eq!(result["tool_calls"][0]["arguments"]["text"], "hi");
    }

    #[test]
    fn incomplete_and_failed_streams_never_release_tools() {
        for reason in ["tool_use", "end_turn", "max_tokens", "error"] {
            let mut stream = ModelStream::default();
            stream
                .accept(&json!({"type":"message_start"}), "req")
                .unwrap();
            stream.accept(&json!({"type":"tool_call_delta","index":0,"id":"call","name":"echo","arguments_delta":"{"}), "req").unwrap();
            stream.accept(&json!({"type":"usage"}), "req").unwrap();
            assert!(stream
                .accept(&json!({"type":"message_stop","stop_reason":reason}), "req")
                .is_err());
        }
    }
}
