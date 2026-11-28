//! Shared payload bindings generated at build time; schemas remain authoritative.
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::OnceLock;
mod strict_json;

#[allow(clippy::all)]
pub mod model_request {
    include!(concat!(env!("OUT_DIR"), "/model_request.rs"));
}
#[allow(clippy::all)]
pub mod model_response {
    include!(concat!(env!("OUT_DIR"), "/model_response.rs"));
}
#[allow(clippy::all)]
pub mod heartbeat {
    include!(concat!(env!("OUT_DIR"), "/heartbeat.rs"));
}
#[allow(clippy::all)]
pub mod verdict {
    include!(concat!(env!("OUT_DIR"), "/verdict.rs"));
}
#[allow(clippy::all)]
pub mod task {
    include!(concat!(env!("OUT_DIR"), "/task.rs"));
}

pub const SUBPROTOCOL: &str = "sa.runtime.v4";
pub const CHAT_SUBPROTOCOL: &str = "sa.runtime.v4.chat";
pub const EXECUTOR_SUBPROTOCOL: &str = "sa.runtime.v5.executor";
pub const VERSION: u8 = 4;
pub const EXECUTOR_VERSION: u8 = 5;
pub const MAX_BYTES: usize = 2 * 1024 * 1024 + 4096;
pub const EXECUTOR_MAX_BYTES: usize = 7 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub schema_version: u8,
    pub id: String,
    pub ts: String,
    pub session: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub payload: Value,
}

fn validator(version: u8) -> &'static jsonschema::Validator {
    static VALIDATOR: OnceLock<jsonschema::Validator> = OnceLock::new();
    static EXECUTOR_VALIDATOR: OnceLock<jsonschema::Validator> = OnceLock::new();
    let (validator, id) = if version == EXECUTOR_VERSION {
        (
            &EXECUTOR_VALIDATOR,
            "https://saw.example/schemas/v5/message.schema.json",
        )
    } else {
        (
            &VALIDATOR,
            "https://saw.example/schemas/v4/message.schema.json",
        )
    };
    validator.get_or_init(|| {
        let schemas: Vec<Value> =
            serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/schemas.json"))).unwrap();
        let mut options = jsonschema::options().should_validate_formats(true);
        for schema in &schemas {
            options = options.with_resource(
                schema["$id"].as_str().unwrap(),
                jsonschema::Resource::from_contents(schema.clone()).unwrap(),
            );
        }
        let root = schemas.iter().find(|v| v["$id"] == id).unwrap();
        options
            .build(root)
            .expect("shared runtime schema must compile offline")
    })
}

impl Message {
    pub fn new(session: &str, kind: &str, payload: Value) -> Self {
        Self {
            schema_version: VERSION,
            id: uuid::Uuid::new_v4().to_string(),
            ts: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            session: session.into(),
            kind: kind.into(),
            payload,
        }
    }

    pub fn parse(text: &str, session: &str) -> Result<Self, &'static str> {
        Self::parse_version(text, session, VERSION, MAX_BYTES)
    }

    pub fn executor(session: &str, kind: &str, payload: Value) -> Self {
        let mut message = Self::new(session, kind, payload);
        message.schema_version = EXECUTOR_VERSION;
        message
    }

    pub fn parse_executor(text: &str, session: &str) -> Result<Self, &'static str> {
        Self::parse_version(text, session, EXECUTOR_VERSION, EXECUTOR_MAX_BYTES)
    }

    fn parse_version(
        text: &str,
        session: &str,
        version: u8,
        limit: usize,
    ) -> Result<Self, &'static str> {
        if text.len() > limit {
            return Err("message_too_large");
        }
        let strict_json::Strict(value) =
            serde_json::from_str(text).map_err(|_| "invalid_message")?;
        if !validator(version).is_valid(&value) {
            return Err("invalid_message");
        }
        let message: Self = serde_json::from_value(value).map_err(|_| "invalid_message")?;
        if message.session != session {
            return Err("invalid_message");
        }
        Ok(message)
    }

    pub fn encode(&self) -> Result<String, &'static str> {
        let text = serde_json::to_string(self).map_err(|_| "invalid_message")?;
        if self.schema_version == EXECUTOR_VERSION {
            Self::parse_executor(&text, &self.session)?;
        } else {
            Self::parse(&text, &self.session)?;
        }
        Ok(text)
    }
}

/// Tool definitions are inlined from the shared files at build time.
pub fn tool_schema(kind: &str) -> Value {
    static SCHEMAS: OnceLock<Value> = OnceLock::new();
    SCHEMAS.get_or_init(|| {
        serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/tools.json"))).unwrap()
    })[kind]
        .clone()
}

pub fn valid_tool_args(kind: &str, args: &Value) -> bool {
    static SCHEMAS: OnceLock<std::collections::HashMap<String, jsonschema::Validator>> =
        OnceLock::new();
    SCHEMAS
        .get_or_init(|| {
            let schemas: serde_json::Map<String, Value> =
                serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/tools.json")))
                    .unwrap();
            schemas
                .into_iter()
                .map(|(kind, schema)| {
                    (
                        kind,
                        jsonschema::options()
                            .should_validate_formats(true)
                            .build(&schema)
                            .unwrap(),
                    )
                })
                .collect()
        })
        .get(kind)
        .is_some_and(|schema| schema.is_valid(args))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn executor_result_round_trips_with_and_without_preview_cuts() {
        let request_id = "1db484ab-b082-4e9a-8f6a-27510f64fba1";
        let mut result = json!({
            "request_id": request_id,
            "exit_code": 0,
            "stdout": "a🙂z",
            "stderr": "err",
            "truncated": true,
            "log_path": format!("/workspace/.sa/logs/{request_id}.txt"),
            "duration_ms": 1,
        });
        for has_metadata in [false, true] {
            if has_metadata {
                result["preview_cuts"] = json!({
                    "stdout": {
                        "preview_cut": true,
                        "head_tail_join_utf8_byte_offset": 5,
                        "capture_end_clipped": false,
                    },
                    "stderr": {
                        "preview_cut": false,
                        "head_tail_join_utf8_byte_offset": null,
                        "capture_end_clipped": false,
                    },
                });
            }
            let text = Message::executor("session", "exec.result", result.clone())
                .encode()
                .unwrap();
            let received = Message::parse_executor(&text, "session").unwrap();
            assert_eq!(received.payload, result);
        }
    }

    #[test]
    fn shared_v4_examples_pass_the_rust_validator() {
        let directory =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../schemas/v4/examples");
        let mut count = 0;
        for entry in std::fs::read_dir(directory).unwrap() {
            let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
            assert!(Message::parse(&text, "session").is_ok());
            count += 1;
        }
        assert_eq!(count, 20);
    }
    #[test]
    fn schema_rejects_wrong_version_direction_payload_and_session() {
        let msg = Message::new("session", "task", json!({"content":"hello"}));
        let text = msg.encode().unwrap();
        assert!(Message::parse(&text, "other").is_err());
        for (field, value) in [
            ("schema_version", json!(1)),
            ("type", json!("event")),
            ("payload", json!({"content":"x","token":"secret"})),
        ] {
            let mut bad = serde_json::to_value(&msg).unwrap();
            bad[field] = value;
            assert!(Message::parse(&bad.to_string(), "session").is_err());
        }
    }

    #[test]
    fn rejects_duplicate_nested_keys_and_preserves_schema_conditionals() {
        let task = Message::new("session", "task", json!({"content":"hello"}))
            .encode()
            .unwrap();
        assert!(Message::parse(
            &task.replace(
                "\"content\":\"hello\"",
                "\"content\":\"hello\",\"content\":\"other\""
            ),
            "session"
        )
        .is_err());
        let bad = Message::new(
            "session",
            "model.request",
            json!({"provider":"google","model":"mock","messages":[{"role":"tool","content":"x"}]}),
        );
        assert!(bad.encode().is_err());
    }
}
