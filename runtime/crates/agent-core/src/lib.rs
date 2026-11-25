//! Model/tool loop independent of network ownership; no prompt or output logging.
use async_trait::async_trait;
use sa_channel::{Client, Error};
use sa_protocol::{
    model_request::ModelRequest, model_response::ModelResponse, task::Task, Message,
};
use sa_tools::{Registry, ToolError};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};

pub const MAX_TURNS: usize = 50;
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    FinalAnswer,
    Stopped,
    TurnLimit,
}

#[async_trait]
pub trait Channel: Send + Sync {
    async fn task(&self) -> Result<Task, Error>;
    async fn model(&self, request: ModelRequest) -> Result<ModelResponse, Error>;
    async fn cancelled(&self) -> Error;
}

#[async_trait]
impl Channel for Client {
    async fn task(&self) -> Result<Task, Error> {
        serde_json::from_value(self.next_task().await?.payload).map_err(|_| Error::Protocol)
    }
    async fn model(&self, request: ModelRequest) -> Result<ModelResponse, Error> {
        let reply = self
            .request(
                "model.request",
                serde_json::to_value(request).map_err(|_| Error::Protocol)?,
                "model.response",
            )
            .await?;
        serde_json::from_value(reply.payload).map_err(|_| Error::Protocol)
    }
    async fn cancelled(&self) -> Error {
        Client::cancelled(self).await
    }
}

pub async fn run<C: Channel>(channel: &C, tools: &Registry) -> Result<Outcome, Error> {
    let task = tokio::select! { biased;
        error = channel.cancelled() => return stopped(error),
        task = channel.task() => match task { Ok(task) => task, Err(error) => return stopped(error) },
    };
    let mut messages = Vec::new();
    run_turn(channel, tools, task, &mut messages, None).await
}

pub async fn run_session(channel: &Client, tools: &Registry) -> Result<Outcome, Error> {
    let mut history: VecDeque<Vec<Value>> = VecDeque::new();
    loop {
        let Message {
            kind, id, payload, ..
        } = match channel.next_task().await {
            Ok(message) => message,
            Err(error) => return stopped(error),
        };
        let task: Task = serde_json::from_value(payload).map_err(|_| Error::Protocol)?;
        if kind == "task" {
            return run_turn(channel, tools, task, &mut Vec::new(), None).await;
        }
        let mut messages: Vec<_> = history.iter().flatten().cloned().collect();
        let previous = messages.len();
        let result = run_turn(channel, tools, task, &mut messages, Some((channel, &id))).await;
        let status = match result {
            Ok(Outcome::FinalAnswer) => {
                history.push_back(messages.split_off(previous));
                while history.len() > 1
                    && (history.iter().map(Vec::len).sum::<usize>() > 300
                        || serde_json::to_vec(&history)
                            .map_err(|_| Error::Protocol)?
                            .len()
                            > 256 * 1024)
                {
                    history.pop_front();
                }
                // An unusually large turn may be shown in the transcript without
                // carrying the entire tool output into the next model request.
                if serde_json::to_vec(&history)
                    .map_err(|_| Error::Protocol)?
                    .len()
                    > 256 * 1024
                {
                    history.clear();
                }
                "completed"
            }
            Ok(Outcome::Stopped) => return Ok(Outcome::Stopped),
            Ok(Outcome::TurnLimit) => "turn_limit",
            Err(Error::TurnCancelled) => "cancelled",
            Err(_) => "failed",
        };
        if let Err(error) = channel
            .turn_event("turn.finished", json!({"id":id,"status":status}))
            .await
        {
            return stopped(error);
        }
    }
}

async fn run_turn<C: Channel>(
    channel: &C,
    tools: &Registry,
    task: Task,
    messages: &mut Vec<Value>,
    interactive: Option<(&Client, &str)>,
) -> Result<Outcome, Error> {
    messages.push(json!({"role":"user","content":task.content}));
    let cancelled = || async {
        if let Some((client, id)) = interactive {
            client.turn_cancelled(id).await
        } else {
            channel.cancelled().await
        }
    };
    let task = serde_json::to_value(task).map_err(|_| Error::Protocol)?;
    let provider = task["provider"].as_str().unwrap_or("anthropic");
    let model = task["model"].as_str().unwrap_or("claude-default");
    let mut seen_calls: HashSet<String> = messages
        .iter()
        .filter_map(|message| message["tool_call_id"].as_str().map(str::to_owned))
        .collect();
    for _ in 0..MAX_TURNS {
        let request: ModelRequest = serde_json::from_value(json!({"provider":provider,"model":model,"messages":messages,"parameters":{"tools":tools.definitions()},"stream":true})).map_err(|_| Error::Protocol)?;
        let response = tokio::select! { biased;
            error = cancelled() => return stopped(error),
            result = channel.model(request) => match result { Ok(response) => response, Err(error) => return stopped(error) },
        };
        // Work with the portable representation; the typed request/response
        // above are generated from the authoritative schema during the build.
        let response = serde_json::to_value(response).map_err(|_| Error::Protocol)?;
        let calls = response["tool_calls"].as_array().ok_or(Error::Protocol)?;
        if calls.is_empty() {
            if response["content"]
                .as_str()
                .is_some_and(|text| !text.is_empty())
            {
                messages.push(json!({"role":"assistant","content":response["content"]}));
            }
            return Ok(Outcome::FinalAnswer);
        }
        messages.push(json!({"role":"assistant","content":response["content"],"tool_calls":calls}));
        for call in calls {
            let id = call["id"].as_str().ok_or(Error::Protocol)?;
            if !seen_calls.insert(id.to_owned()) {
                return Err(Error::Protocol);
            }
            let name = call["name"].as_str().ok_or(Error::Protocol)?;
            let result = tokio::select! { biased;
                error = cancelled() => return stopped(error),
                result = tools.call(name, call["arguments"].clone()) => result,
            };
            if let Some((client, turn_id)) = interactive {
                let status = if result.is_ok() { "allowed" } else { "denied" };
                client
                    .turn_event(
                        "turn.tool",
                        json!({"id":turn_id,"call_id":id,"status":status}),
                    )
                    .await?;
            }
            let result = result.unwrap_or_else(|error| {
                let code = match error {
                    ToolError::WorkspaceCwdOutside => "cwd_outside_workspace",
                    ToolError::WorkspaceCwdUnavailable => "cwd_unavailable",
                    _ => "tool_refused",
                };
                json!({"error": code})
            });
            messages.push(json!({"role":"tool","tool_call_id":id,"content":result.to_string()}));
        }
        if messages.len() > 480
            || serde_json::to_vec(&messages)
                .map_err(|_| Error::Protocol)?
                .len()
                > 768 * 1024
        {
            return Err(Error::Protocol);
        }
    }
    Ok(Outcome::TurnLimit)
}

fn stopped(error: Error) -> Result<Outcome, Error> {
    if error == Error::Stopped {
        Ok(Outcome::Stopped)
    } else {
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Mock {
        replies: Mutex<Vec<Value>>,
        requests: Mutex<Vec<Value>>,
    }
    #[async_trait]
    impl Channel for Mock {
        async fn task(&self) -> Result<Task, Error> {
            Ok(serde_json::from_value(json!({"content":"private prompt"})).unwrap())
        }
        async fn model(&self, request: ModelRequest) -> Result<ModelResponse, Error> {
            self.requests
                .lock()
                .unwrap()
                .push(serde_json::to_value(request).unwrap());
            let reply = self.replies.lock().unwrap().remove(0);
            serde_json::from_value(reply).map_err(|_| Error::Protocol)
        }
        async fn cancelled(&self) -> Error {
            std::future::pending().await
        }
    }
    fn reply(calls: Value) -> Value {
        json!({"id":"request","content":"","tool_calls":calls})
    }
    fn call(id: &str, name: &str) -> Value {
        json!({"id":id,"name":name,"arguments":{"text":"hello"}})
    }
    #[tokio::test]
    async fn tool_round_trip_preserves_correlation_and_final_stops() {
        let channel = Mock {
            replies: Mutex::new(vec![reply(json!([call("one", "echo")])), reply(json!([]))]),
            requests: Mutex::new(vec![]),
        };
        assert_eq!(
            run(&channel, &Registry::default()).await,
            Ok(Outcome::FinalAnswer)
        );
        let sent = channel.requests.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1]["messages"][2]["tool_call_id"], "one");
        assert_eq!(sent[1]["messages"][2]["content"], "{\"text\":\"hello\"}");
    }
    #[tokio::test]
    async fn unknown_tool_is_refused_without_execution() {
        let channel = Mock {
            replies: Mutex::new(vec![reply(json!([call("one", "shell")])), reply(json!([]))]),
            requests: Mutex::new(vec![]),
        };
        assert_eq!(
            run(&channel, &Registry::default()).await,
            Ok(Outcome::FinalAnswer)
        );
        assert!(
            channel.requests.lock().unwrap()[1]["messages"][2]["content"]
                .as_str()
                .unwrap()
                .contains("tool_refused")
        );
    }
    #[tokio::test]
    async fn fifty_turns_is_a_hard_limit() {
        let channel = Mock {
            replies: Mutex::new(
                (0..50)
                    .map(|i| reply(json!([call(&format!("call-{i}"), "echo")])))
                    .collect(),
            ),
            requests: Mutex::new(vec![]),
        };
        assert_eq!(
            run(&channel, &Registry::default()).await,
            Ok(Outcome::TurnLimit)
        );
        assert_eq!(channel.requests.lock().unwrap().len(), 50);
    }
    #[tokio::test]
    async fn repeated_tool_ids_are_rejected() {
        let channel = Mock {
            replies: Mutex::new(vec![reply(json!([
                call("one", "echo"),
                call("one", "echo")
            ]))]),
            requests: Mutex::new(vec![]),
        };
        assert_eq!(
            run(&channel, &Registry::default()).await,
            Err(Error::Protocol)
        );
    }
    struct Stop;
    #[async_trait]
    impl Channel for Stop {
        async fn task(&self) -> Result<Task, Error> {
            std::future::pending().await
        }
        async fn model(&self, _: ModelRequest) -> Result<ModelResponse, Error> {
            std::future::pending().await
        }
        async fn cancelled(&self) -> Error {
            Error::Stopped
        }
    }
    #[tokio::test]
    async fn stop_interrupts_waiting_for_a_task() {
        assert_eq!(run(&Stop, &Registry::default()).await, Ok(Outcome::Stopped));
    }

    struct StopDuringModel;
    #[async_trait]
    impl Channel for StopDuringModel {
        async fn task(&self) -> Result<Task, Error> {
            Ok(serde_json::from_value(json!({"content":"task"})).unwrap())
        }
        async fn model(&self, _: ModelRequest) -> Result<ModelResponse, Error> {
            std::future::pending().await
        }
        async fn cancelled(&self) -> Error {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            Error::Stopped
        }
    }
    #[tokio::test]
    async fn stop_cancels_an_inflight_model_call() {
        assert_eq!(
            run(&StopDuringModel, &Registry::default()).await,
            Ok(Outcome::Stopped)
        );
    }
}
