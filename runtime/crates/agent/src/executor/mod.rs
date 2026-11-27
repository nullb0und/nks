//! Execute only commands received from the authenticated supervisor.
mod command;
mod files;

use sa_channel::{Config, Credentials, Error, ExecutorChannel, HEARTBEAT, LOSS_WINDOW};
use serde_json::{json, Value};
use std::{collections::HashMap, time::Instant};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};
use uuid::Uuid;

struct Event(&'static str, Value);
const MAX_JOBS: usize = 4;

pub async fn run(config: Config, credentials: Credentials) -> Result<(), Error> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::Unavailable);
    }
    let workspace = files::Workspace::container();
    let logs = command::Logs::container(&workspace).map_err(|error| {
        eprintln!("Executor log mount unavailable: {error}");
        Error::Unavailable
    })?;
    let mut channel = ExecutorChannel::open(config, credentials)
        .await
        .inspect_err(|error| eprintln!("Executor channel unavailable: {error:?}"))?;
    let mut heartbeat = tokio::time::interval(HEARTBEAT);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let started = Instant::now();
    let mut sequence = 0_u64;
    let mut acknowledged = 0_u64;
    let mut last_ack = tokio::time::Instant::now();
    let (events, mut results) = mpsc::unbounded_channel::<Event>();
    let mut jobs = JoinSet::new();
    let mut pending: HashMap<Uuid, Option<oneshot::Sender<()>>> = HashMap::new();
    loop {
        tokio::select! {
            biased;
            event = results.recv() => {
                let Event(kind, payload) = event.ok_or(Error::Unavailable)?;
                if kind != "process.started" {
                    pending.remove(&parse_id(&payload)?);
                }
                channel.send(kind, payload).await?;
            }
            complete = jobs.join_next(), if !jobs.is_empty() => {
                if complete.is_some_and(|result| result.is_err()) { return Err(Error::Protocol); }
            }
            _ = tokio::time::sleep_until(last_ack + LOSS_WINDOW) => return Err(Error::Unavailable),
            _ = heartbeat.tick() => {
                channel.send("heartbeat", json!({
                    "component": "agent-runtime", "sequence": sequence, "uptime_ms": started.elapsed().as_millis() as u64,
                })).await?;
                sequence += 1;
            }
            message = channel.receive() => {
                let message = message?;
                let kind = message.kind.as_str();
                if kind == "session.stop" { return Ok(()); }
                if kind == "heartbeat" {
                    if acknowledged >= sequence || uint(&message.payload, "sequence")? != acknowledged ||
                        string(&message.payload, "component")? != "agent-runtime" {
                        return Err(Error::Protocol);
                    }
                    acknowledged += 1;
                    last_ack = tokio::time::Instant::now();
                    continue;
                }
                if !matches!(kind, "exec.run" | "exec.cancel" | "fs.read" | "fs.write") {
                    return Err(Error::Protocol);
                }
                let id = parse_id(&message.payload)?;
                if kind == "exec.cancel" {
                    if let Some(sender) = pending.get_mut(&id).and_then(Option::take) {
                        let _ = sender.send(());
                    }
                    continue;
                }
                if pending.contains_key(&id) { return Err(Error::Protocol); }
                if pending.len() >= MAX_JOBS {
                    channel.send("executor.error", failure(id, "busy")).await?;
                    continue;
                }
                let payload = message.payload;
                let events = events.clone();
                let workspace = workspace.clone();
                if kind == "exec.run" {
                    let command = string(&payload, "command")?.to_owned();
                    let cwd = string(&payload, "cwd")?.to_owned();
                    let timeout = uint(&payload, "timeout_s")?;
                    let logs = logs.clone();
                    let (send, receive) = oneshot::channel();
                    pending.insert(id, Some(send));
                    jobs.spawn(async move {
                        let result = async {
                            let cwd = workspace.cwd(&cwd)?;
                            let log = logs.open(id).map_err(|_| "failed")?;
                            command::execute(id, command, cwd, timeout, log, receive, &events).await
                        }.await;
                        finish(&events, id, "exec.result", result);
                    });
                } else {
                    let path = string(&payload, "path")?.to_owned();
                    pending.insert(id, None);
                    if kind == "fs.read" {
                        let offset = uint(&payload, "offset")?;
                        let limit = uint(&payload, "limit")? as usize;
                        jobs.spawn_blocking(move || {
                            let result = workspace.read(&path, offset, limit).map(|(content, next, eof)| json!({
                                "request_id": id.to_string(), "content":content, "next_offset": next, "eof": eof,
                            }));
                            finish(&events, id, "fs.read.result", result);
                        });
                    } else {
                        let content = string(&payload, "content")?.to_owned();
                        jobs.spawn_blocking(move || {
                            let result = workspace.write(&path, &content).map(|()| json!({
                                "request_id": id.to_string(), "bytes_written": content.len(),
                            }));
                            finish(&events, id, "fs.write.result", result);
                        });
                    }
                }
            }
        }
    }
}

fn uint(payload: &Value, key: &str) -> Result<u64, Error> {
    payload[key].as_u64().ok_or(Error::Protocol)
}

fn string<'a>(payload: &'a Value, key: &str) -> Result<&'a str, Error> {
    payload[key].as_str().ok_or(Error::Protocol)
}

fn parse_id(value: &Value) -> Result<Uuid, Error> {
    string(value, "request_id")?
        .parse()
        .map_err(|_| Error::Protocol)
}

fn failure(id: Uuid, code: &str) -> Value {
    json!({"request_id": id.to_string(), "code": code})
}

fn finish(
    events: &mpsc::UnboundedSender<Event>,
    id: Uuid,
    kind: &'static str,
    result: Result<Value, &'static str>,
) {
    let event = match result {
        Ok(payload) => Event(kind, payload),
        Err(code) => Event("executor.error", failure(id, code)),
    };
    let _ = events.send(event);
}
