//! Single owner of the connection, heartbeat, deadlines and correlation table.
//! Transport errors never include headers, URLs, prompts or server response bodies.
use futures_util::{SinkExt, StreamExt};
use sa_protocol::{Message, CHAT_SUBPROTOCOL, MAX_BYTES, SUBPROTOCOL};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::{mpsc, oneshot, watch, Mutex},
    time::{self, Instant},
};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{header, HeaderValue},
        protocol::{Message as Frame, WebSocketConfig},
    },
    WebSocketStream,
};
mod executor;
mod model_stream;
pub use executor::ExecutorChannel;

#[cfg(test)]
mod tests;

pub const HEARTBEAT: Duration = Duration::from_secs(2);
pub const LOSS_WINDOW: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub session: String,
    pub channel_url: String,
    #[serde(default)]
    pub socket_path: Option<String>,
}

// Secret is deliberately neither Debug nor Serialize.
#[derive(Clone)]
pub struct Credentials(Arc<str>);

impl Config {
    pub fn load(directory: &Path) -> Result<(Self, Credentials), &'static str> {
        Self::load_file(&directory.join("config.json"))
    }

    pub fn load_file(config_path: &Path) -> Result<(Self, Credentials), &'static str> {
        let directory = config_path.parent().ok_or("invalid /run/sa/config.json")?;
        let metadata = config_path
            .metadata()
            .map_err(|_| "missing /run/sa/config.json")?;
        if metadata.len() > 16384 {
            return Err("invalid /run/sa/config.json");
        }
        let config: Self = serde_json::from_slice(
            &std::fs::read(config_path).map_err(|_| "cannot read /run/sa/config.json")?,
        )
        .map_err(|_| "invalid /run/sa/config.json")?;
        config.validate()?;
        let token_path = directory.join("token");
        let metadata = token_path.metadata().map_err(|_| "missing /run/sa/token")?;
        if metadata.len() > 256 {
            return Err("invalid /run/sa/token");
        }
        let raw = std::fs::read_to_string(token_path).map_err(|_| "cannot read /run/sa/token")?;
        let token = raw.trim_end_matches(['\r', '\n']);
        if token.len() < 32
            || !token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err("invalid /run/sa/token");
        }
        Ok((config, Credentials(token.into())))
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        let url =
            url::Url::parse(&self.channel_url).map_err(|_| "invalid channel configuration")?;
        if url.scheme() != "ws"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || self.session.is_empty()
            || self.session.len() > 128
            || self.session.chars().any(char::is_whitespace)
            || url.path() != format!("/sessions/{}/ws", self.session)
            || self
                .socket_path
                .as_ref()
                .is_some_and(|path| !Path::new(path).is_absolute())
        {
            return Err("invalid channel configuration");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TurnCancelled,
    Stopped,
    Unavailable,
    Timeout,
    Protocol,
    Denied,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Connecting,
    Connected,
    Stopped,
    Failed,
}

struct Command {
    message: Message,
    expected: &'static str,
    reply: oneshot::Sender<Result<Message, Error>>,
}
struct Pending {
    expected: &'static str,
    deadline: Instant,
    reply: oneshot::Sender<Result<Message, Error>>,
    allowed: bool,
    model: model_stream::ModelStream,
}

#[derive(Clone)]
pub struct Client {
    session: Arc<str>,
    commands: mpsc::Sender<Command>,
    tasks: Arc<Mutex<mpsc::Receiver<Message>>>,
    state: watch::Receiver<State>,
    turn_cancel: watch::Receiver<Option<String>>,
}

impl Client {
    pub fn start(config: Config, credentials: Credentials) -> (Self, tokio::task::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(16);
        let (task_tx, task_rx) = mpsc::channel(1);
        let (state_tx, state_rx) = watch::channel(State::Connecting);
        let (cancel_tx, cancel_rx) = watch::channel(None);
        let client = Self {
            session: config.session.clone().into(),
            commands: tx,
            tasks: Arc::new(Mutex::new(task_rx)),
            state: state_rx,
            turn_cancel: cancel_rx,
        };
        let task = tokio::spawn(async move {
            let result = run(
                config,
                credentials,
                rx,
                task_tx,
                state_tx.clone(),
                cancel_tx,
            )
            .await;
            state_tx.send_replace(if result == Err(Error::Stopped) {
                State::Stopped
            } else {
                State::Failed
            });
        });
        (client, task)
    }

    pub async fn cancelled(&self) -> Error {
        let mut state = self.state.clone();
        loop {
            let current = *state.borrow_and_update();
            match current {
                State::Stopped => return Error::Stopped,
                State::Failed => return Error::Unavailable,
                _ => {}
            }
            if state.changed().await.is_err() {
                return Error::Unavailable;
            }
        }
    }

    async fn connected(&self) -> Result<(), Error> {
        let mut state = self.state.clone();
        loop {
            let current = *state.borrow_and_update();
            match current {
                State::Connected => return Ok(()),
                State::Stopped => return Err(Error::Stopped),
                State::Failed => return Err(Error::Unavailable),
                State::Connecting => {}
            }
            state.changed().await.map_err(|_| Error::Unavailable)?;
        }
    }

    pub async fn next_task(&self) -> Result<Message, Error> {
        tokio::select! { biased;
            error = self.cancelled() => Err(error),
            message = async { self.tasks.lock().await.recv().await } => message.ok_or(Error::Unavailable),
        }
    }

    pub async fn turn_cancelled(&self, id: &str) -> Error {
        let mut cancel = self.turn_cancel.clone();
        tokio::select! { biased;
            result = cancel.wait_for(|value| value.as_deref() == Some(id)) => {
                if result.is_ok() { Error::TurnCancelled } else { Error::Unavailable }
            }
            error = self.cancelled() => error,
        }
    }

    pub async fn turn_event(&self, kind: &str, payload: Value) -> Result<(), Error> {
        if !matches!(kind, "turn.finished" | "turn.tool") {
            return Err(Error::Protocol);
        }
        self.exchange(kind, payload, "").await.map(|_| ())
    }

    pub async fn request(
        &self,
        kind: &str,
        payload: Value,
        expected: &'static str,
    ) -> Result<Message, Error> {
        if !matches!(
            kind,
            "model.request"
                | "exec.request"
                | "file.request"
                | "file.list"
                | "file.submit"
                | "file.delete"
                | "host.request"
                | "net.connect"
        ) || !matches!(expected, "verdict" | "model.response" | "tool.response")
            || (expected == "model.response" && kind != "model.request")
            || (expected == "tool.response"
                && !matches!(
                    kind,
                    "file.request" | "file.list" | "file.submit" | "file.delete" | "host.request"
                ))
        {
            return Err(Error::Protocol);
        }
        self.exchange(kind, payload, expected).await
    }

    async fn exchange(
        &self,
        kind: &str,
        payload: Value,
        expected: &'static str,
    ) -> Result<Message, Error> {
        let message = Message::new(&self.session, kind, payload);
        message.encode().map_err(|_| Error::Protocol)?;
        self.connected().await?;
        let (tx, rx) = oneshot::channel();
        let command = Command {
            message,
            expected,
            reply: tx,
        };
        self.commands
            .send(command)
            .await
            .map_err(|_| Error::Unavailable)?;
        tokio::select! { biased;
            error = self.cancelled() => Err(error),
            result = rx => result.map_err(|_| Error::Unavailable)?,
        }
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type Socket = WebSocketStream<Box<dyn Stream>>;

async fn connect(config: &Config, credentials: &Credentials) -> Result<(Socket, bool), Error> {
    let (socket, selected) = connect_protocol(
        config,
        credentials,
        "sa.runtime.v4.chat, sa.runtime.v4",
        MAX_BYTES,
    )
    .await?;
    match selected.as_str() {
        CHAT_SUBPROTOCOL => Ok((socket, true)),
        SUBPROTOCOL => Ok((socket, false)),
        _ => Err(Error::Protocol),
    }
}

async fn connect_protocol(
    config: &Config,
    credentials: &Credentials,
    offered: &'static str,
    max_bytes: usize,
) -> Result<(Socket, String), Error> {
    let mut request = config
        .channel_url
        .as_str()
        .into_client_request()
        .map_err(|_| Error::Protocol)?;
    let auth =
        HeaderValue::from_str(&format!("Bearer {}", credentials.0)).map_err(|_| Error::Protocol)?;
    request.headers_mut().insert(header::AUTHORIZATION, auth);
    request.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(offered),
    );
    let stream: Box<dyn Stream> = if let Some(path) = &config.socket_path {
        #[cfg(unix)]
        {
            Box::new(
                tokio::net::UnixStream::connect(path)
                    .await
                    .map_err(|_| Error::Unavailable)?,
            )
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            return Err(Error::Protocol);
        }
    } else {
        let url = url::Url::parse(&config.channel_url).map_err(|_| Error::Protocol)?;
        Box::new(
            TcpStream::connect((
                url.host_str().ok_or(Error::Protocol)?,
                url.port_or_known_default().ok_or(Error::Protocol)?,
            ))
            .await
            .map_err(|_| Error::Unavailable)?,
        )
    };
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(max_bytes))
        .max_frame_size(Some(max_bytes));
    let (socket, response) = client_async_with_config(request, stream, Some(ws_config))
        .await
        .map_err(|error| match error {
            tokio_tungstenite::tungstenite::Error::Http(response)
                if response.status().is_client_error() =>
            {
                Error::Denied
            }
            _ => Error::Unavailable,
        })?;
    let selected = response
        .headers()
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .ok_or(Error::Protocol)?;
    Ok((socket, selected.to_owned()))
}

async fn send(socket: &mut Socket, message: &Message, deadline: Instant) -> Result<(), Error> {
    let text = message.encode().map_err(|_| Error::Protocol)?;
    time::timeout_at(
        deadline.min(Instant::now() + Duration::from_secs(1)),
        socket.send(Frame::Text(text.into())),
    )
    .await
    .map_err(|_| Error::Unavailable)?
    .map_err(|_| Error::Unavailable)
}

async fn run(
    config: Config,
    credentials: Credentials,
    mut commands: mpsc::Receiver<Command>,
    tasks: mpsc::Sender<Message>,
    state: watch::Sender<State>,
    cancel: watch::Sender<Option<String>>,
) -> Result<(), Error> {
    let began = Instant::now();
    let mut last_live = began;
    let mut sequence: u64 = 0;
    let mut pending: HashMap<String, Pending> = HashMap::new();
    loop {
        state.send_replace(State::Connecting);
        let deadline = last_live + LOSS_WINDOW;
        if Instant::now() >= deadline {
            return Err(Error::Unavailable);
        }
        let attempt = time::timeout_at(
            deadline.min(Instant::now() + Duration::from_secs(1)),
            connect(&config, &credentials),
        )
        .await;
        let (mut socket, chat) = match attempt {
            Ok(Ok(socket)) => socket,
            Ok(Err(Error::Denied | Error::Protocol)) => return Err(Error::Denied),
            _ => {
                time::sleep_until(deadline.min(Instant::now() + Duration::from_millis(200))).await;
                continue;
            }
        };
        // A successful upgrade alone never resets last_live. Only validated
        // traffic/heartbeat acks do, so repeated silent handshakes cannot extend life.
        state.send_replace(State::Connected);
        let mut turn = None::<String>;
        let mut cancelling = false;
        let mut heartbeat = time::interval(HEARTBEAT);
        heartbeat.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut tick = time::interval(Duration::from_millis(25));
        loop {
            tokio::select! { biased;
                _ = time::sleep_until(last_live + LOSS_WINDOW) => return Err(Error::Unavailable),
                frame = socket.next() => {
                    let message = match frame {
                        Some(Ok(Frame::Text(text))) => Message::parse(&text, &config.session).map_err(|_| Error::Protocol)?,
                        Some(Ok(Frame::Close(Some(close)))) if close.code == tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal => return Err(Error::Stopped),
                        Some(Ok(Frame::Close(Some(close)))) if close.code == tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Policy => return Err(Error::Denied),
                        Some(Ok(Frame::Close(_))) => break,
                        Some(Ok(Frame::Ping(_))) | Some(Ok(Frame::Pong(_))) => continue,
                        Some(Ok(_)) => return Err(Error::Protocol),
                        _ => break,
                    };
                    last_live = Instant::now();
                    match message.kind.as_str() {
                        "session.stop" => return Err(Error::Stopped),
                        "task" => { tasks.try_send(message).map_err(|_| Error::Protocol)?; },
                        "user.message" if chat && turn.is_none() => {
                            turn = Some(message.id.clone());
                            cancel.send_replace(None);
                            cancelling = false;
                            tasks.try_send(message).map_err(|_| Error::Protocol)?;
                        },
                        "turn.cancel" if chat => {
                            if turn.as_deref() == message.payload["id"].as_str() && turn.is_some() {
                                cancelling = true;
                                cancel.send_replace(turn.clone());
                                pending.clear();
                            }
                        },
                        "heartbeat" => {},
                        "model.event" | "model.error" => {
                            let id = message.payload["id"].as_str().ok_or(Error::Protocol)?.to_owned();
                            let Some(waiter) = pending.get_mut(&id) else { continue; };
                            if waiter.expected != "model.response" { return Err(Error::Protocol); }
                            let result = if message.kind == "model.error" { Err(Error::Unavailable) }
                                else { waiter.model.accept(&message.payload["event"], &id) };
                            match result {
                                Ok(None) => {},
                                result => {
                                    let waiter = pending.remove(&id).ok_or(Error::Protocol)?;
                                    let _ = waiter.reply.send(result.and_then(|payload| payload.ok_or(Error::Protocol)).map(|payload| Message::new(&config.session, "model.response", payload)));
                                }
                            }
                        },
                        "verdict" | "model.response" | "tool.response" => {
                            let id = message.payload["id"].as_str().ok_or(Error::Protocol)?;
                            if let Some(waiter) = pending.get_mut(id) {
                                if waiter.deadline <= Instant::now() {
                                    if let Some(waiter) = pending.remove(id) { let _ = waiter.reply.send(Err(Error::Timeout)); }
                                    continue;
                                }
                                if waiter.expected == "tool.response" && message.kind == "verdict" && message.payload["allow"] == true {
                                    if waiter.allowed { return Err(Error::Protocol); }
                                    waiter.allowed = true;
                                    continue;
                                }
                            }
                            if let Some(waiter) = pending.remove(id) {
                                if waiter.expected == "tool.response" && message.kind == "tool.response" && !waiter.allowed {
                                    let _ = waiter.reply.send(Err(Error::Protocol));
                                    return Err(Error::Protocol);
                                }
                                let response = if message.kind == waiter.expected { Ok(message) }
                                    else if message.kind == "verdict" && message.payload["allow"] == false { Err(Error::Denied) }
                                    else { Err(Error::Protocol) };
                                let _ = waiter.reply.send(response);
                            }
                        },
                        _ => return Err(Error::Protocol),
                    }
                },
                _ = heartbeat.tick() => {
                    let message = Message::new(&config.session, "heartbeat", json!({"component":"agent-runtime","sequence":sequence,"uptime_ms":began.elapsed().as_millis() as u64}));
                    sequence += 1;
                    if send(&mut socket, &message, last_live + LOSS_WINDOW).await.is_err() { break; }
                },
                command = commands.recv() => {
                    let Some(command) = command else { return Err(Error::Stopped); };
                    if command.reply.is_closed() { continue; }
                    if command.expected.is_empty() {
                        if !chat || turn.is_none() || turn.as_deref() != command.message.payload["id"].as_str() {
                            let _ = command.reply.send(Err(Error::Protocol));
                            continue;
                        }
                        if command.message.kind == "turn.finished" {
                            turn = None;
                            cancelling = false;
                            pending.clear();
                            send(&mut socket, &command.message, last_live + LOSS_WINDOW).await?;
                        } else if !cancelling {
                            send(&mut socket, &command.message, last_live + LOSS_WINDOW).await?;
                        }
                        let _ = command.reply.send(Ok(command.message));
                        continue;
                    }
                    if cancelling {
                        let _ = command.reply.send(Err(Error::TurnCancelled));
                        continue;
                    }
                    if pending.len() >= 16 { let _ = command.reply.send(Err(Error::Protocol)); continue; }
                    let id = command.message.id.clone();
                    let timeout = if command.expected == "model.response" { Duration::from_secs(305) } else { REQUEST_TIMEOUT };
                    pending.insert(id, Pending { expected: command.expected, deadline: Instant::now() + timeout, reply: command.reply, allowed: false, model: model_stream::ModelStream::default() });
                    // Never replay a request after an uncertain send/disconnect.
                    if send(&mut socket, &command.message, last_live + LOSS_WINDOW).await.is_err() { break; }
                },
                _ = tick.tick() => {
                    let expired: Vec<_> = pending.iter().filter(|(_, p)| p.deadline <= Instant::now()).map(|(id, _)| id.clone()).collect();
                    for id in expired { if let Some(waiter) = pending.remove(&id) { let _ = waiter.reply.send(Err(Error::Timeout)); } }
                },
            }
        }
        if turn.is_some() {
            return Err(Error::Unavailable);
        }
    }
}
