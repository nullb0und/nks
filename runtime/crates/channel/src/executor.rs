//! Executor protocol over the existing authenticated session transport.
use super::*;
use sa_protocol::{EXECUTOR_MAX_BYTES, EXECUTOR_SUBPROTOCOL};

pub struct ExecutorChannel {
    socket: Socket,
    session: String,
}

impl ExecutorChannel {
    pub async fn open(config: Config, credentials: Credentials) -> Result<Self, Error> {
        let deadline = Instant::now() + LOSS_WINDOW;
        loop {
            match time::timeout_at(
                deadline,
                connect_protocol(
                    &config,
                    &credentials,
                    EXECUTOR_SUBPROTOCOL,
                    EXECUTOR_MAX_BYTES,
                ),
            )
            .await
            {
                Ok(Ok((socket, selected))) if selected == EXECUTOR_SUBPROTOCOL => {
                    return Ok(Self {
                        socket,
                        session: config.session,
                    });
                }
                Ok(Err(Error::Unavailable)) if Instant::now() < deadline => {
                    time::sleep(Duration::from_millis(100)).await;
                }
                Ok(Err(error)) => return Err(error),
                Ok(Ok(_)) => return Err(Error::Protocol),
                Err(_) => return Err(Error::Unavailable),
            }
        }
    }

    pub async fn receive(&mut self) -> Result<Message, Error> {
        loop {
            match self.socket.next().await {
                Some(Ok(Frame::Text(text))) => {
                    return Message::parse_executor(&text, &self.session)
                        .map_err(|_| Error::Protocol);
                }
                Some(Ok(Frame::Ping(_))) | Some(Ok(Frame::Pong(_))) => {
                    time::timeout(Duration::from_secs(1), self.socket.flush())
                        .await
                        .map_err(|_| Error::Unavailable)?
                        .map_err(|_| Error::Unavailable)?;
                }
                Some(Ok(Frame::Close(_))) | Some(Err(_)) | None => return Err(Error::Unavailable),
                _ => return Err(Error::Protocol),
            }
        }
    }

    pub async fn send(&mut self, kind: &str, payload: Value) -> Result<(), Error> {
        let message = Message::executor(&self.session, kind, payload);
        send(
            &mut self.socket,
            &message,
            Instant::now() + Duration::from_secs(1),
        )
        .await
    }
}
