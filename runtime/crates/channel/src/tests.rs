use super::*;
use tokio::net::TcpListener;
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::handshake::server::{Request, Response},
};

async fn setup() -> (TcpListener, Config, Credentials) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = Config {
        session: "session".into(),
        channel_url: format!(
            "ws://{}/sessions/session/ws",
            listener.local_addr().unwrap()
        ),
        socket_path: None,
    };
    (listener, config, Credentials("a".repeat(43).into()))
}

// Tungstenite fixes the callback error type to a complete HTTP response.
#[allow(clippy::result_large_err)]
async fn accept(listener: &TcpListener) -> WebSocketStream<TcpStream> {
    let (stream, _) = listener.accept().await.unwrap();
    accept_hdr_async(stream, |request: &Request, mut response: Response| {
        assert_eq!(
            request.headers()[header::AUTHORIZATION],
            format!("Bearer {}", "a".repeat(43))
        );
        assert_eq!(
            request.headers()[header::SEC_WEBSOCKET_PROTOCOL],
            "sa.runtime.v4.chat, sa.runtime.v4"
        );
        assert!(request.uri().query().is_none());
        response.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(SUBPROTOCOL),
        );
        Ok(response)
    })
    .await
    .unwrap()
}

async fn next(socket: &mut WebSocketStream<TcpStream>) -> Message {
    let Frame::Text(text) = socket.next().await.unwrap().unwrap() else {
        panic!("expected text");
    };
    Message::parse(&text, "session").unwrap()
}
async fn respond(socket: &mut WebSocketStream<TcpStream>, kind: &str, payload: Value) {
    socket
        .send(Frame::Text(
            Message::new("session", kind, payload)
                .encode()
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
}

#[tokio::test]
async fn broker_transactions_require_allow_before_a_correlated_result() {
    for mode in ["allow", "deny", "unapproved", "stop"] {
        let (listener, config, credentials) = setup().await;
        let (client, actor) = Client::start(config, credentials);
        let server = tokio::spawn(async move {
            let mut socket = accept(&listener).await;
            loop {
                let request = next(&mut socket).await;
                if request.kind == "heartbeat" {
                    respond(&mut socket, "heartbeat", request.payload).await;
                    continue;
                }
                assert_eq!(request.kind, "file.request");
                if mode == "stop" {
                    respond(&mut socket, "session.stop", json!({})).await;
                } else {
                    if mode != "unapproved" {
                        respond(
                            &mut socket,
                            "verdict",
                            json!({"id":request.id,"allow":mode == "allow"}),
                        )
                        .await;
                    }
                    if mode != "deny" {
                        respond(
                            &mut socket,
                            "tool.response",
                            json!({"id":request.id,"result":{"content":"broker data"}}),
                        )
                        .await;
                    }
                }
                // Keep the socket alive until the caller has consumed the reply.
                std::future::pending::<()>().await;
            }
        });
        let result = client
            .request(
                "file.request",
                json!({"path":"/host/data"}),
                "tool.response",
            )
            .await;
        match mode {
            "allow" => assert_eq!(result.unwrap().payload["result"]["content"], "broker data"),
            "deny" => assert!(matches!(result, Err(Error::Denied))),
            // The connection failure may win the cancellation select before
            // the per-request error; neither path can return the result.
            "unapproved" => assert!(matches!(result, Err(Error::Protocol | Error::Unavailable))),
            "stop" => assert!(matches!(result, Err(Error::Stopped))),
            _ => unreachable!(),
        }
        actor.abort();
        server.abort();
        let _ = actor.await;
        let _ = server.await;
    }
}

#[tokio::test]
async fn broker_allow_is_not_a_success_without_the_result() {
    let (listener, config, credentials) = setup().await;
    let (client, actor) = Client::start(config, credentials);
    let server = tokio::spawn(async move {
        let mut socket = accept(&listener).await;
        while let Some(Ok(Frame::Text(text))) = socket.next().await {
            let request = Message::parse(&text, "session").unwrap();
            if request.kind == "heartbeat" {
                respond(&mut socket, "heartbeat", request.payload).await;
            } else {
                respond(
                    &mut socket,
                    "verdict",
                    json!({"id":request.id,"allow":true}),
                )
                .await;
            }
        }
    });
    assert!(matches!(
        client
            .request(
                "host.request",
                json!({"command":"git status","cwd":"/host"}),
                "tool.response"
            )
            .await,
        Err(Error::Timeout)
    ));
    actor.abort();
    server.abort();
    let _ = actor.await;
    let _ = server.await;
}

#[tokio::test]
async fn invalid_outbound_tools_are_rejected_before_the_queue() {
    let (listener, config, credentials) = setup().await;
    let (client, actor) = Client::start(config, credentials);
    assert!(matches!(
        client
            .request("file.submit", json!({"path":"/x"}), "tool.response")
            .await,
        Err(Error::Protocol)
    ));
    assert!(matches!(
        client
            .request(
                "exec.request",
                json!({"command":"pwd","cwd":"/workspace"}),
                "model.response"
            )
            .await,
        Err(Error::Protocol)
    ));
    actor.abort();
    drop(listener);
    let _ = actor.await;
}

#[tokio::test]
async fn upgrade_header_heartbeats_and_correlated_requests() {
    let (listener, config, credentials) = setup().await;
    let (client, actor) = Client::start(config, credentials);
    let (done, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut socket = accept(&listener).await;
        let mut requests = Vec::new();
        let mut sequence = 0;
        while requests.len() < 2 {
            let message = next(&mut socket).await;
            if message.kind == "heartbeat" {
                assert_eq!(message.payload["sequence"], sequence);
                sequence += 1;
                respond(&mut socket, "heartbeat", message.payload).await;
            } else {
                requests.push(message);
            }
        }
        // Reverse replies: each caller must receive its own correlated reply.
        for request in requests.into_iter().rev() {
            respond(
                &mut socket,
                "verdict",
                json!({"id":request.id,"allow":true}),
            )
            .await;
        }
        let heartbeat = next(&mut socket).await;
        assert_eq!(heartbeat.kind, "heartbeat");
        assert_eq!(heartbeat.payload["sequence"], sequence);
        let _ = wait.await;
        respond(&mut socket, "session.stop", json!({})).await;
    });
    let payload = json!({"provider":"google","model":"mock","messages":[{"role":"user","content":"private"}]});
    let (one, two) = tokio::join!(
        client.request("model.request", payload.clone(), "verdict"),
        client.request("model.request", payload, "verdict")
    );
    assert!(one.unwrap().payload["allow"].as_bool().unwrap());
    assert!(two.unwrap().payload["allow"].as_bool().unwrap());
    done.send(()).unwrap();
    assert_eq!(client.cancelled().await, Error::Stopped);
    server.await.unwrap();
    actor.await.unwrap();
}

#[tokio::test]
async fn silent_connection_fails_closed_without_reconnecting_forever() {
    let (listener, config, credentials) = setup().await;
    let began = Instant::now();
    let (client, actor) = Client::start(config, credentials);
    let mut socket = accept(&listener).await;
    let mut sequence = 0;
    // Keep reading but never acknowledge: TCP writes succeeding must not keep it alive.
    loop {
        tokio::select! {
            error = client.cancelled() => { assert_eq!(error, Error::Unavailable); break; },
            message = socket.next() => {
                let Some(Ok(Frame::Text(text))) = message else { break; };
                let message = Message::parse(&text, "session").unwrap();
                assert_eq!(message.payload["sequence"], sequence); sequence += 1;
            }
        }
    }
    assert_eq!(client.cancelled().await, Error::Unavailable);
    assert!(began.elapsed() >= Duration::from_secs(9));
    assert!(began.elapsed() < Duration::from_millis(10500));
    actor.await.unwrap();
}

#[tokio::test]
async fn abrupt_loss_reconnects_inside_original_window() {
    let (listener, config, credentials) = setup().await;
    let (client, actor) = Client::start(config, credentials);
    let mut first = accept(&listener).await;
    let heartbeat = next(&mut first).await;
    respond(&mut first, "heartbeat", heartbeat.payload).await;
    drop(first); // abrupt EOF, not an intentional session close
    let mut second = time::timeout(Duration::from_secs(2), accept(&listener))
        .await
        .unwrap();
    let heartbeat = next(&mut second).await;
    assert_eq!(heartbeat.payload["sequence"], 1);
    respond(&mut second, "heartbeat", heartbeat.payload).await;
    respond(&mut second, "task", json!({"content":"resumed"})).await;
    assert_eq!(
        client.next_task().await.unwrap().payload["content"],
        "resumed"
    );
    respond(&mut second, "session.stop", json!({})).await;
    assert_eq!(client.cancelled().await, Error::Stopped);
    actor.await.unwrap();
}

#[tokio::test]
async fn request_timeout_does_not_accept_an_unrelated_verdict() {
    let (listener, config, credentials) = setup().await;
    let (client, actor) = Client::start(config, credentials);
    let server = tokio::spawn(async move {
        let mut socket = accept(&listener).await;
        while let Some(Ok(Frame::Text(text))) = socket.next().await {
            let message = Message::parse(&text, "session").unwrap();
            if message.kind == "heartbeat" {
                respond(&mut socket, "heartbeat", message.payload).await;
            } else {
                respond(
                    &mut socket,
                    "verdict",
                    json!({"id":"unrelated","allow":true}),
                )
                .await;
            }
        }
    });
    let result = client.request("model.request", json!({"provider":"google","model":"mock","messages":[{"role":"user","content":"hello"}]}), "verdict").await;
    assert!(matches!(result, Err(Error::Timeout)));
    actor.abort();
    server.abort();
}

#[tokio::test]
async fn wrong_session_and_server_request_fail_closed() {
    for kind in ["wrong-session", "model.request"] {
        let (listener, config, credentials) = setup().await;
        let (client, actor) = Client::start(config, credentials);
        let mut socket = accept(&listener).await;
        if kind == "wrong-session" {
            let message = Message::new("other", "task", json!({"content":"x"}));
            socket
                .send(Frame::Text(message.encode().unwrap().into()))
                .await
                .unwrap();
        } else {
            respond(&mut socket, kind, json!({"provider":"google","model":"mock","messages":[{"role":"user","content":"x"}]})).await;
        }
        assert_eq!(client.cancelled().await, Error::Unavailable);
        actor.await.unwrap();
    }
}

#[test]
fn config_and_token_errors_do_not_disclose_input() {
    let dir = std::env::temp_dir().join(format!("sa12-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    assert!(matches!(
        Config::load(&dir),
        Err("missing /run/sa/config.json")
    ));
    std::fs::write(
        dir.join("config.json"),
        r#"{"session":"session","channel_url":"ws://localhost:123/sessions/session/ws"}"#,
    )
    .unwrap();
    assert!(matches!(Config::load(&dir), Err("missing /run/sa/token")));
    std::fs::write(dir.join("token"), "bad token private").unwrap();
    assert!(matches!(Config::load(&dir), Err("invalid /run/sa/token")));
    std::fs::write(dir.join("token"), "a".repeat(43)).unwrap();
    assert!(Config::load(&dir).is_ok());
    for url in [
        "ws://localhost:123/sessions/session/ws?token=private",
        "ws://private@localhost/sessions/session/ws",
        "https://localhost/sessions/session/ws",
    ] {
        let config = Config {
            session: "session".into(),
            channel_url: url.into(),
            socket_path: None,
        };
        assert!(config.validate().is_err());
    }
    std::fs::remove_file(dir.join("config.json")).unwrap();
    std::fs::remove_file(dir.join("token")).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::result_large_err)]
async fn unix_socket_channel_needs_no_tcp_or_guest_network() {
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("sa-channel-{suffix}.sock"));
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let config = Config {
        session: "session".into(),
        channel_url: "ws://host.docker.internal:1234/sessions/session/ws".into(),
        socket_path: Some(path.to_string_lossy().into_owned()),
    };
    let (client, actor) = Client::start(config, Credentials("a".repeat(43).into()));
    let (stream, _) = listener.accept().await.unwrap();
    let mut socket = accept_hdr_async(stream, |_: &Request, mut response: Response| {
        response.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(SUBPROTOCOL),
        );
        Ok(response)
    })
    .await
    .unwrap();
    let Frame::Text(text) = socket.next().await.unwrap().unwrap() else {
        panic!("expected heartbeat");
    };
    assert_eq!(Message::parse(&text, "session").unwrap().kind, "heartbeat");
    for (kind, payload) in [
        ("task", json!({"content":"unix"})),
        ("session.stop", json!({})),
    ] {
        socket
            .send(Frame::Text(
                Message::new("session", kind, payload)
                    .encode()
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
        if kind == "task" {
            assert_eq!(client.next_task().await.unwrap().payload["content"], "unix");
        }
    }
    assert_eq!(client.cancelled().await, Error::Stopped);
    actor.await.unwrap();
    std::fs::remove_file(path).unwrap();
}
