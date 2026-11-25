use super::*;
use std::{sync::Mutex, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

struct Mock {
    decision: Result<Value, ToolError>,
    sent: Mutex<Vec<(String, Value, bool)>>,
}
#[async_trait]
impl ToolChannel for Mock {
    async fn request(&self, kind: &str, payload: Value, broker: bool) -> Result<Value, ToolError> {
        self.sent
            .lock()
            .unwrap()
            .push((kind.into(), payload, broker));
        self.decision.clone()
    }
}
fn mock(decision: Result<Value, ToolError>) -> Arc<Mock> {
    Arc::new(Mock {
        decision,
        sent: Mutex::new(Vec::new()),
    })
}

struct Cancellable {
    cancelled: tokio::sync::watch::Receiver<bool>,
}
#[async_trait]
impl ToolChannel for Cancellable {
    async fn request(&self, _: &str, _: Value, _: bool) -> Result<Value, ToolError> {
        Ok(json!({}))
    }
    async fn cancelled(&self) -> ToolError {
        let mut state = self.cancelled.clone();
        while !*state.borrow_and_update() {
            if state.changed().await.is_err() {
                break;
            }
        }
        ToolError::Unavailable
    }
}

#[tokio::test]
async fn channel_stop_interrupts_an_inflight_http_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (cancel, state) = tokio::sync::watch::channel(false);
    let registry = Registry::with_channel(Arc::new(Cancellable { cancelled: state }));
    let call = tokio::spawn(async move {
        registry
            .call("http", json!({"url":format!("http://{address}/")}))
            .await
    });
    let (mut socket, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut buffer = [0; 8192];
    assert!(socket.read(&mut buffer).await.unwrap() > 0);
    cancel.send(true).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), call)
            .await
            .unwrap()
            .unwrap(),
        Err(ToolError::Unavailable)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn channel_stop_kills_a_running_shell_group() {
    let dir = tempfile::tempdir().unwrap();
    let (cancel, state) = tokio::sync::watch::channel(false);
    let registry = Registry::with_channel(Arc::new(Cancellable { cancelled: state }));
    let cwd = dir.path().to_owned();
    let call = tokio::spawn(async move {
        registry.call("shell",json!({"command":"printf started > started; sleep 0.3; printf leaked > leaked","cwd":cwd})).await
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while !dir.path().join("started").exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    cancel.send(true).unwrap();
    assert_eq!(call.await.unwrap(), Err(ToolError::Unavailable));
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!dir.path().join("leaked").exists());
}

#[tokio::test]
async fn every_tool_emits_the_matching_request_and_refuses_errors() {
    let directory = tempfile::tempdir().unwrap();
    for error in [
        ToolError::Denied,
        ToolError::Timeout,
        ToolError::Unavailable,
    ] {
        for (name, kind, args, broker) in [
            (
                "shell",
                "exec.request",
                json!({"command":"printf nope","cwd":directory.path()}),
                false,
            ),
            (
                "file_request",
                "file.request",
                json!({"path":"docs/input"}),
                true,
            ),
            ("file_list", "file.list", json!({"path":"."}), true),
            (
                "file_submit",
                "file.submit",
                json!({"path":"output","container_path":"/workspace/output","base_hash":null}),
                true,
            ),
            (
                "file_delete",
                "file.delete",
                json!({"path":"output","base_hash":"0".repeat(64)}),
                true,
            ),
            (
                "host_request",
                "host.request",
                json!({"command":"git status","cwd":"/host"}),
                true,
            ),
            (
                "http",
                "net.connect",
                json!({"url":"https://example.org/test"}),
                false,
            ),
        ] {
            let channel = mock(Err(error));
            assert_eq!(
                Registry::with_channel(channel.clone())
                    .call(name, args.clone())
                    .await,
                Err(error)
            );
            let sent = channel.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, kind);
            assert_eq!(sent[0].2, broker);
            let expected = if name == "http" {
                json!({"host":"example.org","port":443,"protocol":"tcp","sni":"example.org"})
            } else {
                args
            };
            assert_eq!(sent[0].1, expected);
        }
    }
}

#[tokio::test]
async fn broker_results_are_returned_without_local_file_or_process_operations() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("must-not-exist");
    for (name, args) in [
        ("file_request", json!({"path":path})),
        ("file_list", json!({"path":"."})),
        (
            "file_submit",
            json!({"path":"output","container_path":"/workspace/output","base_hash":null}),
        ),
        (
            "file_delete",
            json!({"path":"output","base_hash":"0".repeat(64)}),
        ),
        (
            "host_request",
            json!({"command":"touch must-not-exist","cwd":directory.path()}),
        ),
    ] {
        let channel = mock(Ok(json!({"stdout":"broker output"})));
        assert_eq!(
            Registry::with_channel(channel).call(name, args).await,
            Ok(json!({"stdout":"broker output"}))
        );
        assert!(!path.exists());
    }
}

#[tokio::test]
async fn invalid_arguments_never_reach_the_channel() {
    let channel = mock(Ok(json!({})));
    let registry = Registry::with_channel(channel.clone());
    assert_eq!(registry.definitions().as_array().unwrap().len(), 8);
    for (name, args) in [
        ("shell", json!({"command":"pwd","cwd":"relative"})),
        (
            "shell",
            json!({"command":"pwd","cwd":"/workspace","timeout_ms":120001}),
        ),
        ("file_request", json!({"path":"/a","extra":1})),
        ("file_list", json!({"path":".","extra":1})),
        (
            "file_submit",
            json!({"path":"/a","content":"x","patch":"x"}),
        ),
        ("file_delete", json!({"path":"output","base_hash":null})),
        ("host_request", json!({"command":"pwd"})),
        ("http", json!({"url":"file:///host/secret"})),
        ("http", json!({"url":"https://user:pass@example.org/"})),
        ("http", json!({"url":"https://example.org/#fragment"})),
        (
            "http",
            json!({"url":"https://example.org/","headers":{"Host":"other.example"}}),
        ),
        (
            "http",
            json!({"url":"https://example.org/","method":"CONNECT"}),
        ),
    ] {
        assert_eq!(
            registry.call(name, args).await,
            Err(ToolError::InvalidArguments)
        );
    }
    assert!(channel.sent.lock().unwrap().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn shell_does_not_execute_a_denied_command() {
    let dir = tempfile::tempdir().unwrap();
    let channel = mock(Err(ToolError::Denied));
    let args = json!({"command":"printf created > marker","cwd":dir.path()});
    assert_eq!(
        Registry::with_channel(channel).call("shell", args).await,
        Err(ToolError::Denied)
    );
    assert!(!dir.path().join("marker").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn allowed_shell_returns_output_exit_status_and_bounds_output() {
    let dir = tempfile::tempdir().unwrap();
    let registry = Registry::with_channel(mock(Ok(json!({}))));
    let output = registry
        .call(
            "shell",
            json!({"command":"printf out; printf err >&2; exit 7","cwd":dir.path()}),
        )
        .await
        .unwrap();
    assert_eq!(output["stdout"], "out");
    assert_eq!(output["stderr"], "err");
    assert_eq!(output["exit_code"], 7);
    let output = registry
        .call(
            "shell",
            json!({"command":"yes x | head -c 100000","cwd":dir.path()}),
        )
        .await
        .unwrap();
    assert_eq!(output["stdout"].as_str().unwrap().len(), 65536);
    assert_eq!(output["stdout_truncated"], true);
}

#[cfg(unix)]
#[tokio::test]
async fn shell_timeout_kills_ordinary_descendants() {
    let dir = tempfile::tempdir().unwrap();
    let registry = Registry::with_channel(mock(Ok(json!({}))));
    assert_eq!(registry.call("shell",json!({"command":"(sleep 0.2; printf leaked > marker) & wait","cwd":dir.path(),"timeout_ms":30})).await,Err(ToolError::Timeout));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!dir.path().join("marker").exists());
}

#[tokio::test]
async fn denied_http_opens_no_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let registry = Registry::with_channel(mock(Err(ToolError::Denied)));
    assert_eq!(
        registry
            .call(
                "http",
                json!({"url":format!("http://{}/",listener.local_addr().unwrap())})
            )
            .await,
        Err(ToolError::Denied)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn allowed_http_returns_status_body_and_never_follows_redirects() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let target_address = target.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0; 8192];
        let count = socket.read(&mut buffer).await.unwrap();
        assert!(String::from_utf8_lossy(&buffer[..count]).starts_with("GET /path?q=1 HTTP/1.1"));
        socket.write_all(format!("HTTP/1.1 302 Found\r\nLocation: http://{target_address}/secret\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").as_bytes()).await.unwrap();
    });
    let channel = mock(Ok(json!({})));
    let output = Registry::with_channel(channel.clone())
        .call("http", json!({"url":format!("http://{address}/path?q=1")}))
        .await
        .unwrap();
    assert_eq!(output, json!({"status":302,"body":"ok","truncated":false}));
    assert_eq!(
        channel.sent.lock().unwrap()[0].1,
        json!({"host":"127.0.0.1","port":address.port(),"protocol":"tcp"})
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn http_body_is_bounded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0; 8192];
        assert!(socket.read(&mut buffer).await.unwrap() > 0);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let _ = socket.write_all(&vec![b'x'; 100000]).await;
    });
    let output = Registry::with_channel(mock(Ok(json!({}))))
        .call("http", json!({"url":format!("http://{address}/")}))
        .await
        .unwrap();
    assert_eq!(output["body"].as_str().unwrap().len(), 65536);
    assert_eq!(output["truncated"], true);
    server.await.unwrap();
}
