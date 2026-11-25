use crate::{
    channel_tools::{duration, ToolChannel, OUTPUT_LIMIT},
    ToolError,
};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue},
    redirect::Policy,
    Client, Method, Proxy, Url,
};
use serde_json::{json, Value};
use std::time::Duration;

fn client(timeout: Duration, mode: Option<&str>, proxy: Option<&str>) -> Result<Client, ToolError> {
    // Ignore ambient/system proxy settings unless the managed launch explicitly opts in.
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(timeout)
        .http1_only();
    if mode == Some("1") {
        let proxy = Url::parse(proxy.ok_or(ToolError::Failed)?).map_err(|_| ToolError::Failed)?;
        if proxy.scheme() != "http"
            || !proxy
                .host_str()
                .is_some_and(|host| host.parse::<std::net::Ipv4Addr>().is_ok())
            || proxy.port().is_none_or(|port| port == 0)
            || !proxy.username().is_empty()
            || proxy.password().is_some()
            || proxy.path() != "/"
            || proxy.query().is_some()
            || proxy.fragment().is_some()
        {
            return Err(ToolError::Failed);
        }
        builder = builder.proxy(Proxy::all(proxy).map_err(|_| ToolError::Failed)?);
    }
    builder.build().map_err(|_| ToolError::Failed)
}

pub async fn execute(args: &Value, channel: &dyn ToolChannel) -> Result<Value, ToolError> {
    let url = Url::parse(args["url"].as_str().ok_or(ToolError::InvalidArguments)?)
        .map_err(|_| ToolError::InvalidArguments)?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(ToolError::InvalidArguments);
    }
    let host = url.host().ok_or(ToolError::InvalidArguments)?.to_string();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = url
        .port_or_known_default()
        .ok_or(ToolError::InvalidArguments)?;
    let method = Method::from_bytes(
        args.get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .as_bytes(),
    )
    .map_err(|_| ToolError::InvalidArguments)?;
    let mut headers = HeaderMap::new();
    let mut header_bytes = 0;
    if let Some(values) = args.get("headers").and_then(Value::as_object) {
        for (name, value) in values {
            let name =
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| ToolError::InvalidArguments)?;
            if matches!(
                name.as_str(),
                "host"
                    | "connection"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "upgrade"
                    | "content-length"
                    | "transfer-encoding"
                    | "trailer"
                    | "te"
            ) {
                return Err(ToolError::InvalidArguments);
            }
            let value = value.as_str().ok_or(ToolError::InvalidArguments)?;
            header_bytes += name.as_str().len() + value.len();
            if header_bytes > 16384 {
                return Err(ToolError::InvalidArguments);
            }
            headers.insert(
                name,
                HeaderValue::from_str(value).map_err(|_| ToolError::InvalidArguments)?,
            );
        }
    }
    let mut payload = json!({"host":host,"port":port,"protocol":"tcp"});
    if url.scheme() == "https" {
        payload["sni"] = json!(host);
    }
    if !sa_protocol::valid_tool_args("net.connect", &payload) {
        return Err(ToolError::InvalidArguments);
    }
    // No HTTP client, DNS lookup or socket exists before explicit authorization.
    channel.request("net.connect", payload, false).await?;
    let timeout = duration(args)?;
    tokio::time::timeout(timeout, async {
        let client = client(
            timeout,
            std::env::var("SA_MANAGED_EGRESS_PROXY").ok().as_deref(),
            std::env::var("HTTP_PROXY").ok().as_deref(),
        )?;
        let mut request = client.request(method, url).headers(headers);
        if let Some(body) = args.get("body").and_then(Value::as_str) {
            request = request.body(body.to_owned());
        }
        let mut response = request.send().await.map_err(|error| {
            if error.is_timeout() {
                ToolError::Timeout
            } else {
                ToolError::Failed
            }
        })?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = response.chunk().await.map_err(|_| ToolError::Failed)? {
            let keep = chunk.len().min(OUTPUT_LIMIT.saturating_sub(body.len()));
            body.extend_from_slice(&chunk[..keep]);
            if keep != chunk.len() {
                truncated = true;
                break;
            }
        }
        Ok(json!({"status":status,"body":String::from_utf8_lossy(&body),"truncated":truncated}))
    })
    .await
    .map_err(|_| ToolError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    #[tokio::test]
    async fn managed_gate_selects_only_the_explicit_http_proxy() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/probe", origin.local_addr().unwrap());
        let proxy = format!("http://{}", relay.local_addr().unwrap());

        for (mode, server, expected) in [
            (None, &origin, "GET /probe HTTP/1.1".to_owned()),
            (Some("1"), &relay, format!("GET {url} HTTP/1.1")),
        ] {
            let duration = Duration::from_secs(2);
            let requester = client(duration, mode, Some(&proxy)).unwrap();
            tokio::time::timeout(duration, async {
                let (response, ()) = tokio::join!(requester.get(&url).send(), async {
                    let (stream, _) = server.accept().await.unwrap();
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    assert_eq!(line.trim_end(), expected);
                    loop {
                        line.clear();
                        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                });
                assert_eq!(response.unwrap().status(), 204);
            })
            .await
            .unwrap();
        }
        assert!(client(Duration::from_secs(1), Some("1"), None).is_err());
    }
}
