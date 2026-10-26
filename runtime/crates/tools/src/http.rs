use crate::{
    channel_tools::{duration, ToolChannel, OUTPUT_LIMIT},
    ToolError,
};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue},
    redirect::Policy,
    Method, Url,
};
use serde_json::{json, Value};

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
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .timeout(timeout)
            .connect_timeout(timeout)
            .http1_only()
            .build()
            .map_err(|_| ToolError::Failed)?;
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
