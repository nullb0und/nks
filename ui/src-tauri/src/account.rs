use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use reqwest::{Client, Method, StatusCode, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter, State};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::supervisor::{self, Supervisor, SupervisorInfo};

type Code = &'static str;
type Secret = Zeroizing<String>;
const KEYCHAIN_SERVICE: &str = "dev.saw.sidecar-spike.gateway";
const RETRY: Duration = Duration::from_secs(5);

trait Vault: Send + Sync {
    fn read(&self) -> Result<Option<Secret>, Code>;
    fn write(&self, token: &str) -> Result<(), Code>;
    fn clear(&self) -> Result<(), Code>;
}

struct Keychain(String);

impl Keychain {
    fn entry(&self) -> Result<keyring::Entry, Code> {
        keyring::Entry::new(KEYCHAIN_SERVICE, &self.0).map_err(|_| "keychain_unavailable")
    }
}

impl Vault for Keychain {
    fn read(&self) -> Result<Option<Secret>, Code> {
        match self.entry()?.get_password() {
            Ok(token) => Ok(Some(Zeroizing::new(token))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err("keychain_unavailable"),
        }
    }

    fn write(&self, token: &str) -> Result<(), Code> {
        self.entry()?
            .set_password(token)
            .map_err(|_| "keychain_unavailable")
    }

    fn clear(&self) -> Result<(), Code> {
        match self.entry()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err("keychain_unavailable"),
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct User {
    id: String,
    email: String,
    email_verified: bool,
}

#[derive(Clone, Default, Serialize, PartialEq, Eq)]
pub(crate) struct PublicAccount {
    user: Option<User>,
    session_only: bool,
    issue: Option<Code>,
}

#[derive(Deserialize)]
struct TokenPair {
    access_token: Secret,
    refresh_token: Secret,
    expires_in: u64,
}

struct Tokens {
    pair: TokenPair,
    refresh_at: Instant,
    persistent: bool,
    needs_push: bool,
}

fn refresh_at(now: Instant, lifetime: u64) -> Instant {
    let lifetime = lifetime.clamp(1, 3600);
    now + Duration::from_secs(lifetime - 60.min(lifetime / 2))
}

impl Tokens {
    fn new(pair: TokenPair, persistent: bool) -> Result<Self, Code> {
        if pair.expires_in == 0
            || pair.refresh_token.len() != 43
            || pair.access_token.is_empty()
            || pair.access_token.len() > 16384
            || !pair
                .access_token
                .bytes()
                .all(|byte| (33..=126).contains(&byte))
        {
            return Err("gateway_unavailable");
        }
        Ok(Self {
            refresh_at: refresh_at(Instant::now(), pair.expires_in),
            pair,
            persistent,
            needs_push: true,
        })
    }
}

#[derive(Default)]
struct AccountState {
    public: PublicAccount,
    tokens: Option<Tokens>,
    restored: bool,
    retry_at: Option<Instant>,
    supervisor_pid: Option<u32>,
    cursor: u64,
    pending_refresh: bool,
    clear_supervisor: bool,
}

#[derive(Deserialize)]
struct Events {
    cursor: u64,
    events: Vec<Notice>,
}

#[derive(Deserialize)]
struct Notice {
    #[serde(rename = "type")]
    kind: String,
}

pub(crate) struct Account {
    url: Option<Url>,
    remote: Client,
    local: Client,
    vault: Arc<dyn Vault>,
    state: Mutex<AccountState>,
}

fn http(timeout: u64) -> Client {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(timeout.min(5)))
        .timeout(Duration::from_secs(timeout))
        .build()
        .expect("build desktop HTTP client")
}

fn gateway_url(raw: &str) -> Option<Url> {
    let url = Url::parse(raw).ok()?;
    (url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

async fn json_body<T: DeserializeOwned>(mut response: reqwest::Response) -> Result<T, Code> {
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| "gateway_unavailable")? {
        if body.len() + chunk.len() > 64 * 1024 {
            return Err("gateway_unavailable");
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| "gateway_unavailable")
}

impl Account {
    pub fn new(enabled: bool) -> Self {
        let url = if enabled {
            std::env::var("SAW_MODEL_GATEWAY_URL")
                .ok()
                .and_then(|raw| gateway_url(&raw))
        } else {
            None
        };
        let vault = Arc::new(Keychain(
            url.as_ref()
                .map(Url::as_str)
                .unwrap_or("unconfigured")
                .into(),
        ));
        Self {
            url,
            remote: http(12),
            local: http(2),
            vault,
            state: Mutex::default(),
        }
    }

    async fn keychain<T: Send + 'static>(
        &self,
        op: impl FnOnce(&dyn Vault) -> Result<T, Code> + Send + 'static,
    ) -> Result<T, Code> {
        let vault = self.vault.clone();
        tokio::task::spawn_blocking(move || op(vault.as_ref()))
            .await
            .map_err(|_| "keychain_unavailable")?
    }

    fn request(&self, method: Method, path: &str) -> Result<reqwest::RequestBuilder, Code> {
        let base = self.url.as_ref().ok_or("gateway_unconfigured")?;
        Ok(self
            .remote
            .request(method, base.join(path).map_err(|_| "gateway_unconfigured")?))
    }

    async fn post(&self, path: &str, body: &Value) -> Result<reqwest::Response, Code> {
        let response = self
            .request(Method::POST, path)?
            .json(body)
            .send()
            .await
            .map_err(|_| "gateway_unavailable")?;
        match response.status() {
            status if status.is_success() => Ok(response),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err("auth_rejected"),
            StatusCode::TOO_MANY_REQUESTS => Err("rate_limited"),
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => Err("invalid_input"),
            _ => Err("gateway_unavailable"),
        }
    }

    async fn profile(&self, token: &str) -> Result<User, Code> {
        let response = self
            .request(Method::GET, "/v1/me")?
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| "gateway_unavailable")?;
        if matches!(
            response.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            return Err("auth_rejected");
        }
        if !response.status().is_success() {
            return Err("gateway_unavailable");
        }
        json_body(response).await
    }

    async fn revoke(&self, refresh: &str) -> Result<(), Code> {
        self.post("/v1/auth/logout", &json!({"refresh_token": refresh}))
            .await
            .map(|_| ())
    }

    async fn save(&self, tokens: &Tokens) -> Result<(), Code> {
        if tokens.persistent {
            let token = tokens.pair.refresh_token.clone();
            self.keychain(move |vault| vault.write(&token)).await?;
        }
        Ok(())
    }

    async fn sign_in(
        &self,
        state: &mut AccountState,
        email: &str,
        password: &str,
        session_only: bool,
    ) -> Result<(), Code> {
        if state.tokens.is_some() {
            return Err("already_signed_in");
        }
        let response = self
            .post(
                "/v1/auth/login",
                &json!({
                    "email": email, "password": password, "device_name": "SAW Desktop"
                }),
            )
            .await?;
        let tokens = Tokens::new(json_body(response).await?, !session_only)?;
        let result = async {
            let user = self.profile(&tokens.pair.access_token).await?;
            self.save(&tokens).await?;
            Ok(user)
        }
        .await;
        match result {
            Ok(user) => {
                state.public = PublicAccount {
                    user: Some(user),
                    session_only,
                    issue: None,
                };
                state.tokens = Some(tokens);
                state.restored = true;
                state.retry_at = None;
                Ok(())
            }
            Err(code) => {
                let _ = self.revoke(&tokens.pair.refresh_token).await;
                Err(code)
            }
        }
    }

    async fn rotate(&self, token: &str, persistent: bool) -> Result<Tokens, Code> {
        let response = self
            .post("/v1/auth/refresh", &json!({"refresh_token": token}))
            .await?;
        let tokens = Tokens::new(json_body(response).await?, persistent)?;
        if let Err(code) = self.save(&tokens).await {
            let _ = self.revoke(&tokens.pair.refresh_token).await;
            return Err(code);
        }
        Ok(tokens)
    }

    async fn expire(&self, state: &mut AccountState, persistent: bool, issue: Code) {
        let cleared = !persistent || self.keychain(|vault| vault.clear()).await.is_ok();
        state.tokens = None;
        state.public = PublicAccount {
            issue: Some(if cleared {
                issue
            } else {
                "keychain_unavailable"
            }),
            ..Default::default()
        };
        state.restored = true;
        state.clear_supervisor = true;
        state.pending_refresh = false;
    }

    async fn sync_supervisor(
        &self,
        state: &mut AccountState,
        peer: &SupervisorInfo,
    ) -> Result<(), Code> {
        if state.clear_supervisor {
            let response = self
                .local
                .delete(peer.ready.url("/gateway/credentials"))
                .bearer_auth(peer.ready.token.as_str())
                .send()
                .await
                .map_err(|_| "supervisor_unavailable")?;
            if !response.status().is_success() {
                return Err("supervisor_unavailable");
            }
            state.clear_supervisor = false;
        }
        if let Some(tokens) = state.tokens.as_mut().filter(|tokens| tokens.needs_push) {
            let response = self
                .local
                .post(peer.ready.url("/gateway/credentials"))
                .bearer_auth(peer.ready.token.as_str())
                .json(&json!({"access_token": tokens.pair.access_token.as_str()}))
                .send()
                .await
                .map_err(|_| "supervisor_unavailable")?;
            if !response.status().is_success() {
                return Err("supervisor_unavailable");
            }
            tokens.needs_push = false;
        }
        Ok(())
    }

    async fn tick(&self, state: &mut AccountState, peer: Option<SupervisorInfo>) {
        if self.url.is_none() {
            return;
        }
        let pid = peer.as_ref().map(|item| item.pid);
        if pid != state.supervisor_pid {
            state.supervisor_pid = pid;
            state.cursor = 0;
            if let Some(tokens) = state.tokens.as_mut() {
                tokens.needs_push = true;
            }
        }
        if let Some(peer) = &peer
            && state.tokens.is_some()
            && let Ok(response) = self
                .local
                .get(
                    peer.ready
                        .url(&format!("/gateway/events?after={}", state.cursor)),
                )
                .bearer_auth(peer.ready.token.as_str())
                .send()
                .await
            && response.status().is_success()
            && let Ok(events) = json_body::<Events>(response).await
        {
            state.cursor = events.cursor;
            state.pending_refresh |= events
                .events
                .iter()
                .any(|notice| notice.kind == "credentials.expired");
        }
        if state
            .retry_at
            .is_none_or(|deadline| Instant::now() >= deadline)
        {
            let old = if let Some(tokens) = state.tokens.as_ref() {
                (state.pending_refresh || Instant::now() >= tokens.refresh_at)
                    .then(|| (tokens.pair.refresh_token.clone(), tokens.persistent))
            } else if !state.restored {
                match self.keychain(|vault| vault.read()).await {
                    Ok(Some(token)) => Some((token, true)),
                    Ok(None) => {
                        state.restored = true;
                        None
                    }
                    Err(code) => {
                        state.restored = true;
                        state.public.issue = Some(code);
                        None
                    }
                }
            } else {
                None
            };
            if let Some((refresh, persistent)) = old {
                match self.rotate(&refresh, persistent).await {
                    Ok(tokens) => {
                        state.tokens = Some(tokens);
                        state.pending_refresh = false;
                        state.restored = true;
                        state.retry_at = None;
                        state.public.issue = None;
                    }
                    Err("auth_rejected" | "invalid_input") => {
                        self.expire(state, persistent, "session_expired").await;
                    }
                    Err("keychain_unavailable") => {
                        self.expire(state, persistent, "keychain_unavailable").await
                    }
                    Err(code) => {
                        state.retry_at = Some(Instant::now() + RETRY);
                        state.public.issue = Some(code);
                    }
                }
            }
            if state.public.user.is_none()
                && let Some(tokens) = state.tokens.as_ref()
            {
                match self.profile(&tokens.pair.access_token).await {
                    Ok(user) => {
                        state.public = PublicAccount {
                            user: Some(user),
                            session_only: !tokens.persistent,
                            issue: None,
                        }
                    }
                    Err("auth_rejected") => {
                        self.expire(state, tokens.persistent, "session_expired")
                            .await
                    }
                    Err(code) => {
                        state.public.issue = Some(code);
                        state.retry_at = Some(Instant::now() + RETRY);
                    }
                }
            }
        }
        if let Some(peer) = &peer {
            let _ = self.sync_supervisor(state, peer).await;
        }
    }
}

pub(crate) fn monitor(app: AppHandle, account: Arc<Account>, supervisor: Supervisor) {
    tauri::async_runtime::spawn(async move {
        loop {
            let mut state = account.state.lock().await;
            let previous = state.public.clone();
            account
                .tick(&mut state, supervisor::endpoint(&supervisor).await)
                .await;
            if previous != state.public {
                let _ = app.emit("account-changed", &state.public);
            }
            drop(state);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

#[tauri::command]
pub(crate) async fn current_user(account: State<'_, Arc<Account>>) -> Result<PublicAccount, Code> {
    Ok(account.state.lock().await.public.clone())
}

#[tauri::command]
pub(crate) async fn login(
    account: State<'_, Arc<Account>>,
    supervisor: State<'_, Supervisor>,
    email: String,
    password: Secret,
    session_only: bool,
) -> Result<PublicAccount, Code> {
    let mut state = account.state.lock().await;
    account
        .sign_in(&mut state, &email, &password, session_only)
        .await?;
    if let Some(peer) = supervisor::endpoint(supervisor.inner()).await {
        let _ = account.sync_supervisor(&mut state, &peer).await;
    }
    Ok(state.public.clone())
}

#[tauri::command]
pub(crate) async fn logout(
    account: State<'_, Arc<Account>>,
    supervisor: State<'_, Supervisor>,
) -> Result<PublicAccount, Code> {
    let mut state = account.state.lock().await;
    let tokens = state.tokens.take();
    state.public = PublicAccount::default();
    state.restored = true;
    state.pending_refresh = false;
    state.clear_supervisor = true;
    let peer = supervisor::endpoint(supervisor.inner()).await;
    if let Some(peer) = &peer {
        let _ = account.sync_supervisor(&mut state, peer).await;
    }
    let stored = if tokens.is_none() {
        account.keychain(|vault| vault.read()).await.ok().flatten()
    } else {
        None
    };
    let keychain = if tokens.as_ref().is_none_or(|token| token.persistent) {
        account.keychain(|vault| vault.clear()).await
    } else {
        Ok(())
    };
    let refresh = tokens
        .as_ref()
        .map(|token| token.pair.refresh_token.as_str())
        .or(stored.as_deref().map(String::as_str));
    let remote = if let Some(refresh) = refresh {
        account.revoke(refresh).await
    } else {
        Ok(())
    };
    state.public.issue = keychain
        .err()
        .or_else(|| remote.err().map(|_| "logout_remote_failed"));
    Ok(state.public.clone())
}

#[derive(Serialize, Deserialize)]
pub(crate) struct RegistrationConfig {
    invite_required: Option<bool>,
}

#[tauri::command]
pub(crate) async fn registration_config(
    account: State<'_, Arc<Account>>,
) -> Result<RegistrationConfig, Code> {
    let response = account
        .request(Method::GET, "/v1/auth/config")?
        .send()
        .await
        .map_err(|_| "gateway_unavailable")?;
    match response.status() {
        StatusCode::OK => json_body(response).await,
        StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED => Ok(RegistrationConfig {
            invite_required: None,
        }),
        _ => Err("gateway_unavailable"),
    }
}

#[tauri::command]
pub(crate) async fn register(
    account: State<'_, Arc<Account>>,
    email: String,
    password: Secret,
    invite_code: Secret,
) -> Result<(), Code> {
    account.post("/v1/auth/register", &json!({"email": email, "password": password.as_str(), "invite_code": invite_code.as_str()})).await.map(|_| ())
}

#[tauri::command]
pub(crate) async fn verify_email(
    account: State<'_, Arc<Account>>,
    token: Secret,
) -> Result<(), Code> {
    account
        .post("/v1/auth/verify-email", &json!({"token": token.as_str()}))
        .await
        .map(|_| ())
}

#[tauri::command]
pub(crate) async fn request_password_reset(
    account: State<'_, Arc<Account>>,
    email: String,
) -> Result<(), Code> {
    account
        .post("/v1/auth/password-reset/request", &json!({"email": email}))
        .await
        .map(|_| ())
}

#[tauri::command]
pub(crate) async fn confirm_password_reset(
    account: State<'_, Arc<Account>>,
    token: Secret,
    password: Secret,
) -> Result<(), Code> {
    account
        .post(
            "/v1/auth/password-reset/confirm",
            &json!({"token": token.as_str(), "password": password.as_str()}),
        )
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        sync::Mutex as StdMutex,
        thread,
    };

    #[derive(Default)]
    struct MemoryVault(StdMutex<Option<Secret>>);

    impl Vault for MemoryVault {
        fn read(&self) -> Result<Option<Secret>, Code> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn write(&self, token: &str) -> Result<(), Code> {
            *self.0.lock().unwrap() = Some(Zeroizing::new(token.into()));
            Ok(())
        }
        fn clear(&self) -> Result<(), Code> {
            *self.0.lock().unwrap() = None;
            Ok(())
        }
    }

    struct UnavailableVault;
    impl Vault for UnavailableVault {
        fn read(&self) -> Result<Option<Secret>, Code> {
            Err("keychain_unavailable")
        }
        fn write(&self, _: &str) -> Result<(), Code> {
            Err("keychain_unavailable")
        }
        fn clear(&self) -> Result<(), Code> {
            Err("keychain_unavailable")
        }
    }

    fn pair(access: &str, refresh: char) -> Value {
        json!({"access_token": access, "refresh_token": refresh.to_string().repeat(43), "expires_in": 900})
    }

    fn user() -> Value {
        json!({"id": "fixture", "email": "desktop@example.org", "email_verified": true})
    }

    type Reply = (&'static str, u16, Value);

    fn serve(replies: Vec<Reply>) -> (Url, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let worker = thread::spawn(move || {
            for (path, status, reply) in replies {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&socket);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.split_whitespace().nth(1), Some(path));
                let mut length = 0;
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = Zeroizing::new(vec![0; length]);
                reader.read_exact(&mut body).unwrap();
                let response = reply.to_string();
                write!(socket, "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
            }
        });
        (url, worker)
    }

    fn with_vault(url: Url, vault: Arc<dyn Vault>) -> Account {
        Account {
            url: Some(url),
            remote: http(4),
            local: http(3),
            vault,
            state: Mutex::default(),
        }
    }

    #[test]
    fn refreshes_sixty_seconds_before_a_normal_token_expires() {
        let now = Instant::now();
        assert_eq!(refresh_at(now, 900), now + Duration::from_secs(840));
        assert_eq!(refresh_at(now, 30), now + Duration::from_secs(15));
        assert!(gateway_url("https://gateway.example/").is_some());
        assert!(gateway_url("http://gateway.example/").is_none());
        assert!(gateway_url("https://gateway.example/forward").is_none());
    }

    #[tokio::test]
    async fn restores_and_rotates_then_clears_a_revoked_refresh() {
        let (url, server) = serve(vec![
            ("/v1/auth/login", 200, pair("access-first", 'a')),
            ("/v1/me", 200, user()),
            ("/v1/auth/refresh", 200, pair("access-restored", 'b')),
            ("/v1/me", 200, user()),
            ("/v1/auth/refresh", 200, pair("access-rotated", 'c')),
            ("/v1/auth/refresh", 401, json!({})),
        ]);
        let vault = Arc::new(MemoryVault::default());
        let account = with_vault(url.clone(), vault.clone());
        let mut state = AccountState::default();
        account
            .sign_in(&mut state, "desktop@example.org", "fixture-password", false)
            .await
            .unwrap();
        assert_eq!(vault.read().unwrap().unwrap().as_str(), "a".repeat(43));
        let public = serde_json::to_string(&state.public).unwrap();
        assert!(public.contains("desktop@example.org"));
        assert!(!public.contains("access-first"));
        assert!(!public.contains(&"a".repeat(43)));
        drop(state);
        drop(account);
        let restarted = with_vault(url, vault.clone());
        let mut state = AccountState::default();
        restarted.tick(&mut state, None).await;
        assert!(state.public.user.is_some());
        assert_eq!(vault.read().unwrap().unwrap().as_str(), "b".repeat(43));
        state.tokens.as_mut().unwrap().refresh_at = Instant::now();
        restarted.tick(&mut state, None).await;
        assert_eq!(vault.read().unwrap().unwrap().as_str(), "c".repeat(43));
        state.pending_refresh = true;
        restarted.tick(&mut state, None).await;
        assert!(state.public.user.is_none() && state.tokens.is_none());
        assert_eq!(state.public.issue, Some("session_expired"));
        assert!(vault.read().unwrap().is_none());
        assert!(state.clear_supervisor);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn requires_consent_to_continue_when_keychain_is_unavailable() {
        let (url, server) = serve(vec![
            ("/v1/auth/login", 401, json!({})),
            ("/v1/auth/login", 200, pair("access-first", 'a')),
            ("/v1/me", 200, user()),
            ("/v1/auth/logout", 200, json!({})),
            ("/v1/auth/login", 200, pair("access-session", 'b')),
            ("/v1/me", 200, user()),
        ]);
        let account = with_vault(url, Arc::new(UnavailableVault));
        let mut state = AccountState::default();
        assert_eq!(
            account
                .sign_in(&mut state, "desktop@example.org", "wrong", false)
                .await,
            Err("auth_rejected")
        );
        assert_eq!(
            account
                .sign_in(&mut state, "desktop@example.org", "fixture", false)
                .await,
            Err("keychain_unavailable")
        );
        assert!(state.tokens.is_none());
        account
            .sign_in(&mut state, "desktop@example.org", "fixture", true)
            .await
            .unwrap();
        assert!(state.public.user.is_some() && state.public.session_only);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn expired_event_refreshes_and_pushes_before_the_timer() {
        let (url, gateway) = serve(vec![(
            "/v1/auth/refresh",
            200,
            pair("replacement-access", 'z'),
        )]);
        let (local, supervisor) = serve(vec![
            (
                "/gateway/events?after=0",
                200,
                json!({
                    "cursor": 3,
                    "events": [{"seq": 3, "type": "credentials.expired"}]
                }),
            ),
            ("/gateway/credentials", 200, json!({})),
        ]);
        let account = with_vault(url, Arc::new(MemoryVault::default()));
        let old = Tokens::new(
            serde_json::from_value(pair("old-access", 'x')).unwrap(),
            false,
        )
        .unwrap();
        let mut state = AccountState {
            restored: true,
            tokens: Some(old),
            public: PublicAccount {
                user: Some(serde_json::from_value(user()).unwrap()),
                session_only: true,
                issue: None,
            },
            ..Default::default()
        };
        account
            .tick(
                &mut state,
                Some(SupervisorInfo {
                    pid: 42,
                    ready: supervisor::Ready {
                        port: local.port().unwrap(),
                        token: Zeroizing::new("t".repeat(43)),
                    },
                }),
            )
            .await;
        let tokens = state.tokens.as_ref().unwrap();
        assert_eq!(tokens.pair.access_token.as_str(), "replacement-access");
        assert!(!tokens.needs_push && !state.pending_refresh);
        assert_eq!(state.cursor, 3);
        assert!(state.public.user.is_some());
        gateway.join().unwrap();
        supervisor.join().unwrap();
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires the desktop user's Credential Manager"]
    fn windows_keychain_survives_a_new_store_instance() {
        let name = format!("test-{}", std::process::id());
        let vault = Keychain(name.clone());
        let token = "x".repeat(43);
        vault.write(&token).unwrap();
        let read = Keychain(name).read();
        vault.clear().unwrap();
        assert_eq!(read.unwrap().unwrap().as_str(), token);
        assert!(vault.read().unwrap().is_none());
    }
}
