use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_shell::{
    ShellExt,
    process::{CommandChild, CommandEvent},
};
use tokio::sync::{Mutex, oneshot};
use zeroize::Zeroizing;

use crate::DesktopFeatures;

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Ready {
    pub port: u16,
    pub token: Zeroizing<String>,
}

impl Ready {
    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let line = std::str::from_utf8(bytes).ok()?.trim();
        let ready: Self = serde_json::from_str(line.strip_prefix("READY ")?).ok()?;
        (ready.port > 0
            && ready.token.len() == 43
            && ready
                .token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')))
        .then_some(ready)
    }
}

#[derive(Clone, Serialize)]
pub(crate) struct SupervisorInfo {
    pub pid: u32,
    pub ready: Ready,
}

pub(crate) struct SupervisorProcess {
    child: CommandChild,
    info: SupervisorInfo,
    exited: oneshot::Receiver<()>,
}

pub(crate) type Supervisor = Arc<Mutex<Option<SupervisorProcess>>>;

pub(crate) async fn endpoint(supervisor: &Supervisor) -> Option<SupervisorInfo> {
    supervisor
        .lock()
        .await
        .as_ref()
        .map(|item| item.info.clone())
}

// Only the output of the bundled child can select the recipient for gateway credentials.
#[tauri::command]
pub(crate) async fn start_supervisor(
    app: AppHandle,
    supervisor: State<'_, Supervisor>,
    features: State<'_, DesktopFeatures>,
) -> Result<SupervisorInfo, &'static str> {
    let state = supervisor.inner().clone();
    let mut running = state.lock().await;
    if let Some(process) = running.as_ref() {
        return Ok(process.info.clone());
    }
    let mut command = app
        .shell()
        .sidecar("supervisor")
        .map_err(|_| "Supervisor binary is missing")?
        .env(
            "SAW_MODEL_GATEWAY",
            if features.model_gateway { "1" } else { "0" },
        );
    if !features.model_gateway {
        command = command.env("SAW_RUNTIME_MODE", "executor");
    } else if std::env::var_os("SAW_RUNTIME_MODE").is_none() {
        command = command.env("SAW_RUNTIME_MODE", "gateway-agent");
    }
    let beta = crate::beta::BetaRelease::load(&app)?;
    if let Some((release, runtime)) = &beta {
        crate::beta::verify_docker().await?;
        let runtime = crate::beta::stage_runtime(&app, runtime)?;
        if cfg!(target_os = "linux") && std::env::var_os("APPIMAGE").is_some() {
            let bridge = std::env::current_exe()
                .map_err(|_| "Could not find the AppImage’s supervisor.")?
                .with_file_name("supervisor");
            crate::beta::installed_bridge(&app, bridge)?;
        }
        command = command
            .arg("--beta-release")
            .env("SAW_RUNTIME_DIR", runtime)
            .env("SAW_RUNTIME_MODE", "executor")
            .env("SAW_MODEL_GATEWAY", "0")
            .env("SAW_EGRESS_MODE", "proxy")
            .env("SAW_EGRESS_IMAGE", &release.egress_image)
            .env("SAW_EGRESS_IMAGE_ID", &release.egress_image_id);
    }
    let (mut events, child) = command
        .set_process_group(true)
        .spawn()
        .map_err(|_| "Could not launch supervisor")?;
    let ready = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(event) = events.recv().await {
            match event {
                CommandEvent::Stdout(line) => return Ready::parse(&line),
                CommandEvent::Terminated(_) | CommandEvent::Error(_) => return None,
                _ => {}
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    let Some(ready) = ready else {
        let _ = child.kill();
        return Err(if beta.is_some() {
            "The beta supervisor could not start. Check that Docker is running and your account can access it, then retry."
        } else {
            "Supervisor did not provide a valid READY record"
        });
    };
    let pid = child.pid();
    let info = SupervisorInfo { pid, ready };
    let (finished, exited) = oneshot::channel();
    *running = Some(SupervisorProcess {
        child,
        info: info.clone(),
        exited,
    });
    drop(running);
    tauri::async_runtime::spawn(async move {
        while let Some(event) = events.recv().await {
            if matches!(event, CommandEvent::Terminated(_)) {
                break;
            }
        }
        let _ = finished.send(());
        let mut running = state.lock().await;
        if running.as_ref().is_some_and(|item| item.info.pid == pid) {
            *running = None;
        }
        let _ = app.emit("supervisor-exited", pid);
    });
    Ok(info)
}

pub(crate) async fn stop(supervisor: &Supervisor) {
    // Keep the slot occupied until the old process releases discovery.
    let mut running = supervisor.lock().await;
    if let Some(process) = running.take() {
        let acknowledged = match reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
        {
            Ok(client) => client
                .post(process.info.ready.url("/supervisor/shutdown"))
                .bearer_auth(process.info.ready.token.as_str())
                .send()
                .await
                .is_ok_and(|response| response.status().is_success()),
            Err(_) => false,
        };
        if !acknowledged
            || !matches!(
                tokio::time::timeout(Duration::from_secs(6), process.exited).await,
                Ok(Ok(()))
            )
        {
            let _ = process.child.kill();
        }
    }
}

#[tauri::command]
pub(crate) async fn stop_supervisor(supervisor: State<'_, Supervisor>) -> Result<(), &'static str> {
    stop(supervisor.inner()).await;
    Ok(())
}
