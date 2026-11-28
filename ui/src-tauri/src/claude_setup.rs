use std::path::PathBuf;

use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

use crate::{
    claude_config::{self, BridgeEntry, ConfigError, ConfigUpdate},
    settings::SettingsLock,
};

fn bridge_entry(app: &AppHandle) -> Result<BridgeEntry, &'static str> {
    let filename = if cfg!(windows) {
        "supervisor.exe"
    } else {
        "supervisor"
    };
    let command = std::env::current_exe()
        .map_err(|_| "Could not locate the installed bridge.")?
        .with_file_name(filename);
    if !command.is_file() {
        return Err("Could not locate the installed bridge.");
    }
    let command = crate::beta::installed_bridge(app, command)?;
    let mut args = vec!["mcp".into()];
    if let Some(directory) = std::env::var_os("SAW_STATE_DIR").filter(|value| !value.is_empty()) {
        let directory = std::path::absolute(directory).map_err(|_| "Invalid SAW state path.")?;
        args.push("--state-dir".into());
        args.push(
            directory
                .into_os_string()
                .into_string()
                .map_err(|_| "Invalid SAW state path.")?,
        );
    }
    let command = command
        .into_os_string()
        .into_string()
        .map_err(|_| "Invalid bridge path.")?;
    Ok(BridgeEntry { command, args })
}

fn desktop_config(app: &AppHandle) -> Result<PathBuf, &'static str> {
    let base = app
        .path()
        .config_dir()
        .map_err(|_| "Could not locate Claude Desktop’s config.")?;
    let store_profile = if cfg!(windows) {
        app.path().local_data_dir().ok().and_then(|local| {
            let package = local.join("Packages/Claude_pzs8sxrjxfjjc");
            package
                .is_dir()
                .then(|| package.join("LocalCache/Roaming/Claude"))
        })
    } else {
        None
    };
    Ok(claude_config::config_path(&base, store_profile.as_deref()))
}

fn extension_path(app: &AppHandle) -> Option<PathBuf> {
    let platform = match std::env::consts::OS {
        "windows" => "windows",
        "linux" => "linux",
        _ => return None,
    };
    let filename = format!("saw-claude-{platform}-{}.mcpb", std::env::consts::ARCH);
    let path = app
        .path()
        .resource_dir()
        .ok()?
        .join("extensions")
        .join(filename);
    path.is_file().then_some(path)
}

#[derive(Serialize)]
pub(crate) struct Setup {
    bridge: BridgeEntry,
    config_path: PathBuf,
    extension: Option<String>,
    windows: bool,
}

#[tauri::command]
pub(crate) fn claude_setup(app: AppHandle) -> Result<Setup, &'static str> {
    Ok(Setup {
        bridge: bridge_entry(&app)?,
        config_path: desktop_config(&app)?,
        extension: extension_path(&app)
            .and_then(|path| path.file_name()?.to_str().map(str::to_owned)),
        windows: cfg!(windows),
    })
}

#[tauri::command]
pub(crate) fn reveal_claude_extension(app: AppHandle) -> Result<(), &'static str> {
    let path = extension_path(&app).ok_or("The Claude extension is missing from this build.")?;
    let folder = path
        .parent()
        .ok_or("Could not locate the Claude extension folder.")?;
    open::that_detached(folder).map_err(|_| "Could not open the Claude extension folder.")
}

#[tauri::command]
pub(crate) async fn update_claude_config(
    app: AppHandle,
    lock: State<'_, SettingsLock>,
    connect: bool,
) -> Result<Option<ConfigUpdate>, ConfigError> {
    let path = desktop_config(&app)?;
    let entry = bridge_entry(&app)?;
    let action = if connect { "Connect" } else { "Disconnect" };
    let change = if connect {
        "Add the SAW sandbox server to"
    } else {
        "Remove the SAW sandbox server from"
    };
    let (send, receive) = tokio::sync::oneshot::channel();
    app.dialog()
        .message(format!(
            "{change} {}? SAW will back up any existing file.",
            path.display()
        ))
        .title("Claude Desktop configuration")
        .buttons(MessageDialogButtons::OkCancelCustom(
            action.into(),
            "Cancel".into(),
        ))
        .show(move |confirmed| {
            let _ = send.send(confirmed);
        });
    if !receive
        .await
        .map_err(|_| "Could not confirm the config change.")?
    {
        return Ok(None);
    }
    let _guard = lock
        .lock()
        .map_err(|_| "Could not open the config editor.")?;
    claude_config::update(&path, &entry, connect).map(Some)
}
