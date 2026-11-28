use serde::Serialize;
use std::sync::Arc;
use tauri::{Manager, State};

mod account;
mod settings;
mod supervisor;

#[derive(Clone, Copy, Serialize)]
pub(crate) struct DesktopFeatures {
    model_gateway: bool,
}

#[tauri::command]
fn desktop_features(features: State<'_, DesktopFeatures>) -> DesktopFeatures {
    *features.inner()
}

#[tauri::command]
fn claude_bridge_entry() -> Result<serde_json::Value, &'static str> {
    let filename = if cfg!(windows) {
        "supervisor.exe"
    } else {
        "supervisor"
    };
    let command = std::env::current_exe()
        .map_err(|_| "Could not locate the installed bridge")?
        .with_file_name(filename);
    if !command.is_file() {
        return Err("Could not locate the installed bridge");
    }
    let mut args = vec!["mcp".into()];
    if let Some(directory) = std::env::var_os("SAW_STATE_DIR").filter(|value| !value.is_empty()) {
        let directory = std::path::absolute(directory).map_err(|_| "Invalid SAW state path")?;
        args.push("--state-dir".into());
        args.push(
            directory
                .into_os_string()
                .into_string()
                .map_err(|_| "Invalid SAW state path")?,
        );
    }
    let command = command.to_str().ok_or("Invalid bridge path")?;
    Ok(serde_json::json!({"command": command, "args": args}))
}

#[tauri::command]
fn open_chat_link(url: String) -> Result<(), &'static str> {
    if url.len() > 8192 {
        return Err("Invalid link");
    }
    let target = tauri::Url::parse(&url).map_err(|_| "Invalid link")?;
    if !matches!(target.scheme(), "http" | "https")
        || target.host().is_none()
        || !target.username().is_empty()
        || target.password().is_some()
    {
        return Err("Invalid link");
    }
    open::that_detached(target.as_str()).map_err(|_| "Could not open link")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let features = DesktopFeatures {
        model_gateway: matches!(
            std::env::var("SAW_MODEL_GATEWAY").as_deref(),
            Ok("1" | "true")
        ),
    };
    let context = tauri::generate_context!();
    // Recent WebView2 ignores WEBVIEW2_* overrides in elevated CI hosts.
    // Test binaries pass these options through the native environment API.
    #[cfg(all(windows, feature = "native-test"))]
    let context = {
        let mut context = context;
        if let Ok(port) = std::env::var("SA6_TEST_DEBUG_PORT") {
            let port: std::num::NonZeroU16 = port.parse().expect("invalid test debugging port");
            let window = &mut context.config_mut().app.windows[0];
            window.additional_browser_args = Some(format!(
                "--remote-debugging-port={port} --remote-debugging-address=127.0.0.1"
            ));
            window.data_directory = Some(
                std::env::var_os("SA6_TEST_PROFILE")
                    .expect("missing isolated test profile")
                    .into(),
            );
        }
        context
    };
    tauri::Builder::default()
        .manage(features)
        .manage(Arc::new(account::Account::new(features.model_gateway)))
        .manage(supervisor::Supervisor::default())
        .manage(settings::SettingsLock::default())
        .invoke_handler(tauri::generate_handler![
            open_chat_link,
            desktop_features,
            claude_bridge_entry,
            supervisor::start_supervisor,
            supervisor::stop_supervisor,
            account::login,
            account::logout,
            account::current_user,
            account::registration_config,
            account::register,
            account::verify_email,
            account::request_password_reset,
            account::confirm_password_reset,
            settings::load_settings,
            settings::save_settings,
            settings::choose_project_folder
        ])
        // Register first: a second app exits before a webview can spawn Python.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_http::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            if features.model_gateway {
                account::monitor(
                    app.handle().clone(),
                    app.state::<Arc<account::Account>>().inner().clone(),
                    app.state::<supervisor::Supervisor>().inner().clone(),
                );
            }
            Ok(())
        })
        .build(context)
        .expect("error while building tauri application")
        .run(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                tauri::async_runtime::block_on(supervisor::stop(
                    app.state::<supervisor::Supervisor>().inner(),
                ));
            }
        });
}
