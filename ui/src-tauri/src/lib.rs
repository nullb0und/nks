use std::sync::Arc;
use tauri::Manager;

mod account;
mod settings;
mod supervisor;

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
        .manage(Arc::new(account::Account::new()))
        .manage(supervisor::Supervisor::default())
        .manage(settings::SettingsLock::default())
        .invoke_handler(tauri::generate_handler![
            open_chat_link,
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
        .setup(|app| {
            account::monitor(
                app.handle().clone(),
                app.state::<Arc<account::Account>>().inner().clone(),
                app.state::<supervisor::Supervisor>().inner().clone(),
            );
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
