use tauri::Manager;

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
        // Register first: a second app exits before a webview can spawn Python.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_focus();
            }
        }))
        // Shell tracks JS-spawned children and kills them on RunEvent::Exit.
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_http::init())
        .run(context)
        .expect("error while running tauri application");
}
