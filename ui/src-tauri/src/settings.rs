use std::{fs, path::PathBuf, sync::Mutex};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    model_alias: String,
    image_id: String,
    policy_ref: String,
    fresh: bool,
    recent_projects: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            model_alias: String::new(),
            image_id: String::new(),
            policy_ref: String::new(),
            fresh: true,
            recent_projects: Vec::new(),
        }
    }
}

pub(crate) type SettingsLock = Mutex<()>;

fn config_path(app: &AppHandle) -> Result<PathBuf, &'static str> {
    Ok(app
        .path()
        .app_config_dir()
        .map_err(|_| "settings_unavailable")?
        .join("settings.json"))
}

#[tauri::command]
pub(crate) fn load_settings(
    app: AppHandle,
    lock: State<'_, SettingsLock>,
) -> Result<Settings, &'static str> {
    let _guard = lock.lock().map_err(|_| "settings_unavailable")?;
    match fs::read(config_path(&app)?) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| "settings_unavailable"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(_) => Err("settings_unavailable"),
    }
}

#[tauri::command]
pub(crate) fn save_settings(
    app: AppHandle,
    lock: State<'_, SettingsLock>,
    settings: Settings,
) -> Result<(), &'static str> {
    if settings.model_alias.len() > 64
        || settings.image_id.len() > 63
        || settings.policy_ref.len() > 128
        || settings.recent_projects.len() > 8
        || settings
            .recent_projects
            .iter()
            .any(|path| PathBuf::from(path).is_relative() || path.len() > 4096)
    {
        return Err("invalid_settings");
    }
    let _guard = lock.lock().map_err(|_| "settings_unavailable")?;
    let path = config_path(&app)?;
    let parent = path.parent().ok_or("settings_unavailable")?;
    fs::create_dir_all(parent).map_err(|_| "settings_unavailable")?;
    let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|_| "settings_unavailable")?;
    serde_json::to_writer_pretty(file.as_file_mut(), &settings)
        .map_err(|_| "settings_unavailable")?;
    file.as_file()
        .sync_all()
        .map_err(|_| "settings_unavailable")?;
    file.persist(path).map_err(|_| "settings_unavailable")?;
    Ok(())
}

#[tauri::command]
pub(crate) async fn choose_project_folder(app: AppHandle) -> Result<Option<String>, &'static str> {
    let (send, receive) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("Select a project folder")
        .pick_folder(move |path| {
            let _ = send.send(path);
        });
    let path = receive.await.map_err(|_| "folder_picker_unavailable")?;
    path.map(|path| {
        path.into_path()
            .ok()
            .and_then(|path| path.into_os_string().into_string().ok())
            .ok_or("folder_picker_unavailable")
    })
    .transpose()
}
