use std::{
    env, fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
use tauri::{AppHandle, Manager};
use tokio::process::Command;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BetaRelease {
    version: String,
    pub(crate) egress_image: String,
    pub(crate) egress_image_id: String,
}

impl BetaRelease {
    pub(crate) fn load(app: &AppHandle) -> Result<Option<(Self, PathBuf)>, &'static str> {
        let resources = app
            .path()
            .resource_dir()
            .map_err(|_| "Could not locate app resources.")?;
        let bytes = match fs::read(resources.join("beta-release.json")) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("Could not read the beta release configuration. Reinstall SAW."),
        };
        let release: Self = serde_json::from_slice(&bytes)
            .map_err(|_| "The beta release configuration is invalid. Reinstall SAW.")?;
        let runtime = resources.join("runtime");
        if release.version != app.package_info().version.to_string()
            || !runtime.join("agent").is_file()
        {
            return Err(
                "The bundled beta runtime is missing or has the wrong version. Reinstall SAW.",
            );
        }
        Ok(Some((release, runtime)))
    }
}

fn install_executable(source: &Path, path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Missing destination directory"))?;
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    io::copy(&mut fs::File::open(source)?, &mut temp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(())
}

pub(crate) fn stage_runtime(app: &AppHandle, resources: &Path) -> Result<PathBuf, &'static str> {
    // The Docker daemon must be able to mount the executor even when the app
    // itself is running from an AppImage user's private FUSE mount.
    let error = "Could not prepare the bundled executor in the local app cache.";
    let directory = app
        .path()
        .app_cache_dir()
        .map_err(|_| error)?
        .join("runtime")
        .join(app.package_info().version.to_string());
    install_executable(&resources.join("agent"), &directory.join("agent")).map_err(|_| error)?;
    Ok(directory)
}

pub(crate) fn installed_bridge(app: &AppHandle, source: PathBuf) -> Result<PathBuf, &'static str> {
    if cfg!(target_os = "linux") && env::var_os("APPIMAGE").is_some() {
        // Keep Claude's command stable after the AppImage mount is removed.
        let error = "Could not prepare the AppImage’s Claude bridge.";
        let path = app
            .path()
            .app_local_data_dir()
            .map_err(|_| error)?
            .join("claude/supervisor");
        install_executable(&source, &path).map_err(|_| error)?;
        Ok(path)
    } else {
        Ok(source)
    }
}

const WINDOWS_FIX: &str = "Start Docker Desktop. In Settings → General, enable Use the WSL 2 based engine, switch to Linux containers, and retry.";
const LINUX_FIX: &str = "Start Docker Engine with sudo systemctl start docker. If your account cannot access Docker, follow Docker’s Linux post-install setup and sign out and back in.";

fn check_engine(output: &str, windows: bool) -> Result<(), &'static str> {
    let fields: Vec<_> = output.trim().split('|').collect();
    let [os, operating_system, kernel, version] = fields.as_slice() else {
        return Err("Docker did not report its engine details. Run docker info and retry.");
    };
    if *os != "linux"
        || (windows
            && !(operating_system.contains("Docker Desktop")
                && kernel.to_ascii_lowercase().contains("wsl2")))
    {
        return Err(if windows {
            WINDOWS_FIX
        } else {
            "Select a Linux Docker Engine and retry."
        });
    }
    if version
        .split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok())
        .unwrap_or(0)
        < 28
    {
        return Err("Update Docker to Engine 28 or newer, then retry.");
    }
    Ok(())
}

pub(crate) async fn verify_docker() -> Result<(), &'static str> {
    let executable = if cfg!(windows) {
        let installed = [
            (
                env::var_os("LOCALAPPDATA"),
                "Programs/DockerDesktop/resources/bin/docker.exe",
            ),
            (
                env::var_os("ProgramFiles"),
                "Docker/Docker/resources/bin/docker.exe",
            ),
        ];
        installed
            .into_iter()
            .filter_map(|(root, suffix)| Some(PathBuf::from(root?).join(suffix)))
            .find(|path| path.is_file())
            .unwrap_or_else(|| PathBuf::from("docker.exe"))
    } else {
        PathBuf::from("docker")
    };
    let mut command = Command::new(executable);
    command
        .args([
            "info",
            "--format",
            "{{.OSType}}|{{.OperatingSystem}}|{{.KernelVersion}}|{{.ServerVersion}}",
        ])
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    let fix = if cfg!(windows) {
        WINDOWS_FIX
    } else {
        LINUX_FIX
    };
    let output = tokio::time::timeout(Duration::from_secs(10), command.output()).await
        .map_err(|_| fix)?.map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                if cfg!(windows) {
                    "Install Docker Desktop for Windows with the WSL 2 backend, then start it and retry."
                } else {
                    "Install Docker Engine 28 or newer, start it, and retry."
                }
            } else {
                fix
            }
        })?;
    if !output.status.success() {
        return Err(fix);
    }
    check_engine(
        std::str::from_utf8(&output.stdout).map_err(|_| fix)?,
        cfg!(windows),
    )
}

#[cfg(test)]
mod tests {
    use super::check_engine;

    #[test]
    fn requires_current_linux_engine_and_wsl2_on_windows() {
        assert!(
            check_engine(
                "linux|Docker Desktop|6.18-microsoft-standard-WSL2|29.9.3",
                true
            )
            .is_ok()
        );
        assert!(check_engine("linux|Docker Desktop|6.18-linuxkit|29.9.3", true).is_err());
        assert!(check_engine("windows|Docker Desktop|10.0|29.9.3", true).is_err());
        assert!(check_engine("linux|Ubuntu 22.04|6.8-generic|28.5.1", false).is_ok());
        assert!(check_engine("linux|Ubuntu 22.04|6.8-generic|27.9.0", false).is_err());
        assert!(check_engine("unexpected", false).is_err());
    }
}
