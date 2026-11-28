//! Launch the bridge from the user's installed SAW app over inherited stdio.

use std::{
    ffi::OsStr,
    path::PathBuf,
    process::{Command, ExitCode},
};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(mode), Some(bridge), None) = (args.next(), args.next(), args.next()) else {
        eprintln!("Choose the installed SAW bridge executable in the extension settings.");
        return ExitCode::FAILURE;
    };
    let bridge = PathBuf::from(bridge);
    let filename = if cfg!(windows) {
        "supervisor.exe"
    } else {
        "supervisor"
    };
    if mode != "mcp"
        || !bridge.is_absolute()
        || bridge.file_name() != Some(OsStr::new(filename))
        || !bridge.is_file()
    {
        eprintln!("The SAW bridge is missing. Select the path shown in SAW’s setup wizard.");
        return ExitCode::FAILURE;
    }
    let mut command = Command::new(bridge);
    command.arg("mcp").env_remove("SAW_EXTENSION_STATE_DIR");
    if let Some(directory) = std::env::var_os("SAW_EXTENSION_STATE_DIR").filter(|s| !s.is_empty()) {
        let directory = PathBuf::from(directory);
        if !directory.is_absolute() {
            eprintln!("Enter an absolute SAW state directory or leave it empty.");
            return ExitCode::FAILURE;
        }
        command.arg("--state-dir").arg(directory);
    }
    launch(command)
}

#[cfg(unix)]
fn launch(mut command: Command) -> ExitCode {
    use std::os::unix::process::CommandExt;

    eprintln!("Could not start the SAW bridge: {}", command.exec());
    ExitCode::FAILURE
}

#[cfg(windows)]
fn launch(mut command: Command) -> ExitCode {
    match command.status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(1),
        ),
        Err(error) => {
            eprintln!("Could not start the SAW bridge: {error}");
            ExitCode::FAILURE
        }
    }
}
