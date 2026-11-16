use sa_agent_core::Outcome;
use sa_channel::{Client, Config};
use serde_json::json;
use std::{path::Path, process::ExitCode};

fn log(event: &str) {
    println!("{}", json!({"component":"agent-runtime","event":event}));
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // Containers use the fixed mount path. An explicit directory override is
    // useful for native integration tests; never accept a token as an argument.
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let loaded = match args.as_slice() {
        [] => Config::load(Path::new("/run/sa")),
        [flag, path] if flag == "--config-dir" => Config::load(Path::new(path)),
        [flag, path] if flag == "--config" => Config::load_file(Path::new(path)),
        _ => {
            log("usage: agent [--config FILE | --config-dir DIRECTORY]");
            return ExitCode::from(2);
        }
    };
    let (config, credentials) = match loaded {
        Ok(config) => config,
        Err(error) => {
            log(error);
            return ExitCode::from(2);
        }
    };
    log("runtime_start");
    let (channel, actor) = Client::start(config, credentials);
    let registry = sa_tools::Registry::with_channel(std::sync::Arc::new(channel.clone()));
    let result = tokio::select! {
        result = sa_agent_core::run_session(&channel, &registry) => result,
        _ = shutdown_signal() => Ok(Outcome::Stopped),
    };
    actor.abort();
    let _ = actor.await;
    match result {
        Ok(Outcome::FinalAnswer) => {
            log("final_answer");
            ExitCode::SUCCESS
        }
        Ok(Outcome::Stopped) => {
            log("session_stopped");
            ExitCode::SUCCESS
        }
        Ok(Outcome::TurnLimit) => {
            log("turn_limit");
            ExitCode::from(3)
        }
        Err(_) => {
            log("runtime_fail_closed");
            ExitCode::from(1)
        }
    }
}
