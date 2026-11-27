#[cfg(feature = "gateway-agent")]
use sa_agent_core::Outcome;
use sa_channel::{Config, Credentials};
use serde_json::json;
use std::{path::Path, process::ExitCode};

#[cfg(all(target_os = "linux", not(feature = "gateway-agent")))]
mod executor;

fn log(event: &str) {
    println!("{}", json!({"component":"agent-runtime","event":event}));
}

#[cfg(any(target_os = "linux", feature = "gateway-agent"))]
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
    run(config, credentials).await
}

#[cfg(feature = "gateway-agent")]
async fn run(config: Config, credentials: Credentials) -> ExitCode {
    let (channel, actor) = sa_channel::Client::start(config, credentials);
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

#[cfg(all(target_os = "linux", not(feature = "gateway-agent")))]
async fn run(config: Config, credentials: Credentials) -> ExitCode {
    let result = tokio::select! {
        result = executor::run(config, credentials) => result,
        _ = shutdown_signal() => Ok(()),
    };
    if result.is_ok() {
        log("session_stopped");
        ExitCode::SUCCESS
    } else {
        log("runtime_fail_closed");
        ExitCode::FAILURE
    }
}

#[cfg(not(any(target_os = "linux", feature = "gateway-agent")))]
async fn run(_: Config, _: Credentials) -> ExitCode {
    log("runtime_fail_closed");
    ExitCode::FAILURE
}
