//! Throwaway Linux x86-64 seccomp experiment. Not a production sandbox.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod filter;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod probe;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod sentinel;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = if args.get(1).map(String::as_str) == Some("--probe") {
        probe::run(&args[2..])
    } else {
        sentinel::run(&args[1..])
    };
    match result {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!(
                "{}",
                serde_json::json!({"kind": "fatal", "error": err.to_string()})
            );
            std::process::exit(125);
        }
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    eprintln!("Spike B supports Linux x86-64 only; build it using the Dockerfile.");
    std::process::exit(125);
}
