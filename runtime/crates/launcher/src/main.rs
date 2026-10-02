//! Launcher: installs the seccomp filter, hands the listener fd to the
//! sentinel, then execs the agent as a non-root user (README.md §5.2).
//!
//! Placeholder skeleton (SA-1).

fn main() {
    println!("saw launcher {}", env!("CARGO_PKG_VERSION"));
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert!(!env!("CARGO_PKG_VERSION").is_empty());
    }
}
