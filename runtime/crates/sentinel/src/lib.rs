//! Sentinel: the root-privileged watchdog inside the container.
//!
//! Placeholder skeleton (SA-1). Seccomp user-notify interception lands with
//! Spike B and the syscall-layer stories; see README.md §5.2.

/// Version reported in heartbeat messages.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_version() {
        assert!(!version().is_empty());
    }
}
