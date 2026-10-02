//! Agent runtime: the agent loop and tools that run inside the container.
//!
//! Placeholder skeleton (SA-1). The agent loop, model proxy client and tools
//! land with the runtime stories; see README.md §3.6.

/// Version reported to the supervisor during the session handshake.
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
