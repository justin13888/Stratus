//! Test utilities and builders
//!
//! This module provides builder patterns and helper functions
//! for creating test fixtures, making tests more readable and maintainable.

use crate::config::{NetworkConfig, Share};
use std::path::PathBuf;

/// A share whose files are at `path`.
pub fn share_at(path: impl Into<PathBuf>) -> Share {
    Share {
        path: path.into(),
        homes: false,
        journals: test_journals(),
    }
}

/// The home share, with the homes in `path`.
pub fn homes_at(path: impl Into<PathBuf>) -> Share {
    Share {
        homes: true,
        ..share_at(path)
    }
}

/// Where the shares of tests keep write journals: outside every share, so
/// no listing shows them. Each journal is named by its lease's random ID, so
/// tests running at once never share one.
fn test_journals() -> PathBuf {
    std::env::temp_dir().join("stratus-test-journals")
}

/// Builder for creating `NetworkConfig` instances in tests
pub struct NetworkConfigBuilder {
    max_connections: usize,
    tcp_nodelay: bool,
    tcp_keepalive: bool,
    tcp_keepalive_interval: u64,
}

impl NetworkConfigBuilder {
    pub fn new() -> Self {
        Self {
            max_connections: 1000,
            tcp_nodelay: true,
            tcp_keepalive: true,
            tcp_keepalive_interval: 60,
        }
    }

    pub fn max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    pub fn tcp_nodelay(mut self, enabled: bool) -> Self {
        self.tcp_nodelay = enabled;
        self
    }

    #[allow(dead_code)]
    pub fn tcp_keepalive(mut self, enabled: bool) -> Self {
        self.tcp_keepalive = enabled;
        self
    }

    pub fn build(self) -> NetworkConfig {
        NetworkConfig {
            max_connections: self.max_connections,
            connection_timeout: 60,
            request_timeout: 30,
            max_request_size: 100,
            tcp_keepalive: self.tcp_keepalive,
            tcp_keepalive_interval: self.tcp_keepalive_interval,
            tcp_nodelay: self.tcp_nodelay,
            listen_backlog: 1024,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_config_builder_defaults() {
        let config = NetworkConfigBuilder::new().build();

        assert_eq!(config.max_connections, 1000);
        assert!(config.tcp_nodelay);
        assert!(config.tcp_keepalive);
    }

    #[test]
    fn test_network_config_builder_custom() {
        let config = NetworkConfigBuilder::new()
            .max_connections(5000)
            .tcp_nodelay(false)
            .build();

        assert_eq!(config.max_connections, 5000);
        assert!(!config.tcp_nodelay);
    }
}
