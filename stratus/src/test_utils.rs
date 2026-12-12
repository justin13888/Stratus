//! Test utilities and builders
//!
//! This module provides builder patterns and helper functions
//! for creating test fixtures, making tests more readable and maintainable.

use crate::config::{NetworkConfig, ShareConfig};
use std::path::PathBuf;

/// Builder for creating `ShareConfig` instances in tests
pub struct ShareConfigBuilder {
    path: PathBuf,
    enabled: bool,
    browseable: bool,
    read_only: bool,
    read_list: Vec<String>,
    write_list: Vec<String>,
    admin_list: Vec<String>,
    deny_list: Vec<String>,
    guest_ok: bool,
    hide_dot_files: bool,
    follow_symlinks: bool,
    exclude_patterns: Vec<String>,
    include_patterns: Vec<String>,
}

impl ShareConfigBuilder {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            enabled: true,
            browseable: true,
            read_only: false,
            read_list: Vec::new(),
            write_list: Vec::new(),
            admin_list: Vec::new(),
            deny_list: Vec::new(),
            guest_ok: false,
            hide_dot_files: false,
            follow_symlinks: false,
            exclude_patterns: Vec::new(),
            include_patterns: Vec::new(),
        }
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn browseable(mut self, browseable: bool) -> Self {
        self.browseable = browseable;
        self
    }

    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn guest_ok(mut self, guest_ok: bool) -> Self {
        self.guest_ok = guest_ok;
        self
    }

    pub fn with_read_access(mut self, users: Vec<impl Into<String>>) -> Self {
        self.read_list = users.into_iter().map(|u| u.into()).collect();
        self
    }

    pub fn with_write_access(mut self, users: Vec<impl Into<String>>) -> Self {
        self.write_list = users.into_iter().map(|u| u.into()).collect();
        self
    }

    pub fn with_admin_access(mut self, users: Vec<impl Into<String>>) -> Self {
        self.admin_list = users.into_iter().map(|u| u.into()).collect();
        self
    }

    pub fn with_deny_list(mut self, users: Vec<impl Into<String>>) -> Self {
        self.deny_list = users.into_iter().map(|u| u.into()).collect();
        self
    }

    pub fn hide_dot_files(mut self, hide: bool) -> Self {
        self.hide_dot_files = hide;
        self
    }

    pub fn follow_symlinks(mut self, follow: bool) -> Self {
        self.follow_symlinks = follow;
        self
    }

    pub fn with_exclude_patterns(mut self, patterns: Vec<impl Into<String>>) -> Self {
        self.exclude_patterns = patterns.into_iter().map(|p| p.into()).collect();
        self
    }

    pub fn with_include_patterns(mut self, patterns: Vec<impl Into<String>>) -> Self {
        self.include_patterns = patterns.into_iter().map(|p| p.into()).collect();
        self
    }

    pub fn build(self) -> ShareConfig {
        ShareConfig {
            description: None,
            path: self.path,
            enabled: self.enabled,
            browseable: self.browseable,
            read_only: self.read_only,
            read_list: self.read_list,
            write_list: self.write_list,
            admin_list: self.admin_list,
            deny_list: self.deny_list,
            guest_ok: self.guest_ok,
            max_connections: None,
            hide_dot_files: self.hide_dot_files,
            follow_symlinks: self.follow_symlinks,
            exclude_patterns: self.exclude_patterns,
            include_patterns: self.include_patterns,
            versioning: false,
            max_file_size: 0,
            file_locking: true,
            mount_point: None,
        }
    }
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
    fn test_share_config_builder_defaults() {
        let config = ShareConfigBuilder::new("/tmp/share").build();

        assert_eq!(config.path, PathBuf::from("/tmp/share"));
        assert!(config.enabled);
        assert!(config.browseable);
        assert!(!config.read_only);
        assert!(!config.guest_ok);
    }

    #[test]
    fn test_share_config_builder_read_only() {
        let config = ShareConfigBuilder::new("/tmp/share")
            .read_only(true)
            .build();

        assert!(config.read_only);
    }

    #[test]
    fn test_share_config_builder_guest_access() {
        let config = ShareConfigBuilder::new("/tmp/share").guest_ok(true).build();

        assert!(config.guest_ok);
    }

    #[test]
    fn test_share_config_builder_access_lists() {
        let config = ShareConfigBuilder::new("/tmp/share")
            .with_read_access(vec!["alice", "bob"])
            .with_write_access(vec!["charlie"])
            .with_admin_access(vec!["admin"])
            .with_deny_list(vec!["hacker"])
            .build();

        assert_eq!(config.read_list, vec!["alice", "bob"]);
        assert_eq!(config.write_list, vec!["charlie"]);
        assert_eq!(config.admin_list, vec!["admin"]);
        assert_eq!(config.deny_list, vec!["hacker"]);
    }

    #[test]
    fn test_share_config_builder_patterns() {
        let config = ShareConfigBuilder::new("/tmp/share")
            .with_exclude_patterns(vec!["*.tmp", "*.log"])
            .with_include_patterns(vec!["*.txt", "*.md"])
            .build();

        assert_eq!(config.exclude_patterns, vec!["*.tmp", "*.log"]);
        assert_eq!(config.include_patterns, vec!["*.txt", "*.md"]);
    }

    #[test]
    fn test_share_config_builder_symlinks_and_dots() {
        let config = ShareConfigBuilder::new("/tmp/share")
            .follow_symlinks(true)
            .hide_dot_files(true)
            .build();

        assert!(config.follow_symlinks);
        assert!(config.hide_dot_files);
    }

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

    #[test]
    fn test_realistic_scenario() {
        // Test a realistic scenario with multiple builders
        let admin_user = crate::auth::User::new("admin")
            .with_groups(vec!["admins".to_string(), "users".to_string()]);

        let share = ShareConfigBuilder::new("/var/www")
            .browseable(true)
            .with_admin_access(vec!["@admins"])
            .with_write_access(vec!["@developers"])
            .with_read_access(vec!["@users"])
            .hide_dot_files(true)
            .build();

        assert_eq!(admin_user.groups, vec!["admins", "users"]);
        assert_eq!(share.admin_list, vec!["@admins"]);
    }
}
