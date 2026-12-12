//! Who is calling.
//!
//! The server has no way to establish an identity yet: Basic auth and mutual
//! TLS user auth were removed by the roadmap (#15), and OpenID Connect sign-in
//! is #5. Until it lands every request is anonymous, which share authorization
//! treats as a guest: only `guest_ok` shares are readable and nothing is
//! writable.
//!
//! [`Identity`] is the seam sign-in will fill. Handlers ask the context for it,
//! so tests can stand a known user behind every request without a credential
//! the API does not describe.

/// A caller the server has identified.
///
/// Built only by tests until OpenID Connect sign-in (#5) produces one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// Username
    pub username: String,
    /// User groups/roles
    pub groups: Vec<String>,
}

impl User {
    #[cfg(test)]
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            groups: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn with_groups(mut self, groups: Vec<String>) -> Self {
        self.groups = groups;
        self
    }

    /// Check if user is in a specific group
    pub fn is_in_group(&self, group: &str) -> bool {
        self.groups.iter().any(|g| g == group)
    }

    /// Check if user matches any of the specified users/groups
    /// Supports '@' and '+' prefixes for group references, and also matches direct group names
    pub fn matches_any(&self, users_or_groups: &[String]) -> bool {
        users_or_groups.iter().any(|item| {
            match item.strip_prefix('@').or_else(|| item.strip_prefix('+')) {
                Some(group_name) => self.is_in_group(group_name),
                None => item == &self.username || self.is_in_group(item),
            }
        })
    }
}

/// How the server learns who a request comes from.
#[derive(Debug, Clone, Default)]
pub enum Identity {
    /// No sign-in exists: every request is anonymous.
    #[default]
    Anonymous,
    /// Every request comes from this user. Tests only: production has no
    /// credential to establish one with.
    #[cfg(test)]
    Fixed(User),
}

impl Identity {
    /// The caller, or `None` for an anonymous request.
    pub fn caller(&self) -> Option<&User> {
        match self {
            Identity::Anonymous => None,
            #[cfg(test)]
            Identity::Fixed(user) => Some(user),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_user_group_matching() {
        let user = User::new("alice").with_groups(vec!["admin".to_string()]);

        assert!(user.is_in_group("admin"));
        assert!(!user.is_in_group("users"));

        assert!(user.matches_any(&["@admin".to_string()]));
        assert!(user.matches_any(&["+admin".to_string()]));
        assert!(user.matches_any(&["admin".to_string()]));
        assert!(user.matches_any(&["alice".to_string()]));
        assert!(user.matches_any(&["bob".to_string(), "@admin".to_string()]));
        assert!(!user.matches_any(&["bob".to_string(), "@users".to_string()]));

        // An empty list grants nothing; authz decides the default.
        assert!(!user.matches_any(&[]));
    }

    #[test]
    fn test_anonymous_has_no_caller() {
        assert!(Identity::Anonymous.caller().is_none());
        assert!(Identity::default().caller().is_none());
    }
}
