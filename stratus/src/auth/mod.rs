//! Who is calling.
//!
//! The server has no way to establish an identity yet: Basic auth and mutual
//! TLS user auth were removed by the roadmap (#15), and OpenID Connect sign-in
//! is #5. Until it lands every request is anonymous, and an anonymous caller
//! holds no permission on any share.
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
}

impl User {
    #[cfg(test)]
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
        }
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
    fn test_anonymous_has_no_caller() {
        assert!(Identity::Anonymous.caller().is_none());
        assert!(Identity::default().caller().is_none());
    }
}
