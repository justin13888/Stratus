//! Who may use a share.
//!
//! Grants are kept in the database and managed through the API (#6); the
//! configuration grants nothing. Until grants land, a signed-in caller holds
//! read and write on every share and an anonymous caller holds nothing. No
//! sign-in exists yet (#5), so a running server refuses every share request.

use crate::auth::User;

/// What an operation needs on a share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    Read,
    Write,
}

/// Whether `user` holds `required` on a share.
pub fn check_permission(user: Option<&User>, required: Permission) -> bool {
    match required {
        Permission::Read | Permission::Write => user.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_anonymous_callers_hold_nothing() {
        assert!(!check_permission(None, Permission::Read));
        assert!(!check_permission(None, Permission::Write));
    }

    #[test]
    fn test_signed_in_callers_read_and_write() {
        let user = User::new("alice");
        assert!(check_permission(Some(&user), Permission::Read));
        assert!(check_permission(Some(&user), Permission::Write));
    }
}
