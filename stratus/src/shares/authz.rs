//! Who may use a share.
//!
//! Grants are kept in the database and managed through the API (#6); the
//! configuration grants nothing. A caller without a valid access token never
//! reaches this check: the share operations' guard refuses them with 401.
//! Until grants land, every signed-in user holds read and write on every
//! share.

use crate::auth::User;

/// What an operation needs on a share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    Read,
    Write,
}

/// Whether `user` holds `required` on a share.
pub fn check_permission(user: &User, required: Permission) -> bool {
    let _ = user;
    match required {
        Permission::Read | Permission::Write => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signed_in_callers_read_and_write() {
        let user = User::new("alice");
        assert!(check_permission(&user, Permission::Read));
        assert!(check_permission(&user, Permission::Write));
    }
}
