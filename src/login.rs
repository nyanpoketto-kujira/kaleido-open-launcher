//! Login credentials: memory-only by default, OS keyring when remembered.
//!
//! The password is never written to `config.toml`. When "remember" is on,
//! it lives in the OS keyring (Secret Service on Linux, Credential Manager
//! on Windows, Keychain on macOS). When it is off, it lives only in RAM for
//! the current launcher session and is dropped when the launcher exits.

/// Keyring service name. Kept as the old launcher id so a saved password
/// keeps working across the rebrand.
const SERVICE: &str = "ofps-launcher";

/// Load a remembered password for `username` from the OS keyring.
/// Returns `None` when nothing is stored or the keyring is unavailable.
pub fn load_remembered(username: &str) -> Option<String> {
    let entry = keyring::Entry::new(SERVICE, username).ok()?;
    entry.get_password().ok()
}

/// Store `password` for `username` in the OS keyring.
/// Returns false (and logs) when the keyring is unavailable; login still
/// works, the password is just not remembered.
pub fn save_remembered(username: &str, password: &str) -> bool {
    match keyring::Entry::new(SERVICE, username) {
        Ok(entry) => match entry.set_password(password) {
            Ok(()) => true,
            Err(err) => {
                log::warn!("could not save password to keyring: {err}");
                false
            }
        },
        Err(err) => {
            log::warn!("could not open keyring entry: {err}");
            false
        }
    }
}

/// Remove a remembered password. A missing entry is fine.
pub fn forget_remembered(username: &str) {
    if let Ok(entry) = keyring::Entry::new(SERVICE, username) {
        if let Err(err) = entry.delete_password() {
            log::debug!("could not delete keyring entry (may not exist): {err}");
        }
    }
}
