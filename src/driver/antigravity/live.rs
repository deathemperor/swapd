//! The login Antigravity keeps: `{token: {access_token, refresh_token,
//! expiry, …}, auth_method, id_token_email}`, which swapd stores verbatim.
//!
//! On macOS it is one login-keychain item, whichever Antigravity client wrote
//! it and whatever `GEMINI_HOME` that client ran under (measured on 1.5.25).
//! `go-keyring` writes the item, wrapping the JSON in base64 behind a prefix.
//! Elsewhere swapd uses the file the CLI falls back to without a keyring;
//! whether a Linux or Windows client keeps its login there is unmeasured.

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use serde_json::Value;

use crate::driver::fsutil::{create_private_dir_all, write_private_file};
use crate::driver::gemini::paths::gemini_dir;
use crate::driver::{DriverError, Env, Login};
#[cfg(target_os = "macos")]
use crate::security_cli::RealSecurity;
use crate::security_cli::SecurityCli;

const KEYCHAIN_SERVICE: &str = "gemini";
const KEYCHAIN_ACCOUNT: &str = "antigravity";
/// `go-keyring`'s marker for a value it base64-encoded, which is every value
/// it writes to the macOS keychain.
const GO_KEYRING_BASE64: &str = "go-keyring-base64:";
/// The CLI's token file, under its app directory.
pub const TOKEN_FILE: &str = "antigravity-oauth-token";
pub const APP_DIR: &str = "antigravity-cli";

pub enum Store {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Keychain(Arc<dyn SecurityCli>),
    File,
}

impl Store {
    /// `SWAPD_LIVE_STORE=file` overrides the platform default, as it does for
    /// Claude: it is what keeps the suite off the developer's keychain.
    pub fn from_env(env: &Env) -> Self {
        if env.vars.get("SWAPD_LIVE_STORE").map(String::as_str) == Some("file") {
            return Store::File;
        }
        #[cfg(target_os = "macos")]
        {
            Store::Keychain(Arc::new(RealSecurity))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Store::File
        }
    }

    /// `NoLogin` for everything swapd cannot manage, a value it does not
    /// recognise included: `list` fans out over every driver and gives up on
    /// the first hard error, so a harsher answer here would blank the others.
    pub fn read(&self, env: &Env) -> Result<Login, DriverError> {
        let raw = match self {
            Store::Keychain(cli) => cli
                .find(KEYCHAIN_SERVICE, Some(KEYCHAIN_ACCOUNT))
                .map_err(|_| DriverError::KeychainUnavailable)?,
            Store::File => match fs::read_to_string(token_file(env)?) {
                Ok(text) => Some(text),
                Err(e) if e.kind() == ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            },
        };
        let login = raw
            .and_then(|raw| decode(&raw))
            .map(|bytes| Login { bytes })
            .ok_or(DriverError::NoLogin)?;
        if !login.is_renewable() || email(&login).is_none() {
            return Err(DriverError::NoLogin);
        }
        Ok(login)
    }

    pub fn write(&self, env: &Env, login: &Login) -> Result<(), DriverError> {
        match self {
            Store::Keychain(cli) => cli
                .add(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, &encode(&login.bytes))
                .map_err(|_| DriverError::KeychainUnavailable),
            Store::File => {
                let path = token_file(env)?;
                let dir = path.parent().expect("the token file has a directory");
                create_private_dir_all(dir)?;
                let tmp = dir.join(".antigravity-oauth-token.swapd-tmp");
                write_private_file(&tmp, &login.bytes)?;
                if let Err(e) = fs::rename(&tmp, &path) {
                    let _ = fs::remove_file(&tmp);
                    return Err(e.into());
                }
                Ok(())
            }
        }
    }
}

fn token_file(env: &Env) -> Result<PathBuf, DriverError> {
    Ok(gemini_dir(env)?.join(APP_DIR).join(TOKEN_FILE))
}

fn decode(raw: &str) -> Option<String> {
    let raw = raw.trim();
    match raw.strip_prefix(GO_KEYRING_BASE64) {
        Some(encoded) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .ok()?;
            String::from_utf8(bytes).ok()
        }
        None => Some(raw.to_string()),
    }
}

fn encode(bytes: &str) -> String {
    format!(
        "{GO_KEYRING_BASE64}{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

/// The account a login belongs to, as the CLI recorded it at sign-in.
pub fn email(login: &Login) -> Option<String> {
    serde_json::from_str::<Value>(&login.bytes)
        .ok()?
        .get("id_token_email")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_cli::FakeSecurity;
    use std::collections::HashMap;

    const LOGIN: &str = r#"{"token":{"access_token":"at-1","token_type":"Bearer","refresh_token":"rt-1","expiry":"2026-12-08T11:44:05.764081+07:00","expires_in":3599},"auth_method":"consumer","id_token_email":"you@example.com"}"#;

    fn env(home: &tempfile::TempDir) -> Env {
        let root = home.path().to_str().unwrap().to_string();
        Env {
            home: home.path().join("swapd"),
            vars: HashMap::from([("HOME".into(), root.clone()), ("USERPROFILE".into(), root)]),
        }
    }

    #[test]
    fn the_keychain_value_is_read_and_written_the_way_go_keyring_does() {
        let home = tempfile::tempdir().unwrap();
        let env = env(&home);
        let security = Arc::new(FakeSecurity::new());
        let store = Store::Keychain(security.clone());
        assert!(matches!(store.read(&env), Err(DriverError::NoLogin)));

        store
            .write(
                &env,
                &Login {
                    bytes: LOGIN.into(),
                },
            )
            .unwrap();
        let raw = security
            .find("gemini", Some("antigravity"))
            .unwrap()
            .unwrap();
        assert!(raw.starts_with("go-keyring-base64:eyJ0b2tlbiI6"));
        assert_eq!(store.read(&env).unwrap().bytes, LOGIN);
    }

    #[test]
    fn a_value_swapd_does_not_manage_is_no_login() {
        let home = tempfile::tempdir().unwrap();
        let env = env(&home);
        for raw in [
            "",
            "not json",
            "go-keyring-base64:!!!",
            "[]",
            // Signed out: the refresh token is gone.
            r#"{"token":{"access_token":"","refresh_token":""},"id_token_email":"you@example.com"}"#,
            // Nobody to file it under.
            r#"{"token":{"refresh_token":"rt-1"}}"#,
        ] {
            let security = Arc::new(FakeSecurity::new());
            security.add("gemini", "antigravity", raw).unwrap();
            assert!(
                matches!(
                    Store::Keychain(security).read(&env),
                    Err(DriverError::NoLogin)
                ),
                "{raw}"
            );
        }
    }
}
