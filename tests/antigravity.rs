//! The verbs over an Antigravity login in a throwaway HOME, with a stub `agy`.
//! No network and no keychain: `SWAPD_LIVE_STORE=file` puts the live login in
//! the file the CLI falls back to.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

const USAGE: &str = include_str!("../src/driver/antigravity/fixtures/usage.json");

struct Machine {
    home: TempDir,
}

impl Machine {
    /// A machine whose `agy usage` runs `script`, with the private home's
    /// token file at `$T` and its log directory at `$L`.
    fn new(script: &str) -> Self {
        let machine = Machine {
            home: TempDir::new().unwrap(),
        };
        machine.stub(script);
        machine
    }

    fn stub(&self, script: &str) {
        let path = self.home.path().join("agy");
        fs::write(
            &path,
            format!(
                "#!/bin/sh\n[ \"$*\" = \"usage --json\" ] || exit 9\n\
                 T=\"$HOME/.gemini/antigravity-cli/antigravity-oauth-token\"\n\
                 L=\"$HOME/.gemini/antigravity-cli/log\"\nmkdir -p \"$L\"\n{script}\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(self.home.path().join("usage.json"), USAGE).unwrap();
    }

    fn live(&self) -> PathBuf {
        self.home
            .path()
            .join(".gemini/antigravity-cli/antigravity-oauth-token")
    }

    fn sign_in(&self, email: &str, refresh: &str) {
        fs::create_dir_all(self.live().parent().unwrap()).unwrap();
        fs::write(
            self.live(),
            format!(
                r#"{{"token":{{"access_token":"at","refresh_token":"{refresh}","expiry":"2020-01-01T00:00:00Z"}},"auth_method":"consumer","id_token_email":"{email}"}}"#
            ),
        )
        .unwrap();
    }

    fn swapd(&self, args: &[&str]) -> Value {
        let mut cmd = Command::cargo_bin("swapd").unwrap();
        let out = cmd
            .env_clear()
            .env("HOME", self.home.path())
            .env("PATH", "/usr/bin:/bin")
            .env("SWAPD_HOME", self.home.path().join("swapd"))
            .env("SWAPD_SECRETS", "file")
            .env("SWAPD_LIVE_STORE", "file")
            .env("SWAPD_ANTIGRAVITY_CLI", self.home.path().join("agy"))
            .env("FIXTURE", self.home.path().join("usage.json"))
            .env("GEMINI_API_KEY", "must-not-reach-the-cli")
            .args(["--json", "--provider", "antigravity"])
            .args(args)
            .assert()
            .success();
        serde_json::from_slice(&out.get_output().stdout).unwrap()
    }
}

fn files_holding(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_holding(&path, needle));
        } else if fs::read_to_string(&path).is_ok_and(|text| text.contains(needle)) {
            found.push(path);
        }
    }
    found
}

#[test]
fn an_account_is_measured_as_itself_and_its_token_does_not_stay_behind() {
    // Answers only for the account it was handed, with no API key in reach.
    let machine = Machine::new(
        r#"grep -q rt-a "$T" && [ -z "$GEMINI_API_KEY" ] && [ -n "$SSH_CONNECTION" ] && cat "$FIXTURE""#,
    );
    machine.sign_in("a@example.com", "rt-a");
    assert_eq!(machine.swapd(&["add"])["email"], "a@example.com");
    // Signed in as someone else since: slot 1 is still measured as itself.
    machine.sign_in("b@example.com", "rt-b");

    let list = machine.swapd(&["refresh"]);
    let account = &list["providers"][0]["accounts"][0];
    assert_eq!(account["usageStatus"], "ok", "{list}");
    assert_eq!(account["windows"][0]["kind"], "7d");
    assert_eq!(account["windows"][1]["kind"], "5h");
    assert!(
        files_holding(&machine.home.path().join("swapd/antigravity"), "rt-a").is_empty(),
        "the private home keeps no credential"
    );
}

#[test]
fn switch_replaces_the_live_login() {
    let machine = Machine::new(r#"cat "$FIXTURE""#);
    machine.sign_in("a@example.com", "rt-a");
    machine.swapd(&["add"]);
    machine.sign_in("b@example.com", "rt-b");
    machine.swapd(&["add"]);
    machine.swapd(&["switch", "1"]);
    let live: Value = serde_json::from_str(&fs::read_to_string(machine.live()).unwrap()).unwrap();
    assert_eq!(live["id_token_email"], "a@example.com");
    assert_eq!(live["token"]["refresh_token"], "rt-a");
    assert_eq!(machine.swapd(&["list"])["providers"][0]["activeSlot"], 1);
}

/// The CLI says "Please sign in" for a revoked login and for a machine that is
/// offline alike; only the first may ask the user to sign in again.
#[test]
fn only_a_refused_refresh_token_asks_for_a_new_login() {
    let offline = r#"echo 'token refresh failed due to network error: dial tcp' > "$L/cli.log"; echo 'Error: Please sign in to view account usage.' >&2; exit 1"#;
    let machine = Machine::new(offline);
    machine.sign_in("a@example.com", "rt-a");
    machine.swapd(&["add"]);
    let account = machine.swapd(&["refresh"])["providers"][0]["accounts"][0].clone();
    assert_ne!(account["usageStatus"], "relogin-required", "{account}");
    assert_ne!(account["usageStatus"], "token-expired", "{account}");

    machine.stub(
        r#"echo 'token refresh failed: oauth2: "invalid_grant" "Bad Request"' > "$L/cli.log"; echo 'Error: Please sign in to view account usage.' >&2; exit 1"#,
    );
    let account = machine.swapd(&["refresh", "--slot", "1"])["providers"][0]["accounts"][0].clone();
    assert_eq!(account["usageStatus"], "relogin-required", "{account}");
}
