//! Finding `agy`, and running it as one account.
//!
//! The CLI takes its login from the keychain every client shares, unless it
//! believes it runs over SSH: then it reads a file under `$HOME`. So a usage
//! read gives it a home of its own with that account's login in the file, and
//! the live login is neither read nor moved.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::core::store::FileLock;
use crate::driver::antigravity::live::{self, APP_DIR, TOKEN_FILE};
use crate::driver::fsutil::{create_private_dir_all, is_executable, write_private_file};
use crate::driver::{DriverError, Env, Login};
use crate::errors::ErrorCode;

pub const CLI_OVERRIDE_ENV: &str = "SWAPD_ANTIGRAVITY_CLI";

/// A read takes about four seconds (measured on 1.5.25).
const TIMEOUT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(50);

/// Variables that make the CLI bypass the Google login it is handed.
const AUTH_OVERRIDE_ENV_VARS: [&str; 9] = [
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GCLOUD_PROJECT",
    "GEMINI_HOME",
];

/// `SWAPD_ANTIGRAVITY_CLI`, else the copy Infinitus keeps current, else `agy`
/// on `PATH`, else where its installer puts it (the daemon's launchd `PATH`
/// has no `~/.local/bin`). Infinitus's copy comes first because `agy usage`
/// needs 1.5.22 and a copy on `PATH` can be any age.
///
/// An override that is not executable answers `None`, as the Claude driver's
/// does: naming a binary is a statement about which one to run.
pub fn resolve(env: &Env) -> Option<PathBuf> {
    if let Some(explicit) = env.vars.get(CLI_OVERRIDE_ENV).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(explicit);
        return is_executable(&path).then_some(path);
    }
    let home = crate::driver::gemini::paths::home(env).ok();
    let name = if cfg!(windows) { "agy.exe" } else { "agy" };
    let on_path = env.vars.get("PATH").and_then(|path| {
        std::env::split_paths(path)
            .map(|dir| dir.join(name))
            .find(|p| is_executable(p))
    });
    home.as_deref()
        .and_then(infinitus_copy)
        .or(on_path)
        .or_else(|| {
            home.map(|h| h.join(".local").join("bin").join(name))
                .filter(|p| is_executable(p))
        })
}

/// `~/.infinitus/tools/antigravity-acp/<platform>/versions/<id>/antigravity`,
/// the id being what `active.json` beside `versions` names.
fn infinitus_copy(home: &Path) -> Option<PathBuf> {
    let root = home
        .join(".infinitus")
        .join("tools")
        .join("antigravity-acp");
    let name = if cfg!(windows) {
        "antigravity.exe"
    } else {
        "antigravity"
    };
    fs::read_dir(root).ok()?.flatten().find_map(|platform| {
        let dir = platform.path();
        let active: Value =
            serde_json::from_str(&fs::read_to_string(dir.join("active.json")).ok()?).ok()?;
        let id = active.get("releaseId")?.as_str()?;
        let path = dir.join("versions").join(id).join(name);
        is_executable(&path).then_some(path)
    })
}

/// What one `agy usage` came to.
pub enum Run {
    /// It answered: its stdout, and the login as the CLI left it.
    Answered { stdout: String, login: Login },
    /// Google refused the login's refresh token.
    Refused,
}

/// The token file, gone again when the run is over however it ended: the
/// secret store is where a slot's login lives.
struct Seeded(PathBuf);

impl Drop for Seeded {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Run `agy usage --json` as `login`.
///
/// The home is kept between runs, one per account: it holds the CLI's
/// installation id, and a fresh one each time would show Google a new machine
/// every few minutes.
pub fn run_usage(env: &Env, login: &Login) -> Result<Run, DriverError> {
    let cli = resolve(env).ok_or(DriverError::NotInstalled)?;
    let email =
        live::email(login).ok_or_else(|| DriverError::Invalid("no identity".to_string()))?;
    let key = hex::encode(&Sha256::digest(email.to_lowercase().as_bytes())[..8]);
    let root = env.home.join("antigravity");
    let home = root.join(&key);
    let app = home.join(".gemini").join(APP_DIR);
    create_private_dir_all(&app)?;
    let _lock = FileLock::acquire(&home, TIMEOUT).map_err(|e| match e.code {
        ErrorCode::Locked => DriverError::Locked(e.message),
        _ => DriverError::Http("usage: home lock".to_string()),
    })?;

    let token = app.join(TOKEN_FILE);
    let _seeded = Seeded(token.clone());
    write_private_file(&token, &login.bytes)?;
    // Only this run's log is evidence about this run.
    let logs = app.join("log");
    let _ = fs::remove_dir_all(&logs);

    // Files, not pipes: a child the CLI leaves behind would hold a pipe open.
    let (out, err) = (home.join("usage.out"), home.join("usage.err"));
    let mut child = Command::new(cli)
        .args(["usage", "--json"])
        .current_dir(&home)
        .env_clear()
        .envs(
            env.vars
                .iter()
                .filter(|(key, _)| !AUTH_OVERRIDE_ENV_VARS.contains(&key.as_str())),
        )
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("SSH_CONNECTION", "127.0.0.1 0 127.0.0.1 0")
        .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true")
        .stdin(Stdio::null())
        .stdout(fs::File::create(&out)?)
        .stderr(fs::File::create(&err)?)
        .spawn()?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() >= TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DriverError::Http("usage: timeout".to_string()));
        }
        std::thread::sleep(POLL);
    };

    let stdout = fs::read_to_string(&out).unwrap_or_default();
    let stderr = fs::read_to_string(&err).unwrap_or_default();
    if status.success() {
        let bytes = fs::read_to_string(&token)
            .ok()
            .filter(|bytes| {
                let renewed = Login {
                    bytes: bytes.clone(),
                };
                renewed.is_renewable() && live::email(&renewed).is_some()
            })
            .unwrap_or_else(|| login.bytes.clone());
        return Ok(Run::Answered {
            stdout,
            login: Login { bytes },
        });
    }
    if stderr.contains("unexpected argument \"usage\"") {
        return Err(DriverError::Unsupported(
            "this antigravity cli is too old to report usage; 1.5.22 is the first that can",
        ));
    }
    // "Please sign in" is also what a machine that is offline reads once the
    // access token has run out, so only the refusal the CLI logged counts.
    if log_says_refused(&logs) {
        return Ok(Run::Refused);
    }
    Err(DriverError::Http(
        "usage: antigravity cli failed".to_string(),
    ))
}

fn log_says_refused(logs: &Path) -> bool {
    fs::read_dir(logs).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            fs::read(entry.path()).is_ok_and(|bytes| {
                let text = String::from_utf8_lossy(&bytes);
                text.contains("token refresh failed") && text.contains("invalid_grant")
            })
        })
    })
}
