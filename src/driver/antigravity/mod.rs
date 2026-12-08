//! The Antigravity driver (Google's `agy` CLI, signed in with a Google
//! account).
//!
//! `live` reads and replaces the one login every Antigravity client on the
//! machine shares, `cli` finds `agy` and runs it as one account in a private
//! home, `usage` maps what `agy usage` answers. Every request Google sees is
//! the CLI's own: swapd never sends an Antigravity token anywhere itself.

pub mod cli;
pub mod live;
pub mod usage;

use std::path::PathBuf;

use crate::driver::{
    Caps, Driver, DriverError, Env, Identity, IgniteFailure, IgniteOutcome, Login, OauthStart,
    RunProfile, Usage,
};

pub struct AntigravityDriver {
    pub(crate) store: live::Store,
    /// `usage` and `refresh` are handed a login and no environment, and both
    /// run the CLI.
    env: Env,
}

impl AntigravityDriver {
    pub fn new(store: live::Store, env: Env) -> Self {
        Self { store, env }
    }

    pub fn default_for_platform(env: &Env) -> Self {
        Self::new(live::Store::from_env(env), env.clone())
    }
}

impl Driver for AntigravityDriver {
    fn id(&self) -> &'static str {
        "antigravity"
    }
    fn installed(&self, env: &Env) -> Option<PathBuf> {
        cli::resolve(env)
    }
    fn read_live(&self, env: &Env) -> Result<Login, DriverError> {
        self.store.read(env)
    }
    fn write_live(&self, env: &Env, login: &Login) -> Result<(), DriverError> {
        self.store.write(env, login)
    }
    fn identity(&self, login: &Login) -> Result<Identity, DriverError> {
        self.identity_offline(login)
            .ok_or_else(|| DriverError::Invalid("no identity".to_string()))
    }
    fn identity_offline(&self, login: &Login) -> Option<Identity> {
        Some(Identity {
            email: live::email(login)?,
            organization_uuid: String::new(),
            organization_name: String::new(),
            plan: None,
            uuid: None,
        })
    }
    /// Never stated. A Google refresh token is not single-use, so there is no
    /// generation order for the collector to protect, and the CLI renews the
    /// access token by itself at its next start: stating the hour it lasts
    /// would call the live login of an idle account expired.
    fn expires_at(&self, _login: &Login) -> Option<f64> {
        None
    }
    /// Asked only once `usage` has seen the login refused: a run that gets
    /// through returns what the CLI renewed, a second refusal is the verdict.
    fn refresh(&self, login: &Login) -> Result<Login, DriverError> {
        match cli::run_usage(&self.env, login)? {
            cli::Run::Answered { login, .. } => Ok(login),
            cli::Run::Refused => Err(DriverError::TokenDead),
        }
    }
    fn usage(&self, login: &Login) -> Result<Usage, DriverError> {
        match cli::run_usage(&self.env, login)? {
            cli::Run::Answered { stdout, .. } => usage::parse(&stdout, now()),
            cli::Run::Refused => Err(DriverError::NeedsRefresh),
        }
    }
    fn ignite(&self, _: &Env, _: u32, _: &Login) -> Result<IgniteOutcome, IgniteFailure> {
        Err(DriverError::Unsupported("antigravity cannot ignite an account").into())
    }
    fn run_profile(&self, _: &Env, _: u32, _: &Login) -> Result<RunProfile, DriverError> {
        Err(DriverError::Unsupported("antigravity has no run profiles"))
    }
    fn commit_profile(&self, _: &Env, _: u32, _: &Login) -> Result<(), DriverError> {
        Ok(())
    }
    /// The private home a usage read runs in keeps no credential between runs
    /// (`cli::run_usage`), so there is nothing of a slot's to forget or move.
    fn forget_profile(&self, _: &Env, _: u32) -> Result<(), DriverError> {
        Ok(())
    }
    fn relocate_profile(&self, _: &Env, _: u32, _: u32) -> Result<(), DriverError> {
        Ok(())
    }
    fn live_config_text(&self, _: &Env) -> Result<Option<String>, DriverError> {
        Ok(None)
    }
    fn capabilities(&self) -> Caps {
        Caps {
            ignite: false,
            add_token: false,
            add_oauth: false,
            prefer: true,
            refresh: true,
            run: false,
            reset: false,
        }
    }
    /// Antigravity signs itself in; swapd captures what it stored (`add`).
    fn oauth_begin(&self, _env: &Env) -> Result<OauthStart, DriverError> {
        Err(DriverError::Unsupported(
            "antigravity has no browser sign-in",
        ))
    }
    fn can_activate(&self, login: &Login) -> Result<(), DriverError> {
        if login.is_renewable() {
            return Ok(());
        }
        Err(DriverError::Invalid(
            "antigravity login has no refresh token".to_string(),
        ))
    }
    fn is_api_key(&self, _login: &Login) -> bool {
        false
    }
}

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}
