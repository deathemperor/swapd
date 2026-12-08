//! The provider `Driver` trait, its supporting types, and the registry the
//! verbs resolve a provider through.

pub mod antigravity;
pub mod claude;
pub mod fsutil;
pub mod gemini;
pub mod http_auth;
pub mod lockdir;
pub mod marker;

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use crate::contract::ResetKind;
use crate::errors::{ErrorCode, SwapdError};
use crate::paths::Home;

/// The CLI's credential blob, opaque to core.
pub struct Login {
    pub bytes: String,
}

/// Keys naming the refresh token in the envelopes swapd itself writes (the
/// Claude envelope is Claude Code's blob plus `oauthAccount`; the Gemini
/// envelope is `{oauth_creds, google_account}`; Antigravity's is the CLI's
/// own `{token, …}`), so reading them is core reading its own format, not a
/// provider's token.
const REFRESH_TOKEN_POINTERS: [&str; 3] = [
    "/claudeAiOauth/refreshToken",
    "/oauth_creds/refresh_token",
    "/token/refresh_token",
];

impl Login {
    /// The envelope's non-empty refresh token, when it carries one.
    ///
    /// A refresh token is the one member that survives an access-token
    /// refresh, which is what makes it the identity of a stored login across
    /// generations — and what makes its ABSENCE terminal: without it there is
    /// nothing to spend on a renewal, so no pass can ever make the login work
    /// again.
    fn refresh_token(&self) -> Option<String> {
        let value = serde_json::from_str::<serde_json::Value>(&self.bytes).ok()?;
        REFRESH_TOKEN_POINTERS
            .iter()
            .find_map(|pointer| value.pointer(pointer).and_then(|v| v.as_str()))
            .filter(|token| !token.is_empty())
            .map(str::to_string)
    }

    /// Whether this login can ever be renewed: it carries a refresh token.
    ///
    /// `false` is terminal, not transient. A live store blanked to
    /// `{"accessToken":"","refreshToken":"","expiresAt":0}` (observed
    /// 2026-09-13, Claude Code logged out under swapd) is expired on every
    /// pass and refreshable on none, so reporting it as merely "expired" asks
    /// the user to wait for a retry that can never succeed.
    ///
    /// API-key logins carry no refresh token either and are not broken by it;
    /// callers ask `is_api_key` first (`credential_sentinel` does).
    pub fn is_renewable(&self) -> bool {
        self.refresh_token().is_some()
    }

    /// The refresh token's sha256 when the envelope carries one, else the
    /// sha256 of the raw bytes; empty bytes fingerprint to "".
    pub fn fingerprint(&self) -> String {
        if let Some(token) = self.refresh_token() {
            return format!("sha256:{}", hex::encode(Sha256::digest(token.as_bytes())));
        }
        if self.bytes.trim().is_empty() {
            return String::new();
        }
        format!(
            "sha256-full:{}",
            hex::encode(Sha256::digest(self.bytes.as_bytes()))
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    pub email: String,
    pub organization_uuid: String,
    pub organization_name: String,
    pub plan: Option<String>,
    pub uuid: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Usage {
    pub windows: Vec<crate::contract::Window>,
    pub fetched_at: f64,
    /// The account's banked limit resets, when the provider reports any.
    pub resets: Option<ResetBank>,
}

/// The provider's own account of an account's banked limit resets (Claude's
/// `cedar_ember` block), kept as reported so a later `list` can judge it
/// against its own clock. Stored beside the windows; no secret in it.
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ResetBank {
    pub at_limit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_grant_id: Option<String>,
    /// RFC 3339, when a reset was spent recently.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_until: Option<String>,
    pub grants: Vec<ResetGrant>,
}

#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ResetGrant {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub resets_left: u32,
    pub resets_total: u32,
    /// RFC 3339; a grant past it is over whatever `resets_left` says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<String>,
    pub paused: bool,
    pub usable_now: bool,
    /// The grant spends only while the account is at a limit.
    pub use_requires_limit: bool,
    /// What a reset from this grant refills (`session`, `weekly`, `fable`,
    /// `full`), judged the way Claude's CLI does; `None` on a bank stored
    /// before kinds were read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The provider's word for why the grant cannot be spent now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

/// The order Claude's `/reset` lists kinds in; an unknown kind goes last.
const KIND_ORDER: [&str; 4] = ["session", "weekly", "fable", "full"];

impl ResetBank {
    /// What a caller may do with the bank at `now`: the live grants' counts,
    /// the grant the provider spends next and the hold on spending it. `None`
    /// when no grant is live, so an account without resets carries no block.
    pub fn view(&self, now: f64) -> Option<crate::contract::Resets> {
        use crate::contract::{ResetHold, ResetHoldReason, Resets};
        let live: Vec<&ResetGrant> = self
            .grants
            .iter()
            .filter(|g| {
                !g.paused
                    && !g
                        .ends_at
                        .as_deref()
                        .and_then(parse_ts)
                        .is_some_and(|t| t <= now)
            })
            .collect();
        if live.is_empty() {
            return None;
        }
        let available = live.iter().map(|g| g.resets_left).sum();
        let total = live.iter().map(|g| g.resets_total).sum();
        let next = self
            .next_grant_id
            .as_deref()
            .and_then(|id| live.iter().find(|g| g.id == id))
            .copied();
        let shown = next.unwrap_or(live[0]);
        let cooling = self
            .cooldown_until
            .as_deref()
            .filter(|s| parse_ts(s).is_some_and(|t| t > now));
        // Nothing left is not held: there is nothing to hold.
        let hold = match next {
            _ if available == 0 => None,
            None => Some(ResetHold {
                reason: ResetHoldReason::Blocked,
                until: None,
            }),
            Some(_) if cooling.is_some() => Some(ResetHold {
                reason: ResetHoldReason::Cooldown,
                until: cooling.map(str::to_string),
            }),
            Some(g) if !g.usable_now => Some(ResetHold {
                reason: if g.use_requires_limit && !self.at_limit {
                    ResetHoldReason::NotAtLimit
                } else {
                    ResetHoldReason::Blocked
                },
                until: None,
            }),
            Some(_) => None,
        };
        Some(Resets {
            available,
            total,
            next_grant_id: next.map(|g| g.id.clone()),
            label: shown.label.clone(),
            ends_at: shown.ends_at.clone(),
            hold,
            kinds: self.kinds(&live, cooling),
        })
    }

    /// The live grants by kind. A kind's reset is its first grant the
    /// provider calls usable now — the one the CLI's `/reset` claims, which
    /// need not be `next_grant_id`.
    fn kinds(&self, live: &[&ResetGrant], cooling: Option<&str>) -> Vec<ResetKind> {
        use crate::contract::{ResetHold, ResetHoldReason};
        let mut kinds: Vec<ResetKind> = Vec::new();
        for g in live {
            let Some(kind) = g.kind.as_deref() else {
                continue;
            };
            if kinds.iter().any(|k| k.kind == kind) {
                continue;
            }
            let grants: Vec<&ResetGrant> = live
                .iter()
                .filter(|g| g.kind.as_deref() == Some(kind))
                .copied()
                .collect();
            let available = grants.iter().map(|g| g.resets_left).sum();
            let target = grants.iter().find(|g| g.usable_now && g.resets_left > 0);
            let shown = target
                .or_else(|| grants.iter().find(|g| g.resets_left > 0))
                .unwrap_or(&grants[0]);
            let hold = match target {
                _ if available == 0 => None,
                _ if cooling.is_some() => Some(ResetHold {
                    reason: ResetHoldReason::Cooldown,
                    until: cooling.map(str::to_string),
                }),
                Some(_) => None,
                None => Some(ResetHold {
                    reason: if shown.unavailable_reason.as_deref() == Some("needs_limit")
                        || (shown.use_requires_limit && !self.at_limit)
                    {
                        ResetHoldReason::NotAtLimit
                    } else {
                        ResetHoldReason::Blocked
                    },
                    until: None,
                }),
            };
            kinds.push(ResetKind {
                kind: kind.to_string(),
                available,
                total: grants.iter().map(|g| g.resets_total).sum(),
                next_grant_id: target.map(|g| g.id.clone()),
                label: shown.label.clone(),
                ends_at: shown.ends_at.clone(),
                hold,
            });
        }
        let rank = |k: &ResetKind| {
            KIND_ORDER
                .iter()
                .position(|o| *o == k.kind)
                .unwrap_or(KIND_ORDER.len())
        };
        kinds.sort_by_key(rank);
        kinds
    }
}

/// An RFC 3339 instant as unix seconds; `None` for anything else.
fn parse_ts(s: &str) -> Option<f64> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|t| t.unix_timestamp() as f64)
}

/// What the provider answered a reset claim with: `reset` when it spent one;
/// otherwise its own word for the refusal (`already_used`, `not_limited`,
/// `cooldown`, `ineligible`, `unavailable`).
#[derive(Debug, Clone, PartialEq)]
pub struct ResetOutcome {
    pub result: String,
}

#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    #[error("provider not installed")]
    NotInstalled,
    #[error("no login")]
    NoLogin,
    #[error("keychain unavailable")]
    KeychainUnavailable,
    #[error("token dead")]
    TokenDead,
    /// The access token is expired (or the server says so). A driver never
    /// refreshes on its own — a Claude refresh token is single-use, so a
    /// refresh whose result the caller cannot persist burns the lineage. The
    /// caller refreshes, persists, and retries.
    #[error("login needs refresh")]
    NeedsRefresh,
    #[error("throttled")]
    Throttled { retry_after: Option<f64> },
    #[error("{0}")]
    Locked(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Http(String),
    #[error("{0}")]
    Unsupported(&'static str),
    #[error("{0}")]
    Invalid(String),
}

impl From<DriverError> for SwapdError {
    fn from(err: DriverError) -> Self {
        match err {
            DriverError::NotInstalled => {
                SwapdError::new(ErrorCode::ProviderNotInstalled, "provider not installed")
            }
            DriverError::NoLogin => SwapdError::new(ErrorCode::NoSuchSlot, "no login"),
            DriverError::KeychainUnavailable => {
                SwapdError::new(ErrorCode::KeychainUnavailable, "keychain unavailable")
            }
            DriverError::TokenDead => SwapdError::new(ErrorCode::TokenDead, "token dead"),
            DriverError::NeedsRefresh => {
                SwapdError::new(ErrorCode::RefreshDenied, "login needs refresh")
            }
            DriverError::Throttled { .. } => SwapdError::new(ErrorCode::Http, "throttled"),
            DriverError::Locked(s) => SwapdError::new(ErrorCode::Locked, s),
            DriverError::Io(e) => SwapdError::new(ErrorCode::Io, e.to_string()),
            DriverError::Http(s) => SwapdError::new(ErrorCode::Http, s),
            DriverError::Unsupported(s) => SwapdError::new(ErrorCode::Unsupported, s),
            DriverError::Invalid(s) => SwapdError::new(ErrorCode::InvalidInput, s),
        }
    }
}

/// The process environment a driver operates under: swapd's home dir plus
/// the process env captured once at startup.
#[derive(Clone)]
pub struct Env {
    pub home: PathBuf,
    pub vars: HashMap<String, String>,
}

impl Env {
    /// `SWAPD_SHADOW=1`: another tool (cswap, during phase 1) owns the live
    /// login and the refresh grants. A refresh token is single-use, so a
    /// refresh swapd made would kill that tool's copy; in shadow the
    /// collector never refreshes and never writes the live store, and every
    /// verb that would (`switch`, `auto`, `ignite`, `run`, `rotate`) is
    /// refused. `list`, `refresh` and `import` still work, read-only toward
    /// the endpoint: an expired credential reads `token-expired` until the
    /// next import brings the owner's rotation.
    pub fn shadow(&self) -> bool {
        shadow_flag(self.vars.get("SWAPD_SHADOW").map(String::as_str))
    }

    /// Snapshot the process environment.
    ///
    /// `vars_os`, not `vars`: the latter PANICS on a value that is not valid
    /// Unicode (a Latin-1 `LESS_TERMCAP_*`, a `PWD` left over from a renamed
    /// directory), and this runs before the verb dispatch — so one such
    /// variable would replace every `--json` envelope with a Rust panic on
    /// stderr and exit 101. A pair swapd cannot read is a pair swapd cannot use
    /// anyway, so it is dropped.
    pub fn current(home: &Home) -> Env {
        Env {
            home: home.root.clone(),
            vars: std::env::vars_os()
                .filter_map(|(key, value)| {
                    Some((key.into_string().ok()?, value.into_string().ok()?))
                })
                .collect(),
        }
    }
}

/// Reads a run profile's credential back after the child exits (see
/// `RunProfile::read_back`).
/// The `SWAPD_SHADOW` values that mean on (`Env::shadow`).
pub fn shadow_flag(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true"))
}

pub type ReadBack = Box<dyn Fn() -> Result<Option<Login>, DriverError> + Send>;

/// What one `ignite` run produced.
///
/// The rotation and the exit code are independent: the CLI refreshes its token
/// early in a run and can still fail the request afterwards (no network, a
/// server error, a bad prompt), so a non-zero exit routinely carries a rotation.
/// Both are reported so the caller can persist the credential *first* and only
/// then decide what a failed run means — dropping the rotation would leave the
/// slot holding a refresh token the server has already spent, and the next
/// refresh of it comes back `invalid_grant`, which reads as a dead account.
pub struct IgniteOutcome {
    /// The child's exit status. Zero is a successful ignite; non-zero is the
    /// caller's to report, after it has persisted `rotated`.
    pub exit_code: i32,
    /// The credential the CLI rotated to while running, if it did.
    pub rotated: Option<Login>,
}

/// An ignite that produced no exit status at all, and whatever rotation the
/// attempt had already made.
///
/// The same reasoning as `IgniteOutcome`, one step further: a rotation is not
/// only independent of the exit code, it is independent of there *being* one.
/// A driver that refreshes before its request and then fails that request for
/// an unrelated reason (a 500, a timeout) holds a credential the server has
/// already issued — so the error travels with it rather than in place of it,
/// and the caller persists before it reports.
pub struct IgniteFailure {
    pub error: DriverError,
    /// A rotation the failed attempt made, if any. The caller persists it
    /// exactly as it persists `IgniteOutcome::rotated`.
    pub rotated: Option<Login>,
}

/// So a driver's `?` on an ordinary `DriverError` still reads as one: nothing
/// was rotated unless the driver says so.
impl From<DriverError> for IgniteFailure {
    fn from(error: DriverError) -> Self {
        IgniteFailure {
            error,
            rotated: None,
        }
    }
}

impl From<std::io::Error> for IgniteFailure {
    fn from(error: std::io::Error) -> Self {
        DriverError::from(error).into()
    }
}

/// By hand, and not derived through `Login`: a test's `unwrap` prints this, and
/// `Login` holds the credential. Whether there IS a rotation is the part a
/// reader needs; its bytes are not.
impl fmt::Debug for IgniteFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IgniteFailure")
            .field("error", &self.error)
            .field("rotated", &self.rotated.is_some())
            .finish()
    }
}

/// Per-slot environment for `run`/`ignite`: env overrides plus a working
/// dir, with a cleanup hook that runs on drop (e.g. removing a temp dir).
pub struct RunProfile {
    /// Variables to set on the child.
    pub env: Vec<(String, String)>,
    /// Variables to *remove* from the child. `env` can only add, and some
    /// variables are dangerous precisely when inherited — an exported API key
    /// makes the CLI bypass the account this profile selects (see the Claude
    /// driver's `AUTH_OVERRIDE_ENV_VARS`).
    pub unset: Vec<String>,
    /// The profile's own directory. Nothing *runs* in it — `ignite` uses an
    /// empty cwd of swapd's own and `run` inherits the user's — so it is what a
    /// caller reports rather than what it runs in: `run` names it when a
    /// rotation is stranded there.
    pub dir: PathBuf,
    /// Reads the profile's credential back after the child exits, answering
    /// `Some(login)` when the CLI rotated it in place.
    ///
    /// The CLI refreshes its own token as it runs and writes the new generation
    /// into the profile, where nothing else would ever see it: a caller that
    /// does not read it back leaves the slot's stored login one generation
    /// behind, and Claude refresh tokens are single-use, so the stale one is
    /// already spent.
    pub read_back: Option<ReadBack>,
    cleanup: Option<Box<dyn FnOnce() + Send>>,
}

impl RunProfile {
    /// A profile that outlives the run: the Claude driver's per-slot profile
    /// directories persist (they hold the slot's credential and its copied
    /// customizations), so there is nothing to clean up. A driver whose profile
    /// is a temp dir sets `cleanup` instead.
    pub fn new(env: Vec<(String, String)>, unset: Vec<String>, dir: PathBuf) -> Self {
        Self {
            env,
            unset,
            dir,
            read_back: None,
            cleanup: None,
        }
    }
}

impl Drop for RunProfile {
    fn drop(&mut self) {
        if let Some(f) = self.cleanup.take() {
            f()
        }
    }
}

/// What a driver supports, so callers can gate verbs on capability rather
/// than on provider identity.
#[derive(Debug, Clone, PartialEq)]
pub struct Caps {
    pub ignite: bool,
    pub add_token: bool,
    pub add_oauth: bool,
    pub prefer: bool,
    pub refresh: bool,
    pub run: bool,
    /// The provider banks limit resets an account can spend (`reset`).
    pub reset: bool,
}

/// A browser sign-in that has been started but not yet redeemed.
///
/// The listener is the caller's: a socket is the same socket whatever the
/// provider, and `add-oauth` wants one shape of refusal when the port is
/// taken. What is the driver's is the URL to open, the `state` that proves a
/// callback belongs to *this* attempt, and the redemption — which holds the
/// PKCE verifier, so the verifier lives in a closure for the length of one
/// command and is never written anywhere.
pub struct OauthStart {
    /// The loopback port to listen on. Not the caller's choice: a redirect the
    /// provider's client registration does not name is refused by its
    /// authorization server.
    pub port: u16,
    pub url: String,
    pub state: String,
    pub redeem: OauthRedeem,
}

/// The second half of a browser sign-in: the authorization code in, the
/// credential out. `FnOnce` because the code is single-use.
pub type OauthRedeem = Box<dyn FnOnce(&str) -> Result<Login, DriverError> + Send>;

pub trait Driver: Send + Sync {
    fn id(&self) -> &'static str; // "claude"
    /// The CLI on this machine, as *this* environment would resolve it.
    ///
    /// Takes the `Env` rather than reading the process's, so the answer a
    /// status verb prints is the answer a run would get. The two used to be
    /// separate reads that agreed only because `Env::current` captures the
    /// process env.
    fn installed(&self, env: &Env) -> Option<PathBuf>;
    /// The CLI's live login for the current environment.
    fn read_live(&self, env: &Env) -> Result<Login, DriverError>;
    /// The same read, but fenced against the CLI ITSELF writing mid-read.
    ///
    /// `engine.lock` fences swapd's own writers; it says nothing about the CLI,
    /// whose `/login` can write its credential store and its config in two
    /// steps. A reader that lands between them sees one account's credential
    /// beside another's identity — the torn pair the collector must never
    /// adopt. A driver whose CLI has locks takes them here, briefly; the
    /// default is `read_live`, which is the right answer for a provider that
    /// has none. `DriverError::Locked` means the CLI holds them: the caller
    /// degrades (serves from the store) rather than waits.
    fn read_live_locked(&self, env: &Env) -> Result<Login, DriverError> {
        self.read_live(env)
    }
    /// Replace it, under the CLI's own locks; preserve state the login
    /// does not own (Claude: MCP OAuth tokens, non-account config).
    fn write_live(&self, env: &Env, login: &Login) -> Result<(), DriverError>;
    fn identity(&self, login: &Login) -> Result<Identity, DriverError>; // email, org, plan
    /// Who this login belongs to, *without touching the network* — `None` when
    /// the credential does not say.
    ///
    /// The collector matches the live login against a slot on every pass, and
    /// `identity()`'s remote fallback would make a status verb issue a request
    /// outside the usage table's cadence, claims and backoff. This is the
    /// question a read path is allowed to ask.
    fn identity_offline(&self, login: &Login) -> Option<Identity>;
    /// When this login's access token expires, in unix seconds, or `None` when
    /// the credential does not say.
    ///
    /// Offline and unbuffered: it answers "which of these two credentials is
    /// the later generation" (a spent refresh token must never overwrite its
    /// successor) and "is the active login past its expiry" for a slot the
    /// fetch gate kept out of this pass. `usage()`'s own expiry check keeps its
    /// refresh buffer; this one reports the stated moment.
    fn expires_at(&self, login: &Login) -> Option<f64>;
    fn refresh(&self, login: &Login) -> Result<Login, DriverError>; // TokenDead on invalid_grant
    /// windows[]; `Throttled{retry_after}` when rate-limited, `NeedsRefresh`
    /// when the login's access token is expired or the server rejects it — a
    /// driver never refreshes behind the caller's back.
    fn usage(&self, login: &Login) -> Result<Usage, DriverError>;
    /// Spend one banked limit reset (`grant_id`, from `Usage::resets`) on
    /// the organization this login belongs to. `NeedsRefresh` and `Throttled`
    /// as for `usage`; the provider's own refusal is an `Ok` outcome.
    fn reset(
        &self,
        _login: &Login,
        _organization_uuid: &str,
        _grant_id: &str,
    ) -> Result<ResetOutcome, DriverError> {
        Err(DriverError::Unsupported("reset"))
    }
    /// Make one minimal request as this login, in the slot's own run profile.
    ///
    /// `Ok` for any *normal* exit, zero or not, carrying both the exit code and
    /// any rotation the CLI made while running (see `IgniteOutcome`); the caller
    /// persists the rotation before reporting a non-zero code. Only a run that
    /// produced no exit status at all — a timeout, a signal — is `Err`, and even
    /// that carries the rotation the attempt made (see `IgniteFailure`).
    fn ignite(&self, env: &Env, slot: u32, login: &Login) -> Result<IgniteOutcome, IgniteFailure>;
    fn run_profile(&self, env: &Env, slot: u32, login: &Login) -> Result<RunProfile, DriverError>; // per-slot profile for `run`/`ignite`
    /// Record that `login` is what the caller's store now holds for this slot,
    /// after a `read_back`/`ignite` rotation has been persisted.
    ///
    /// Split from the read-back on purpose. A driver that marked the profile as
    /// it handed the rotation over would be asserting something only the caller
    /// can know — that the login was stored — and a persist that then failed
    /// would leave the mark ahead of the store, which is how the *older*
    /// generation ends up seeded over the newer one on the next run. So the
    /// caller says when, and until it does the profile keeps the rotation and
    /// offers it again.
    fn commit_profile(&self, env: &Env, slot: u32, login: &Login) -> Result<(), DriverError>;
    /// Delete whatever the slot's run profile left *outside* its directory, so
    /// `remove` can forget an account completely.
    ///
    /// A profile is not only its files: Claude Code migrates the seeded
    /// `.credentials.json` into a keychain item named after the config dir, and
    /// `remove_dir_all` never touches it. Only the driver knows that item
    /// exists, or how it is named. No default — an engine that quietly
    /// inherited "nothing to do" would leave a live credential behind for an
    /// account swapd has forgotten.
    fn forget_profile(&self, env: &Env, slot: u32) -> Result<(), DriverError>;
    /// Re-key whatever slot `from`'s run profile keeps *outside* its directory
    /// to slot `to`, before `compact` renames the directory itself.
    ///
    /// The Claude driver's keychain item is named after the config dir's
    /// exact path, so a renamed directory would otherwise start a fresh
    /// profile with no credential — and leave the old item behind under a
    /// name nothing derives any more. No default, for `forget_profile`'s
    /// reason.
    fn relocate_profile(&self, env: &Env, from: u32, to: u32) -> Result<(), DriverError>;
    /// The CLI's own config file for the live login, as text — `None` when the
    /// CLI keeps no such file or it is not there.
    ///
    /// `export --full` is a same-machine backup, and the config is the half of
    /// the login state that does not live in the credential (Claude Code's
    /// `~/.claude.json`). Where it is is the engine's business, so the question
    /// is asked here rather than by reaching into a driver's paths.
    fn live_config_text(&self, env: &Env) -> Result<Option<String>, DriverError>;
    fn capabilities(&self) -> Caps; // ignite, add_token, prefer, refresh…
    /// Begin a browser sign-in for an account that is not on this machine yet
    /// (`Caps::add_oauth`).
    ///
    /// No default: a driver cannot inherit one, because an authorize URL is a
    /// claim about a client registration only that engine holds. `Unsupported`
    /// is what a driver without one answers.
    fn oauth_begin(&self, env: &Env) -> Result<OauthStart, DriverError>;
    /// Whether this login can be made the live one at all, asked *before* any
    /// side effect.
    ///
    /// `write_live` refuses some credentials (Claude: anything that is not an
    /// OAuth object, because a managed key lives on a different axis). Learning
    /// that only from `write_live` would mean discovering it after the outgoing
    /// login had already been backed up or stashed, so `switch` asks first. No
    /// default: an engine that cannot answer would silently inherit "yes".
    fn can_activate(&self, login: &Login) -> Result<(), DriverError>;
    /// Whether this credential is a managed API key rather than a subscription
    /// login: one definition of the question for the collector's sentinel,
    /// `add`'s capture refusal, `add-token`'s kind detection and `import`'s
    /// validation, which had five spellings of it between them.
    fn is_api_key(&self, login: &Login) -> bool;
}

/// Whether `live` is provably an OLDER generation of a lineage than `stored`.
///
/// Claude's refresh tokens are single-use, so writing a spent generation over
/// its successor strands the successor: the next refresh POSTs a token the
/// endpoint has already consumed and the account reads as dead. Both the
/// collector's adopt (a `write_live` that failed after the rotation was
/// persisted) and `switch`'s back-up of the outgoing login have to ask this,
/// and one answer keeps them from drifting apart.
///
/// An unknown expiry on either side is no evidence of order, so it answers
/// `false`: the caller's normal rule (the live copy is the current one) stands
/// unless the credentials themselves say otherwise.
pub fn live_is_older(driver: &dyn Driver, live: &Login, stored: &Login) -> bool {
    match (driver.expires_at(live), driver.expires_at(stored)) {
        (Some(live), Some(stored)) => live < stored,
        _ => false,
    }
}

/// All known provider drivers, built for `env`.
///
/// The `Env` rather than the process environment: a driver holds values (which
/// live store to use, which endpoints), and the one it was built with is the
/// one the verb's context carries, so nothing can answer from a different
/// environment than the run uses.
pub fn registry(env: &Env) -> Vec<Box<dyn Driver>> {
    vec![
        Box::new(claude::live::ClaudeDriver::default_for_platform(env)),
        Box::new(gemini::GeminiDriver::default_for_platform(env)),
        Box::new(antigravity::AntigravityDriver::default_for_platform(env)),
    ]
}

pub fn by_id(id: &str, env: &Env) -> Option<Box<dyn Driver>> {
    registry(env).into_iter().find(|d| d.id() == id)
}

/// Every provider's id. The name of a driver is not a property of any
/// environment, so a caller that only needs the names (`config`, which
/// validates `<provider>.<key>`) does not have to invent an `Env` to build a
/// driver it will not use.
pub fn provider_ids() -> &'static [&'static str] {
    &["claude", "gemini", "antigravity"]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_uses_refresh_token_when_present() {
        let login = Login {
            bytes: r#"{"claudeAiOauth":{"refreshToken":"rt-abc"}}"#.to_string(),
        };
        // printf 'rt-abc' | shasum -a 256
        let expected = "sha256:27b93a106171df007491f79034d9e4b1bdc0ab5743e7494e84622e6b7616d0cb";
        assert_eq!(login.fingerprint(), expected);
    }

    #[test]
    fn fingerprint_uses_the_gemini_envelope_refresh_token() {
        let login = Login {
            bytes: r#"{"oauth_creds":{"access_token":"a1","refresh_token":"r-gem","expiry_date":1},"google_account":"you@example.com"}"#.to_string(),
        };
        let expected = format!("sha256:{}", hex::encode(Sha256::digest(b"r-gem")));
        assert_eq!(login.fingerprint(), expected);
        // An access-token-only refresh keeps the fingerprint.
        let rotated = Login {
            bytes: r#"{"oauth_creds":{"access_token":"a2","refresh_token":"r-gem","expiry_date":2},"google_account":"you@example.com"}"#.to_string(),
        };
        assert_eq!(rotated.fingerprint(), expected);
    }

    #[test]
    fn fingerprint_of_a_gemini_envelope_without_a_refresh_token_is_the_full_hash() {
        let login = Login {
            bytes: r#"{"oauth_creds":{"access_token":"a1"},"google_account":null}"#.to_string(),
        };
        assert!(login.fingerprint().starts_with("sha256-full:"));
    }

    #[test]
    fn fingerprint_full_hash_for_api_key() {
        let login = Login {
            bytes: "sk-ant-api03-fake-key".to_string(),
        };
        // printf 'sk-ant-api03-fake-key' | shasum -a 256
        let expected =
            "sha256-full:5d58c83a694002e693e2ba0c17e79804669133c1ef50a3c4269f5bed857d74fe";
        assert_eq!(login.fingerprint(), expected);
    }

    #[test]
    fn fingerprint_empty_for_empty() {
        let login = Login {
            bytes: String::new(),
        };
        assert_eq!(login.fingerprint(), "");
    }

    #[test]
    fn is_renewable_follows_the_refresh_token() {
        let claude = Login {
            bytes: r#"{"claudeAiOauth":{"accessToken":"at","refreshToken":"rt","expiresAt":0}}"#
                .to_string(),
        };
        assert!(claude.is_renewable());
        let gemini = Login {
            bytes: r#"{"oauth_creds":{"access_token":"a1","refresh_token":"r-gem"}}"#.to_string(),
        };
        assert!(gemini.is_renewable());

        // The shape the blanked keychain item had: the envelope is there, the
        // token that would renew it is not. Nothing later can fix this.
        let blanked = Login {
            bytes: r#"{"claudeAiOauth":{"accessToken":"","refreshToken":"","expiresAt":0}}"#
                .to_string(),
        };
        assert!(!blanked.is_renewable());
        // An API key and a torn envelope carry none either.
        assert!(!Login {
            bytes: "sk-ant-api03-fake-key".to_string()
        }
        .is_renewable());
        assert!(!Login {
            bytes: String::new()
        }
        .is_renewable());
    }

    #[test]
    fn provider_ids_name_the_registry() {
        let home = Home {
            root: std::path::PathBuf::from("/tmp/swapd-ids-test"),
        };
        let ids: Vec<&str> = registry(&Env::current(&home))
            .iter()
            .map(|d| d.id())
            .collect();
        assert_eq!(ids, provider_ids());
    }

    #[test]
    fn registry_holds_the_claude_driver() {
        let home = Home {
            root: std::path::PathBuf::from("/tmp/swapd-registry-test"),
        };
        let env = Env::current(&home);
        let drivers = registry(&env);
        assert_eq!(drivers.len(), 3);
        assert_eq!(drivers[0].id(), "claude");
        assert!(by_id("claude", &env).is_some());
        assert!(by_id("gemini", &env).is_some());
        assert!(by_id("codex", &env).is_none());
    }

    #[test]
    fn claude_supports_every_verb() {
        let home = Home {
            root: std::path::PathBuf::from("/tmp/swapd-caps-test"),
        };
        let caps = by_id("claude", &Env::current(&home))
            .unwrap()
            .capabilities();
        assert_eq!(
            caps,
            Caps {
                ignite: true,
                add_token: true,
                add_oauth: true,
                prefer: true,
                refresh: true,
                run: true,
                reset: true,
            }
        );
    }

    #[test]
    fn gemini_supports_every_verb_but_the_two_that_mint_a_credential() {
        let home = tempfile::TempDir::new().unwrap();
        let env = Env {
            home: home.path().to_path_buf(),
            vars: Default::default(),
        };
        let caps = by_id("gemini", &env).unwrap().capabilities();
        assert_eq!(
            caps,
            Caps {
                ignite: true,
                add_token: false,
                add_oauth: false,
                prefer: true,
                refresh: true,
                run: true,
                reset: false,
            }
        );
    }
}
