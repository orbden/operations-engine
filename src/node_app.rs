//! Hosted Node applications: one container per application (R4).
//!
//! `node.deployApp` takes the server artifact of a `node.build` (with
//! `server: true`), installs its production dependencies from the lockfile in
//! a throw-away sandbox, starts the application in its own container on its
//! own network, waits until the container's health check passes, points the
//! domain's ingress route at it and checks that the ingress reaches it. A
//! failure at any step puts the previous container and route back; nothing
//! half-done stays. `node.appStatus` reads the container state, and
//! `node.restartApp` / `node.removeApp` act on it.
//!
//! The container runs as the site's non-root identity with all capabilities
//! dropped, `no-new-privileges`, a read-only root file system (the release is
//! mounted read-only; only `/tmp` and the application's data directory are
//! writable), memory and PID limits and bounded logs. It publishes no host
//! port and shares a network only with the ingress. The command is fixed by
//! the adapter (`node ./dist/server/entry.mjs` for `astro-node`); a request
//! never supplies a command. A `laravel-rust` application is the compiled
//! binary of a `node.build` with `kind: "rust"`: no install step, the release
//! is the artifact as it is, `storage/` is the writable data mount, and a
//! deploy can run `./app migrate --force` first (before the old container
//! steps aside), start a queue worker and a scheduler as companion containers
//! of the same release, and join the managed stack's backend network to reach
//! the database. Secrets travel only in the request file and a
//! root-only env file that is deleted once the container exists; they are
//! never in argv, logs, the response or the journal.

use crate::{
    compose,
    docker_resource::ImageReference,
    error::ErrorCode,
    filesystem::ManagedRoot,
    ingress::{self, ConfigHash, HashGuard, RouteTarget},
    mutation::preflight,
    node_build::{
        ARTIFACT_LIMITS, Copied, CopyRules, copy_tree, exited_ok, root_owner, sandbox_run_args,
        skip_nothing,
    },
    node_ingress::{self, APP_PORT},
    node_pm::PackageManager,
    process::{
        self, CancellationToken, ProcessLimits, ProcessOutput, ProcessRequest,
        SubprocessDiagnostics,
    },
    site::{Domain, SiteRelativePath, TrustedRoot},
    transaction::{
        IdempotencyKey, RequestId,
        audit::{self, AuditRecord},
        state::{self, TransactionStatus},
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub mod site_clone;

pub const DEPLOY: &str = "node.deployApp";
pub const STATUS: &str = "node.appStatus";
pub const RESTART: &str = "node.restartApp";
pub const REMOVE: &str = "node.removeApp";
pub const SET_COMPANIONS: &str = "node.setCompanions";

/// The ingress container of the managed stack (also named by
/// `site.publishStatic`).
pub const INGRESS_CONTAINER: &str = "wcp-ingress-1";
/// The host directory the ingress mounts read-only as `/srv/wcp-static`.
pub const STATIC_ROOT: &str = "/var/lib/wcp-static";
const LABEL_APP: &str = "wcp.node-app";
const LABEL_RELEASE: &str = "wcp.node-release";
const LABEL_ROLE: &str = "wcp.node-role";
const DEFAULT_MEMORY_MB: u32 = 512;
const MEMORY_MB: std::ops::RangeInclusive<u32> = 256..=4096;
const MAX_ENV: usize = 32;
const MAX_ENV_VALUE: usize = 4096;
const KEEP_RELEASES: usize = 2;
const INSTALL_TIMEOUT: Duration = Duration::from_secs(900);
const DOCKER_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a Node container gets to stop. Every application and companion
/// container carries its grace (`--stop-timeout`), which `docker stop` and
/// `restart` use.
const NODE_STOP_SECS: u32 = 20;
/// Laravel Rust: how long the framework drains requests before it exits unless
/// `SERVER_SHUTDOWN_TIMEOUT` says otherwise, and the most the container is
/// given (below the timeout of the `docker stop` call).
const RUST_SHUTDOWN_SECS: u32 = 20;
const RUST_STOP_MARGIN_SECS: u32 = 5;
const MAX_STOP_GRACE_SECS: u32 = 80;
/// Docker's default soft limit of 1024 open files is one per connection.
const NOFILE: &str = "nofile=65536:65536";
const RUST_POLL_INTERVAL: Duration = Duration::from_millis(500);
/// The data services' network of the managed stack (Compose project `wcp`,
/// network `backend`): a Rust application that uses a managed database joins it.
const BACKEND_NETWORK: &str = "wcp_backend";
const MIGRATE_TIMEOUT: Duration = Duration::from_secs(600);
/// The health path a Laravel Rust application answers 200 on by default.
const DEFAULT_HEALTH_PATH: &str = "/up";
/// A compiled application that is not Laravel has no `/up`: the root answers.
const COMPILED_HEALTH_PATH: &str = "/";
const MAX_OUTPUT: usize = 64 * 1024;
/// Environment names the engine sets itself.
const RESERVED_ENV: [&str; 10] = [
    "HOST",
    "PORT",
    "SERVER_HOST",
    "SERVER_PORT",
    "NODE_ENV",
    "HOME",
    "PATH",
    "NODE_OPTIONS",
    "WCP_DATA_DIR",
    "TMPDIR",
];

/// A server layout the engine knows how to start. The entry point is fixed;
/// there is no guessed `npm start`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Adapter {
    /// `@astrojs/node` in standalone mode (EmDash and plain Astro SSR).
    AstroNode,
    /// A compiled Laravel Rust application (the artifact of a Rust build).
    LaravelRust,
    /// Any other compiled application, Go or Rust (the artifact of a Rust
    /// or Go build): `./app`, no migration, worker or scheduler.
    Compiled,
}

impl Adapter {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "astro-node" => Some(Self::AstroNode),
            "laravel-rust" => Some(Self::LaravelRust),
            "compiled" => Some(Self::Compiled),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::AstroNode => "astro-node",
            Self::LaravelRust => "laravel-rust",
            Self::Compiled => "compiled",
        }
    }

    /// The file whose presence proves the artifact has this layout.
    const fn entry(self) -> &'static str {
        match self {
            Self::AstroNode => "dist/server/entry.mjs",
            Self::LaravelRust | Self::Compiled => crate::node_build::RUST_ARTIFACT_BINARY,
        }
    }

    const fn command(self) -> &'static [&'static str] {
        match self {
            Self::AstroNode => &["node", "./dist/server/entry.mjs"],
            Self::LaravelRust | Self::Compiled => &["./app"],
        }
    }

    /// A compiled binary: the release is the artifact as it is (nothing is
    /// installed), health is an HTTP request to the application's own port.
    const fn is_compiled(self) -> bool {
        matches!(self, Self::LaravelRust | Self::Compiled)
    }

    /// Laravel Rust only: migration, queue worker, scheduler and the
    /// framework's own environment.
    const fn is_laravel(self) -> bool {
        matches!(self, Self::LaravelRust)
    }
}

// ───────────────────────────── requests ─────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeployPlan {
    domain: String,
    project_root: String,
    /// A `node.build` artifact to release. Exactly one of `build_id` and
    /// `release_id` is given.
    #[serde(default)]
    build_id: Option<String>,
    /// A release this engine kept from an earlier deploy: started again
    /// without a build or an install (a manual rollback).
    #[serde(default)]
    release_id: Option<String>,
    image: String,
    uid: u32,
    gid: u32,
    adapter: String,
    #[serde(default)]
    memory_mb: Option<u32>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    secret_env: BTreeMap<String, String>,
    /// Laravel Rust only: run `./app migrate --force` once before the swap.
    #[serde(default)]
    migrate: bool,
    /// Laravel Rust only: a queue worker container of the same release.
    #[serde(default)]
    queue: bool,
    /// Laravel Rust only: a scheduler container of the same release
    /// (`schedule:run` every minute).
    #[serde(default)]
    schedule: bool,
    /// Laravel Rust only: join the managed stack's backend network, so the
    /// application reaches its managed database.
    #[serde(default)]
    backend_network: bool,
    /// Laravel Rust only: the path the health check asks for (default `/up`).
    #[serde(default)]
    health_path: Option<String>,
}

/// Where a deploy takes its files from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeploySource {
    /// A new release made from the artifact of a build.
    Build(RequestId),
    /// A release that already exists on the host.
    Release(RequestId),
}

pub struct DeployRequest {
    pub domain: Domain,
    project_root: PathBuf,
    source: DeploySource,
    image: ImageReference,
    uid: u32,
    gid: u32,
    adapter: Adapter,
    memory_mb: u32,
    env: BTreeMap<String, String>,
    secret_env: BTreeMap<String, String>,
    migrate: bool,
    queue: bool,
    schedule: bool,
    backend_network: bool,
    health_path: String,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

/// The stop grace of a Laravel Rust container: a little above the
/// application's own shutdown timeout, so it is not killed while draining.
fn rust_stop_grace(env: &BTreeMap<String, String>, secret: &BTreeMap<String, String>) -> u32 {
    env.get("SERVER_SHUTDOWN_TIMEOUT")
        .or_else(|| secret.get("SERVER_SHUTDOWN_TIMEOUT"))
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(RUST_SHUTDOWN_SECS)
        .saturating_add(RUST_STOP_MARGIN_SECS)
        .min(MAX_STOP_GRACE_SECS)
}

impl std::fmt::Debug for DeployRequest {
    /// Never prints the secret values.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeployRequest")
            .field("domain", &self.domain)
            .field("secret_env", &self.secret_env.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    InvalidJson,
    InvalidDomain,
    InvalidRoot,
    InvalidBuildId,
    InvalidImage,
    InvalidIdentity,
    InvalidAdapter,
    InvalidLimit,
    InvalidEnv,
    InvalidHealthPath,
    InvalidRequestId,
    InvalidIdempotencyKey,
}

/// A path for the health check: absolute, a few safe characters, no query.
fn valid_health_path(value: &str) -> bool {
    value.starts_with('/')
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~'))
        && !value.contains("//")
        && !value.split('/').any(|part| part == "..")
}

fn valid_env_name(name: &str) -> bool {
    let first = |b: u8| b.is_ascii_uppercase();
    let rest = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
    crate::util::charset_ok(name, 64, first, rest) && !RESERVED_ENV.contains(&name)
}

fn valid_env(map: &BTreeMap<String, String>) -> bool {
    map.len() <= MAX_ENV
        && map.iter().all(|(name, value)| {
            valid_env_name(name)
                && value.len() <= MAX_ENV_VALUE
                && !value.chars().any(char::is_control)
        })
}

fn ids(
    request_id: &str,
    key: Option<&str>,
) -> Result<(RequestId, Option<IdempotencyKey>), RequestError> {
    Ok((
        RequestId::parse(request_id).map_err(|_| RequestError::InvalidRequestId)?,
        key.map(IdempotencyKey::parse)
            .transpose()
            .map_err(|_| RequestError::InvalidIdempotencyKey)?,
    ))
}

impl DeployRequest {
    pub fn parse(json: &str, request_id: &str, key: Option<&str>) -> Result<Self, RequestError> {
        let plan: DeployPlan = serde_json::from_str(json).map_err(|_| RequestError::InvalidJson)?;
        let domain = Domain::parse(&plan.domain).map_err(|_| RequestError::InvalidDomain)?;
        let project_root = PathBuf::from(&plan.project_root);
        if plan.project_root.len() > 4096
            || plan.project_root.chars().any(char::is_control)
            || TrustedRoot::parse(&project_root).is_err()
        {
            return Err(RequestError::InvalidRoot);
        }
        let image = ImageReference::parse(&plan.image).map_err(|_| RequestError::InvalidImage)?;
        if !image.as_str().contains("@sha256:") {
            return Err(RequestError::InvalidImage);
        }
        if plan.uid == 0 || plan.gid == 0 || plan.uid == u32::MAX || plan.gid == u32::MAX {
            return Err(RequestError::InvalidIdentity);
        }
        let memory_mb = plan.memory_mb.unwrap_or(DEFAULT_MEMORY_MB);
        if !MEMORY_MB.contains(&memory_mb) {
            return Err(RequestError::InvalidLimit);
        }
        if !valid_env(&plan.env)
            || !valid_env(&plan.secret_env)
            || plan
                .env
                .keys()
                .any(|name| plan.secret_env.contains_key(name))
        {
            return Err(RequestError::InvalidEnv);
        }
        let adapter = Adapter::parse(&plan.adapter).ok_or(RequestError::InvalidAdapter)?;
        // The fields of another adapter mean nothing to this one: refused, not
        // ignored. Migration, worker and scheduler are Laravel Rust's; the
        // data network and the health path belong to every compiled adapter.
        if (!adapter.is_laravel() && (plan.migrate || plan.queue || plan.schedule))
            || (!adapter.is_compiled() && (plan.backend_network || plan.health_path.is_some()))
        {
            return Err(RequestError::InvalidAdapter);
        }
        let health_path = plan.health_path.unwrap_or_else(|| {
            if adapter.is_laravel() {
                DEFAULT_HEALTH_PATH
            } else {
                COMPILED_HEALTH_PATH
            }
            .to_owned()
        });
        if !valid_health_path(&health_path) {
            return Err(RequestError::InvalidHealthPath);
        }
        let (request_id, idempotency_key) = ids(request_id, key)?;
        let parse_id =
            |value: &str| RequestId::parse(value).map_err(|_| RequestError::InvalidBuildId);
        let source = match (&plan.build_id, &plan.release_id) {
            (Some(build), None) => DeploySource::Build(parse_id(build)?),
            (None, Some(release)) => DeploySource::Release(parse_id(release)?),
            _ => return Err(RequestError::InvalidBuildId),
        };
        Ok(Self {
            domain,
            project_root,
            source,
            image,
            uid: plan.uid,
            gid: plan.gid,
            adapter,
            memory_mb,
            env: plan.env,
            secret_env: plan.secret_env,
            migrate: plan.migrate,
            queue: plan.queue,
            schedule: plan.schedule,
            backend_network: plan.backend_network,
            health_path,
            request_id,
            idempotency_key,
        })
    }

    pub fn root(&self) -> &Path {
        &self.project_root
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DomainPlan {
    domain: String,
    #[serde(default)]
    delete_data: bool,
}

/// `node.restartApp`, `node.removeApp` and `node.appStatus` name one domain.
#[derive(Debug)]
pub struct DomainRequest {
    pub domain: Domain,
    pub delete_data: bool,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

impl DomainRequest {
    pub fn parse(json: &str, request_id: &str, key: Option<&str>) -> Result<Self, RequestError> {
        let plan: DomainPlan = serde_json::from_str(json).map_err(|_| RequestError::InvalidJson)?;
        let (request_id, idempotency_key) = ids(request_id, key)?;
        Ok(Self {
            domain: Domain::parse(&plan.domain).map_err(|_| RequestError::InvalidDomain)?,
            delete_data: plan.delete_data,
            request_id,
            idempotency_key,
        })
    }
}

// ───────────────────────────── results ─────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployResult {
    pub domain: String,
    pub release_id: RequestId,
    pub container: String,
    pub network: String,
    pub image: String,
    pub port: u16,
    pub health: String,
    pub deployed_at_unix_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestartResult {
    pub domain: String,
    pub health: String,
    pub restarted_at_unix_secs: u64,
}

/// What `node.setCompanions` leaves: docker's own word for each container,
/// `absent` when there is none, `null` when docker could not be asked.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionsResult {
    pub domain: String,
    pub queue: Option<String>,
    pub schedule: Option<String>,
    pub changed_at_unix_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoveResult {
    pub domain: String,
    /// `false` when the domain's route was not this engine's Node route and was
    /// therefore left alone.
    pub route_removed: bool,
    pub data_deleted: bool,
    pub removed_at_unix_secs: u64,
}

/// What `node.appStatus` knows. A field the engine could not read is `None`
/// (unknown), never a guess; a missing container is `state: "absent"`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppStatus {
    pub domain: String,
    /// `running`, `restarting`, `paused`, `exited`, `created`, `dead` or
    /// `absent`.
    pub state: String,
    /// `healthy`, `unhealthy`, `starting` or `none` (no health check).
    pub health: Option<String>,
    pub restart_count: Option<u64>,
    /// Docker's `State.OOMKilled`: the kernel killed the container's last run
    /// for using more than its memory limit. `None` when docker did not say.
    /// Docker clears it when the container starts again.
    pub oom_killed: Option<bool>,
    /// Exit code of the last run (137 is a kill, e.g. by the OOM killer).
    pub last_exit_code: Option<i64>,
    /// The memory limit the container runs with, in MB (`None`: unknown or
    /// no limit).
    pub memory_limit_mb: Option<u64>,
    pub started_at: Option<String>,
    pub image: Option<String>,
    pub release_id: Option<String>,
    /// Whether the domain's route is exactly the engine's Node route.
    pub route_managed: Option<bool>,
    /// The releases kept on the host, newest first: what a rollback can
    /// start. `None` when the directory could not be read.
    pub releases: Option<Vec<String>>,
    /// State of the queue worker container (`running`, `exited`, ..., or
    /// `absent`); `None` when docker did not say.
    #[serde(default)]
    pub queue: Option<String>,
    /// State of the scheduler container, as for `queue`.
    #[serde(default)]
    pub schedule: Option<String>,
}

// ───────────────────────────── errors ─────────────────────────────

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    /// Host path of the engine state root (bind-mount sources).
    pub state_path: &'a Path,
    pub ingress_root: &'a TrustedRoot,
    /// The host directory the ingress serves read-only as `/srv/wcp-static`.
    pub static_root: &'a TrustedRoot,
    pub compose: &'a compose::Access,
    pub docker_program: &'a str,
    pub poll_interval: Duration,
    pub health_timeout: Duration,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Preflight(preflight::Error),
    ReplayInProgress,
    Cancelled,
    Run(process::ProcessRunError),
    /// The request cannot be served as asked (missing artifact, layout).
    Project(&'static str),
    /// The host is not in a state the operation can work with (foreign
    /// route, ingress container missing).
    Conflict(&'static str),
    /// A docker step failed; `step` names it.
    Docker {
        step: &'static str,
        diagnostics: SubprocessDiagnostics,
    },
    /// The application did not become healthy.
    Unhealthy(&'static str),
    Route(String),
    /// The operation failed and undoing it also failed in part.
    RollbackIncomplete(Box<Error>),
    PostCommit {
        result: serde_json::Value,
    },
    Replayed {
        code: ErrorCode,
        message: String,
    },
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        match self {
            Self::Preflight(preflight::Error::Lock(_)) => (
                ErrorCode::Conflict,
                "another operation is already in progress for this application".into(),
            ),
            Self::ReplayInProgress => (
                ErrorCode::Conflict,
                "the original request is still in progress".into(),
            ),
            Self::Cancelled => (ErrorCode::Cancelled, "cancelled".into()),
            Self::Run(error) => (
                process::spawn_error_code(error),
                "could not run docker".into(),
            ),
            Self::Project(message) => (ErrorCode::InvalidInput, (*message).into()),
            Self::Conflict(message) => (ErrorCode::Conflict, (*message).into()),
            Self::Docker { step, diagnostics } => {
                let code = if diagnostics.timed_out {
                    ErrorCode::Timeout
                } else if diagnostics.cancelled {
                    ErrorCode::Cancelled
                } else {
                    ErrorCode::SubprocessFailed
                };
                let suffix = if diagnostics.timed_out {
                    " (timed out)".to_owned()
                } else if let Some(exit) = diagnostics.exit_code {
                    format!(" (exit code {exit})")
                } else {
                    String::new()
                };
                (code, format!("{step} failed{suffix}"))
            }
            Self::Unhealthy(message) => (ErrorCode::SubprocessFailed, (*message).into()),
            Self::Route(message) => (ErrorCode::ConfigReloadFailed, message.clone()),
            Self::RollbackIncomplete(cause) => (
                ErrorCode::RollbackIncomplete,
                format!("{}; undoing it also failed", cause.protocol().1),
            ),
            Self::Replayed { code, message } => (*code, message.clone()),
            Self::Io(_) | Self::Preflight(_) | Self::PostCommit { .. } => (
                ErrorCode::Internal,
                "internal Node application error".into(),
            ),
        }
    }
}

// ───────────────────────────── docker ─────────────────────────────

fn docker(
    ctx: &Context<'_>,
    args: &[String],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<ProcessOutput, Error> {
    process::run(
        &ProcessRequest::new(ctx.docker_program).args(args),
        &ProcessLimits {
            timeout,
            max_stdout_bytes: MAX_OUTPUT,
            max_stderr_bytes: MAX_OUTPUT,
        },
        cancel,
    )
    .map_err(Error::Run)
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_owned()).collect()
}

/// A docker step that must succeed.
fn docker_ok(
    ctx: &Context<'_>,
    step: &'static str,
    args: &[String],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<ProcessOutput, Error> {
    let output = docker(ctx, args, timeout, cancel)?;
    if exited_ok(&output) {
        Ok(output)
    } else {
        Err(Error::Docker {
            step,
            diagnostics: SubprocessDiagnostics::from_output(ctx.docker_program, &output),
        })
    }
}

/// Best effort, for undoing: failures are reported to the caller as a bool.
fn docker_quiet(ctx: &Context<'_>, args: &[String]) -> bool {
    docker(ctx, args, DOCKER_TIMEOUT, &CancellationToken::default())
        .is_ok_and(|output| exited_ok(&output))
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Facts {
    status: String,
    health: String,
    restart_count: u64,
    started_at: String,
    image: String,
    release: String,
    oom_killed: Option<bool>,
    exit_code: Option<i64>,
    memory_limit_mb: Option<u64>,
}

/// Fields only: the container's environment, which can hold secrets, is never
/// read.
const INSPECT_FORMAT: &str = "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.RestartCount}}|{{.State.StartedAt}}|{{.Config.Image}}|{{index .Config.Labels \"wcp.node-release\"}}|{{.State.OOMKilled}}|{{.State.ExitCode}}|{{.HostConfig.Memory}}";

fn parse_facts(text: &str) -> Option<Facts> {
    let parts: Vec<&str> = text.trim().split('|').collect();
    let [
        status,
        health,
        restarts,
        started,
        image,
        release,
        oom,
        exit_code,
        memory,
    ] = parts[..]
    else {
        return None;
    };
    Some(Facts {
        status: status.to_owned(),
        health: health.to_owned(),
        restart_count: restarts.parse().ok()?,
        started_at: started.to_owned(),
        image: image.to_owned(),
        release: release.to_owned(),
        // Anything but a plain value (`<no value>`, empty) is unknown.
        oom_killed: match oom {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        exit_code: exit_code.parse().ok(),
        memory_limit_mb: memory
            .parse::<u64>()
            .ok()
            .filter(|b| *b > 0)
            .map(|b| b / (1024 * 1024)),
    })
}

/// `Ok(None)`: the container does not exist. Any other failure is an error,
/// not "absent".
fn inspect(ctx: &Context<'_>, name: &str) -> Result<Option<Facts>, Error> {
    let output = docker(
        ctx,
        &argv(&["container", "inspect", "--format", INSPECT_FORMAT, name]),
        DOCKER_TIMEOUT,
        &CancellationToken::default(),
    )?;
    if exited_ok(&output) {
        return parse_facts(&output.stdout.text())
            .map(Some)
            .ok_or(Error::Io(io::Error::other("unreadable container state")));
    }
    if output.stderr.text().contains("No such") {
        return Ok(None);
    }
    Err(Error::Docker {
        step: "docker inspect",
        diagnostics: SubprocessDiagnostics::from_output(ctx.docker_program, &output),
    })
}

fn wait_healthy(
    ctx: &Context<'_>,
    name: &str,
    poll_interval: Duration,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let started = std::time::Instant::now();
    loop {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        match inspect(ctx, name)? {
            None => return Err(Error::Unhealthy("the application container disappeared")),
            Some(facts) => {
                if matches!(facts.status.as_str(), "exited" | "dead") {
                    return Err(Error::Unhealthy(
                        "the application exited before it was healthy",
                    ));
                }
                match facts.health.as_str() {
                    "healthy" => return Ok(()),
                    "unhealthy" => {
                        return Err(Error::Unhealthy("the application health check failed"));
                    }
                    _ => {}
                }
            }
        }
        if started.elapsed() >= ctx.health_timeout {
            return Err(Error::Unhealthy(
                "the application did not become healthy in time",
            ));
        }
        std::thread::sleep(poll_interval);
    }
}

// ───────────────────────────── paths ─────────────────────────────

fn rel(path: impl Into<String>) -> SiteRelativePath {
    SiteRelativePath::parse(path.into()).unwrap()
}

struct Scope {
    root: ManagedRoot,
    /// Host path of the scope directory.
    dir: PathBuf,
}

fn open_scope(ctx: &Context<'_>, domain: &Domain) -> Result<Scope, Error> {
    let scope_rel = rel(format!("node-app/{domain}"));
    ctx.engine_state
        .create_dir_all(&scope_rel)
        .map_err(Error::Io)?;
    let root = ctx
        .engine_state
        .open_managed_dir(&scope_rel)
        .map_err(Error::Io)?;
    root.set_own_mode(0o700).map_err(Error::Io)?;
    for child in [
        "locks",
        "transactions",
        "audit",
        "releases",
        "data",
        "secrets",
    ] {
        root.create_dir_all(&rel(child)).map_err(Error::Io)?;
    }
    Ok(Scope {
        root,
        dir: ctx.state_path.join("node-app").join(domain.as_str()),
    })
}

fn fresh() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn route_path(domain: &Domain) -> SiteRelativePath {
    rel(format!("{domain}.caddyfile"))
}

/// The route this engine writes for an application of `adapter`.
fn route_for(domain: &Domain, adapter: Adapter) -> String {
    match adapter {
        Adapter::LaravelRust => node_ingress::render_laravel_rust(domain),
        Adapter::Compiled => node_ingress::render_compiled(domain),
        Adapter::AstroNode => node_ingress::render(domain),
    }
}

fn read_route(ctx: &Context<'_>, name: &SiteRelativePath) -> Result<Option<String>, Error> {
    let root = ManagedRoot::open(ctx.ingress_root).map_err(Error::Io)?;
    let file = match root.open_regular_read(name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Conflict("the ingress route cannot be read")),
    };
    let bytes = crate::util::read_bounded(file, 262_144)
        .map_err(Error::Io)?
        .ok_or(Error::Conflict("the ingress route is too large"))?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| Error::Conflict("the ingress route is not valid text"))
}

fn activate_route(
    ctx: &Context<'_>,
    domain: &Domain,
    content: &str,
    previous: Option<&str>,
) -> Result<(), Error> {
    let guard = previous
        .map(|text| HashGuard::Sha256(ConfigHash::of(text.as_bytes())))
        .unwrap_or(HashGuard::Absent);
    ingress::activate::activate(
        ctx.ingress_root,
        domain,
        content,
        &guard,
        RouteTarget::Live,
        &fresh(),
        ctx.compose,
    )
    .map(|_| ())
    .map_err(|error| {
        use ingress::activate::{ComposeFailure, Error as E};
        // Which stage failed and how the command ended; never the Caddy
        // output, which can quote the route.
        let how = |failure: &ComposeFailure| match failure {
            ComposeFailure::Run(_) => "docker compose could not be run".to_owned(),
            ComposeFailure::Rejected(d) if d.timed_out => "timed out".to_owned(),
            ComposeFailure::Rejected(d) => match d.exit_code {
                Some(code) => format!("exit code {code}"),
                None => "no exit code".to_owned(),
            },
        };
        Error::Route(match error {
            E::HashGuardMismatch => {
                "the domain's route changed while the application was deployed".to_owned()
            }
            E::ValidateFailed(f) => format!(
                "the ingress validation rejected the application route ({})",
                how(&f)
            ),
            E::ReloadFailedAndRestored(f) | E::ReloadFailedUnchanged(f) => {
                format!(
                    "the ingress reload failed ({}); the previous route is live",
                    how(&f)
                )
            }
            E::RecoveryFailed { reload, .. } => format!(
                "the ingress reload failed ({}) and the previous route is not restored",
                how(&reload)
            ),
            E::Io(_) | E::Path(_) => "the route file could not be written".to_owned(),
        })
    })
}

fn remove_route(ctx: &Context<'_>, domain: &Domain, current: &str) -> Result<(), Error> {
    let request = ingress::RemoveRouteRequest::parse(
        domain.as_str(),
        ConfigHash::of(current.as_bytes()).as_str(),
        None,
        &fresh(),
        None,
    )
    .map_err(|_| Error::Route("the route cannot be removed".into()))?;
    let context = ingress::execute::ActivateContext {
        ingress_root: ctx.ingress_root,
        engine_state: ctx.engine_state,
        compose: ctx.compose,
    };
    ingress::remove::remove(&context, &request)
        .map(|_| ())
        .map_err(|_| Error::Route("the route cannot be removed".into()))
}

/// The status code the ingress itself gets for `/` of the domain.
fn probe_through_ingress(ctx: &Context<'_>, domain: &Domain) -> Result<(), Error> {
    let resolve = format!("{domain}:443:127.0.0.1");
    let url = format!("https://{domain}/");
    let output = ctx
        .compose
        .exec(
            "ingress",
            &[
                "curl",
                "--silent",
                "--insecure",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
                "--max-time",
                "15",
                "--resolve",
                &resolve,
                &url,
            ],
        )
        .map_err(|_| Error::Route("the ingress check could not run".into()))?;
    let text = output.stdout.text();
    let code: u16 = text.trim().parse().unwrap_or(0);
    if exited_ok(&output) && (100..500).contains(&code) {
        Ok(())
    } else {
        Err(Error::Route(
            "the ingress did not reach the application".into(),
        ))
    }
}

// ───────────────────────────── transaction ─────────────────────────────

/// Preflight, one recorded transaction and audit around `action`, like every
/// other engine mutation; a replay returns the recorded result.
fn transact(
    scope: &Scope,
    operation: &'static str,
    request_id: RequestId,
    key: Option<&IdempotencyKey>,
    action: impl FnOnce() -> Result<serde_json::Value, Error>,
) -> Result<serde_json::Value, Error> {
    let admitted =
        match preflight::run(&scope.root, request_id, key, operation).map_err(Error::Preflight)? {
            preflight::Outcome::Replay(id) => return replay(&scope.root, id, operation),
            preflight::Outcome::Proceed(value) => value,
        };
    let preflight::Admitted { lock, mut state } = admitted;
    let state_path = rel(format!("transactions/{request_id}.json"));
    let audit_path = rel("audit/events.jsonl");
    let outcome = action();
    match outcome {
        Err(error) => {
            let (code, message) = error.protocol();
            let _ = state.mark_failed(code, message);
            let _ = state::save(&scope.root, &state_path, &state);
            let _ = audit::append(
                &scope.root,
                &audit_path,
                &AuditRecord::result(request_id, false, Some(code)),
            );
            Err(error)
        }
        Ok(result) => {
            state.mark_committed(result.clone()).unwrap();
            if state::save(&scope.root, &state_path, &state).is_err() {
                drop(lock);
                return Err(Error::PostCommit { result });
            }
            let _ = audit::append(
                &scope.root,
                &audit_path,
                &AuditRecord::result(request_id, true, None),
            );
            drop(lock);
            Ok(result)
        }
    }
}

fn replay(
    scope: &ManagedRoot,
    id: RequestId,
    operation: &'static str,
) -> Result<serde_json::Value, Error> {
    let loaded = state::load(scope, &rel(format!("transactions/{id}.json")))
        .map_err(|error| Error::Io(io::Error::other(format!("{error:?}"))))?;
    if loaded.operation != operation {
        return Err(Error::Io(io::Error::other(
            "transaction operation mismatch",
        )));
    }
    match loaded.status {
        TransactionStatus::InProgress => Err(Error::ReplayInProgress),
        TransactionStatus::Committed => loaded
            .outcome
            .and_then(|outcome| outcome.result)
            .ok_or(Error::Io(io::Error::other("missing recorded result"))),
        TransactionStatus::Failed => {
            let outcome = loaded.outcome.unwrap();
            Err(Error::Replayed {
                code: outcome.error_code.unwrap_or(ErrorCode::Internal),
                message: outcome.error_message.unwrap_or_default(),
            })
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ───────────────────────────── deploy ─────────────────────────────

/// What a failed deploy has to undo.
#[derive(Default)]
struct Progress {
    release: bool,
    new_container: bool,
    /// The previous container was renamed aside; whether it was running.
    previous: Option<bool>,
    /// The route text before this deploy, once the route was changed.
    route_changed: Option<Option<String>>,
    /// Queue worker and scheduler containers this deploy touched.
    companions: Vec<CompanionProgress>,
}

/// One companion container of a Laravel Rust application.
struct CompanionProgress {
    role: Role,
    /// The previous container was renamed aside; whether it was running.
    previous: Option<bool>,
    /// A new container of this role was started.
    started: bool,
}

/// The root-only env file with the application's secrets. It is removed when
/// the deploy ends, on every path, and is never in argv or a log.
struct SecretFile<'a> {
    scope: &'a Scope,
    path: SiteRelativePath,
}

impl Drop for SecretFile<'_> {
    fn drop(&mut self) {
        let _ = self.scope.root.remove_file(&self.path);
    }
}

/// The root-only env file of a request's secrets, `None` when it has none. The
/// guard removes it on every path; the path is never in argv or a log.
fn secret_env_file<'a>(
    scope: &'a Scope,
    id: RequestId,
    secrets: &BTreeMap<String, String>,
) -> Result<Option<(SecretFile<'a>, PathBuf)>, Error> {
    if secrets.is_empty() {
        return Ok(None);
    }
    let secrets_rel = rel(format!("secrets/{id}.env"));
    let mut text = String::new();
    for (name, value) in secrets {
        text.push_str(&format!("{name}={value}\n"));
    }
    scope
        .root
        .write_atomic_private(&secrets_rel, text.as_bytes())
        .map_err(Error::Io)?;
    Ok(Some((
        SecretFile {
            scope,
            path: secrets_rel,
        },
        scope.dir.join("secrets").join(format!("{id}.env")),
    )))
}

/// A Laravel Rust application on the backend network needs it to exist.
fn require_backend_network(ctx: &Context<'_>, cancel: &CancellationToken) -> Result<(), Error> {
    let exists = docker(
        ctx,
        &argv(&[
            "network",
            "inspect",
            "--format",
            "{{.Name}}",
            BACKEND_NETWORK,
        ]),
        DOCKER_TIMEOUT,
        cancel,
    )?;
    if !exited_ok(&exists) {
        return Err(Error::Conflict(
            "the managed stack's backend network does not exist",
        ));
    }
    Ok(())
}

/// What a container of an application does. The application itself is the
/// only one with a health check and a route; the others run the same release
/// with a different fixed command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Role {
    App,
    /// `./app migrate --force`, once, in the foreground.
    Migrate,
    Queue,
    Schedule,
}

impl Role {
    const fn suffix(self) -> &'static str {
        match self {
            Self::App => "",
            Self::Migrate => "-migrate",
            Self::Queue => "-queue",
            Self::Schedule => "-schedule",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Migrate => "migrate",
            Self::Queue => "queue",
            Self::Schedule => "schedule",
        }
    }

    const fn what(self) -> &'static str {
        match self {
            Self::App => "docker run",
            Self::Migrate => "the database migration",
            Self::Queue => "docker run (queue worker)",
            Self::Schedule => "docker run (scheduler)",
        }
    }

    /// The fixed command; never taken from a request.
    fn command(self, adapter: Adapter) -> Vec<String> {
        let words: &[&str] = match self {
            Self::App => adapter.command(),
            Self::Migrate => &["./app", "migrate", "--force"],
            Self::Queue => &["./app", "queue:work"],
            // To the next minute boundary each time, as cron does; a plain
            // `sleep 60` adds the run's own time to every period.
            Self::Schedule => &[
                "sh",
                "-c",
                "while true; do sleep $((60 - $(date +%s) % 60)); ./app schedule:run; done",
            ],
        };
        words.iter().map(|word| (*word).to_owned()).collect()
    }
}

/// A Laravel Rust application on the backend network listens only on its
/// address in its own network, where nothing but the ingress is: the PHP pools
/// of other sites share the backend network and must not reach it. `$1` is an
/// alias that exists only on the application's network; no address, no start.
const ISOLATED_APP_SCRIPT: &str =
    r#"ip=$(getent ahostsv4 "$1") || exit 1; export SERVER_HOST="${ip%% *}"; exec ./app"#;

/// The alias a release is known by on the application's own network only.
fn own_alias(request: RequestId) -> String {
    format!("wcp-self-{request}")
}

/// The container name of `role` for a domain.
fn role_container(domain: &Domain, role: Role) -> String {
    format!("{}{}", node_ingress::container_name(domain), role.suffix())
}

/// The health check of a compiled application that is not Laravel: any answer
/// below 500 counts, as for a Node application (a root that redirects or asks
/// for a login is alive).
fn compiled_health_cmd(host: &str, path: &str) -> String {
    format!(
        "bash -c 'exec 3<>/dev/tcp/{host}/{APP_PORT} && printf \"GET {path} HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n\" >&3 && read -r status <&3 && code=${{status#* }} && code=${{code%% *}} && [ \"$code\" -lt 500 ] 2>/dev/null'"
    )
}

/// The shell text of a Laravel Rust health check: a plain HTTP request to the
/// application's own port, no tool the image does not have.
fn rust_health_cmd(host: &str, path: &str) -> String {
    format!(
        "bash -c 'exec 3<>/dev/tcp/{host}/{APP_PORT} && printf \"GET {path} HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n\" >&3 && read -r status <&3 && case \"$status\" in *\" 200\"*) exit 0;; esac; exit 1'"
    )
}

fn run_args(
    ctx: &Context<'_>,
    req: &DeployRequest,
    scope: &Scope,
    release: &str,
    role: Role,
    env_file: Option<&Path>,
) -> Vec<String> {
    let rust = req.adapter.is_compiled();
    let container = role_container(&req.domain, role);
    // Isolated: created first and started after its own network is joined, so
    // the alias it binds to resolves at the first start.
    let isolated = rust && req.backend_network && role == Role::App;
    let mut args = if role == Role::Migrate {
        argv(&["run", "--rm", "--init", "--name"])
    } else if isolated {
        argv(&["create", "--init", "--restart", "unless-stopped", "--name"])
    } else {
        argv(&[
            "run",
            "--detach",
            "--init",
            "--restart",
            "unless-stopped",
            "--name",
        ])
    };
    args.push(container);
    // The application's own network, or the data services' network when it
    // uses a managed database (it joins its own network before it starts).
    let network = if rust && req.backend_network {
        BACKEND_NETWORK.to_owned()
    } else {
        node_ingress::network_name(&req.domain)
    };
    let mut parts: Vec<String> = vec![
        "--user".to_owned(),
        format!("{}:{}", req.uid, req.gid),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--read-only".into(),
        "--tmpfs".into(),
        "/tmp:rw,nosuid,size=256m".into(),
        "--pids-limit".into(),
        "512".into(),
        "--memory".into(),
        format!("{}m", req.memory_mb),
        "--memory-swap".into(),
        format!("{}m", req.memory_mb),
        "--ulimit".into(),
        NOFILE.into(),
        "--cpu-shares".into(),
        "512".into(),
        "--log-opt".into(),
        "max-size=10m".into(),
        "--log-opt".into(),
        "max-file=3".into(),
        "--network".into(),
        network,
        "--label".into(),
        format!("{LABEL_APP}={}", req.domain),
        "--label".into(),
        format!("{LABEL_RELEASE}={release}"),
    ];
    if role != Role::Migrate {
        let grace = if rust {
            rust_stop_grace(&req.env, &req.secret_env)
        } else {
            NODE_STOP_SECS
        };
        parts.push("--stop-timeout".into());
        parts.push(grace.to_string());
    }
    if role != Role::App {
        parts.push("--label".into());
        parts.push(format!("{LABEL_ROLE}={}", role.label()));
    }
    parts.extend([
        "--mount".to_owned(),
        format!(
            "type=bind,source={},target=/app,readonly",
            scope.dir.join("releases").join(release).display()
        ),
        "--mount".into(),
        // A Laravel Rust application keeps its state in `storage/` next to the
        // binary; the empty directory is part of the artifact (the mount point).
        format!(
            "type=bind,source={},target={}",
            scope.dir.join("data").display(),
            if req.adapter.is_laravel() {
                "/app/storage"
            } else {
                "/data"
            }
        ),
        "--workdir".into(),
        "/app".into(),
    ]);
    if req.adapter.is_laravel() {
        parts.extend([
            "--env".to_owned(),
            format!("SERVER_PORT={APP_PORT}"),
            "--env".into(),
            "APP_ENV=production".into(),
            "--env".into(),
            "APP_DEBUG=false".into(),
            "--env".into(),
            "HOME=/tmp".into(),
        ]);
        if !isolated {
            parts.extend(argv(&["--env", "SERVER_HOST=0.0.0.0"]));
        }
    } else if rust {
        // Any other compiled application: the port under both usual names,
        // the data directory it may write to, nothing of Laravel's.
        parts.extend([
            "--env".to_owned(),
            format!("PORT={APP_PORT}"),
            "--env".into(),
            format!("SERVER_PORT={APP_PORT}"),
            "--env".into(),
            "WCP_DATA_DIR=/data".into(),
            "--env".into(),
            "HOME=/tmp".into(),
        ]);
        if !isolated {
            parts.extend(argv(&[
                "--env",
                "HOST=0.0.0.0",
                "--env",
                "SERVER_HOST=0.0.0.0",
            ]));
        }
    } else {
        parts.extend([
            "--env".to_owned(),
            "NODE_ENV=production".into(),
            "--env".into(),
            "HOST=0.0.0.0".into(),
            "--env".into(),
            format!("PORT={APP_PORT}"),
            "--env".into(),
            "HOME=/tmp".into(),
            "--env".into(),
            "WCP_DATA_DIR=/data".into(),
        ]);
    }
    if role == Role::App {
        let health_cmd = |host: &str| {
            if req.adapter.is_laravel() {
                rust_health_cmd(host, &req.health_path)
            } else {
                compiled_health_cmd(host, &req.health_path)
            }
        };
        let health = if isolated {
            health_cmd(&own_alias(req.request_id))
        } else if rust {
            health_cmd("127.0.0.1")
        } else {
            format!(
                "node -e \"fetch('http://127.0.0.1:{APP_PORT}/').then(r=>process.exit(r.status<500?0:1)).catch(()=>process.exit(1))\""
            )
        };
        parts.extend([
            "--health-cmd".to_owned(),
            health,
            "--health-interval".into(),
            "10s".into(),
            "--health-timeout".into(),
            "5s".into(),
            "--health-retries".into(),
            "3".into(),
            "--health-start-period".into(),
            "15s".into(),
        ]);
        if rust {
            // A compiled application is up at once: do not wait an interval.
            parts.extend(argv(&["--health-start-interval", "1s"]));
        }
    }
    args.extend(parts);
    for (name, value) in &req.env {
        args.push("--env".into());
        args.push(format!("{name}={value}"));
    }
    if let Some(file) = env_file {
        args.push("--env-file".into());
        args.push(file.display().to_string());
    }
    let _ = ctx;
    args.push(req.image.as_str().to_owned());
    if isolated {
        args.extend(argv(&["sh", "-c", ISOLATED_APP_SCRIPT, "sh"]));
        args.push(own_alias(req.request_id));
    } else {
        args.extend(role.command(req.adapter));
    }
    args
}

/// How long the hashed files of an earlier release stay published: a page
/// cached by a browser still points at them.
const KEEP_HASHED: Duration = Duration::from_secs(30 * 24 * 3600);

/// Names the published copy leaves out: dot files, pages (the application
/// renders those) and anything executable or source-like that has no place in
/// a public file tree.
fn not_published(name: &str) -> bool {
    name.starts_with('.')
        || [
            ".html", ".htm", ".php", ".phtml", ".mjs", ".cjs", ".map", ".sql", ".sh", ".env",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// Publishes the build's client files (`dist/client`) for the ingress to
/// serve directly, as `<static root>/<domain>-assets/`. The copy is staged
/// beside the live one and swapped in by renames; between the two renames a
/// request for a published file is not found there and goes to the
/// application. The hashed files (`_astro/`) of the previous copy that are
/// newer than [`KEEP_HASHED`] are carried over, so a page cached before the
/// deploy still finds its files. A release without `dist/client` publishes
/// nothing. Returns whether anything was published.
fn publish_assets(
    ctx: &Context<'_>,
    domain: &Domain,
    release: &ManagedRoot,
) -> Result<bool, Error> {
    let open = |from: &ManagedRoot, name: &str| match from.open_child_dir_nofollow(&rel(name)) {
        Ok(dir) => Ok(Some(dir)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::Io(error)),
    };
    let Some(dist) = open(release, "dist")? else {
        return Ok(false);
    };
    let Some(client) = open(&dist, "client")? else {
        return Ok(false);
    };
    let static_root = ManagedRoot::open(ctx.static_root).map_err(Error::Io)?;
    let name = node_ingress::assets_dir_name(domain);
    let (live, staged, old) = (
        rel(&name),
        rel(format!("{name}.new")),
        rel(format!("{name}.old")),
    );
    for leftover in [&staged, &old] {
        if static_root.symlink_metadata(leftover).is_ok() {
            static_root.remove_dir_all(leftover).map_err(Error::Io)?;
        }
    }
    static_root.create_dir(&staged).map_err(Error::Io)?;
    static_root.set_mode(&staged, 0o755).map_err(Error::Io)?;
    let to = static_root.open_managed_dir(&staged).map_err(Error::Io)?;
    let mut copied = Copied::default();
    if let Err(error) = copy_tree(
        &client,
        &to,
        &CopyRules {
            skip: not_published,
            owner: None,
            max_entries: ARTIFACT_LIMITS.0,
            max_bytes: ARTIFACT_LIMITS.1,
        },
        0,
        &mut copied,
    ) {
        let _ = static_root.remove_dir_all(&staged);
        return Err(match error {
            crate::node_build::Error::Io(io) => Error::Io(io),
            _ => Error::Project("the client files cannot be published"),
        });
    }
    if let Ok(Some(previous)) = open_existing(&static_root, &live) {
        carry_hashed(&previous, &to);
    }
    if static_root.symlink_metadata(&live).is_ok() {
        static_root.rename(&live, &old).map_err(Error::Io)?;
    }
    static_root.rename(&staged, &live).map_err(Error::Io)?;
    let _ = static_root.remove_dir_all(&old);
    Ok(true)
}

fn open_existing(
    root: &ManagedRoot,
    name: &SiteRelativePath,
) -> Result<Option<ManagedRoot>, io::Error> {
    match root.open_managed_dir(name) {
        Ok(dir) => Ok(Some(dir)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Moves the hashed files of the previous copy that the new one does not have
/// and that are younger than [`KEEP_HASHED`] into the new copy. Best effort:
/// a file that cannot be moved is simply not kept.
fn carry_hashed(previous: &ManagedRoot, to: &ManagedRoot) {
    let astro = rel("_astro");
    let Ok(Some(from_dir)) = open_existing(previous, &astro) else {
        return;
    };
    if !to.exists(&astro) && (to.create_dir(&astro).is_err() || to.set_mode(&astro, 0o755).is_err())
    {
        return;
    }
    let Ok(Some(to_dir)) = open_existing(to, &astro) else {
        return;
    };
    let Ok(children) = from_dir.child_entries_bounded(ARTIFACT_LIMITS.0) else {
        return;
    };
    for child in children.into_iter().filter(|c| !c.is_dir) {
        let Some(file) = child
            .name
            .to_str()
            .and_then(|n| SiteRelativePath::parse(n).ok())
        else {
            continue;
        };
        let young = from_dir
            .modified(&file)
            .ok()
            .and_then(|at| at.elapsed().ok())
            .is_some_and(|age| age < KEEP_HASHED);
        if young && to_dir.symlink_metadata(&file).is_err() {
            let _ = from_dir.rename_to(&file, &to_dir, &file);
        }
    }
}

/// Makes a new release from a build artifact: copies it and installs the
/// production dependencies with the project's package manager in a sandbox.
/// The files that prove a build artifact or a kept release has the layout of
/// `adapter`.
fn required_files(adapter: Adapter) -> Vec<&'static str> {
    if adapter.is_compiled() {
        vec![adapter.entry()]
    } else {
        vec!["package.json", adapter.entry()]
    }
}

fn install_release(
    ctx: &Context<'_>,
    req: &DeployRequest,
    scope: &Scope,
    progress: &mut Progress,
    artifact: &ManagedRoot,
    manager: Option<PackageManager>,
    cancel: &CancellationToken,
) -> Result<(String, ManagedRoot), Error> {
    let id = req.request_id;
    let release_id = id.to_string();
    let release_rel = rel(format!("releases/{release_id}"));
    scope.root.create_dir(&release_rel).map_err(Error::Io)?;
    progress.release = true;
    let owner = root_owner(req.uid, req.gid);
    if let Some((uid, gid)) = owner {
        scope
            .root
            .chown(&release_rel, uid, gid)
            .map_err(Error::Io)?;
    }
    scope
        .root
        .set_mode(&release_rel, 0o755)
        .map_err(Error::Io)?;
    let release = scope
        .root
        .open_managed_dir(&release_rel)
        .map_err(Error::Io)?;
    let mut copied = Copied::default();
    copy_tree(
        artifact,
        &release,
        &CopyRules {
            skip: skip_nothing,
            owner,
            max_entries: ARTIFACT_LIMITS.0,
            max_bytes: ARTIFACT_LIMITS.1,
        },
        0,
        &mut copied,
    )
    .map_err(|error| match error {
        crate::node_build::Error::Io(io) => Error::Io(io),
        _ => Error::Project("the build artifact cannot be copied"),
    })?;
    // A compiled application has nothing to install.
    let Some(manager) = manager else {
        return Ok((release_id, release));
    };
    let release_dir = scope.dir.join("releases").join(&release_id);
    let install_name = format!("wcp-node-install-{id}");
    let mut install = sandbox_run_args(
        &install_name,
        (req.uid, req.gid),
        req.memory_mb.max(1024),
        release_dir
            .to_str()
            .ok_or(Error::Io(io::Error::other("path")))?,
        req.image.as_str(),
    );
    install.extend(manager.install_production());
    let output = docker(ctx, &install, INSTALL_TIMEOUT, cancel)?;
    if !exited_ok(&output) {
        docker_quiet(ctx, &argv(&["rm", "-f", &install_name]));
        return Err(Error::Docker {
            step: manager.install_phase(),
            diagnostics: SubprocessDiagnostics::from_output(ctx.docker_program, &output),
        });
    }
    Ok((release_id, release))
}

/// The previous container steps aside (kept, stopped, for the undo).
fn rotate_previous(
    ctx: &Context<'_>,
    _domain: &Domain,
    container: &str,
    previous_name: &str,
    progress: &mut Progress,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    docker_quiet(ctx, &argv(&["rm", "-f", previous_name]));
    if let Some(facts) = inspect(ctx, container)? {
        docker_ok(
            ctx,
            "docker rename",
            &argv(&["rename", container, previous_name]),
            DOCKER_TIMEOUT,
            cancel,
        )?;
        progress.previous = Some(facts.status == "running");
        docker_ok(
            ctx,
            "docker stop",
            &argv(&["stop", previous_name]),
            Duration::from_secs(90),
            cancel,
        )?;
    }
    Ok(())
}

/// The queue worker and the scheduler of a Laravel Rust application: the same
/// release as the application, replaced one by one with the old container kept
/// aside until the deploy commits. A role the deploy does not ask for is
/// stopped and removed, so a switched-off worker does not keep running.
#[allow(clippy::too_many_arguments)]
fn replace_companions(
    ctx: &Context<'_>,
    req: &DeployRequest,
    scope: &Scope,
    release: &str,
    env_file: Option<&Path>,
    progress: &mut Progress,
    cancel: &CancellationToken,
    roles: &[Role],
) -> Result<(), Error> {
    for (role, wanted) in [(Role::Queue, req.queue), (Role::Schedule, req.schedule)] {
        if !roles.contains(&role) {
            continue;
        }
        let name = role_container(&req.domain, role);
        let previous = format!("{name}-previous");
        docker_quiet(ctx, &argv(&["rm", "-f", &previous]));
        if let Some(facts) = inspect(ctx, &name)? {
            docker_ok(
                ctx,
                "docker rename",
                &argv(&["rename", &name, &previous]),
                DOCKER_TIMEOUT,
                cancel,
            )?;
            progress.companions.push(CompanionProgress {
                role,
                previous: Some(facts.status == "running"),
                started: false,
            });
            docker_ok(
                ctx,
                "docker stop",
                &argv(&["stop", &previous]),
                Duration::from_secs(90),
                cancel,
            )?;
        }
        if wanted {
            let output = docker(
                ctx,
                &run_args(ctx, req, scope, release, role, env_file),
                Duration::from_secs(120),
                cancel,
            )?;
            // Whatever `docker run` left under this name is the deploy's to undo.
            match progress.companions.iter_mut().find(|c| c.role == role) {
                Some(existing) => existing.started = true,
                None => progress.companions.push(CompanionProgress {
                    role,
                    previous: None,
                    started: true,
                }),
            }
            if !exited_ok(&output) {
                return Err(Error::Docker {
                    step: role.what(),
                    diagnostics: SubprocessDiagnostics::from_output(ctx.docker_program, &output),
                });
            }
        }
    }
    Ok(())
}

fn deploy_steps(
    ctx: &Context<'_>,
    req: &DeployRequest,
    scope: &Scope,
    progress: &mut Progress,
    cancel: &CancellationToken,
) -> Result<DeployResult, Error> {
    let id = req.request_id;
    let domain = &req.domain;
    let container = node_ingress::container_name(domain);
    let previous_name = format!("{container}-previous");
    let network = node_ingress::network_name(domain);

    // The files, by id: no path comes from the request. A build artifact
    // becomes a new release below; a kept release is started as it is.
    let (artifact, manager) = match req.source {
        DeploySource::Build(build_id) => {
            let hash = crate::transaction::resource_lock::canonical_hash(&req.project_root);
            let artifact = ctx
                .engine_state
                .open_managed_dir(&rel(format!("node-build/{hash}/artifacts/{build_id}")))
                .map_err(|_| Error::Project("the build artifact does not exist"))?;
            // A Rust artifact is the whole release: nothing is installed.
            let manager = if req.adapter.is_compiled() {
                None
            } else {
                Some(PackageManager::detect(&artifact).map_err(|_| {
                    Error::Project(
                        "the build artifact is not a server build (build it with server: true)",
                    )
                })?)
            };
            for needed in required_files(req.adapter) {
                if !artifact.exists(&rel(needed)) {
                    return Err(Error::Project(if req.adapter.is_laravel() {
                        "the build artifact is not a Rust build (build it with kind: rust)"
                    } else if req.adapter.is_compiled() {
                        "the build artifact is not a compiled build (build it with kind: rust or go)"
                    } else {
                        "the build artifact is not a server build (build it with server: true)"
                    }));
                }
            }
            (Some(artifact), manager)
        }
        DeploySource::Release(_) => (None, None),
    };

    // The ingress must be up, and the domain's route must be free or ours.
    match inspect(ctx, INGRESS_CONTAINER)? {
        Some(facts) if facts.status == "running" => {}
        _ => return Err(Error::Conflict("the ingress container is not running")),
    }
    let live = route_path(domain);
    for suffix in ["caddyfile.disabled", "maintenance-backup"] {
        if read_route(ctx, &rel(format!("{domain}.{suffix}")))?.is_some() {
            return Err(Error::Conflict(
                "the domain's route is disabled or parked; it cannot be replaced",
            ));
        }
    }
    let wanted = route_for(domain, req.adapter);
    let previous_route = read_route(ctx, &live)?;
    if previous_route
        .as_deref()
        .is_some_and(|text| !node_ingress::is_managed(domain, text))
    {
        return Err(Error::Conflict(
            "the domain already has a route that is not managed Node hosting",
        ));
    }

    // 1. The release: the artifact, copied, with production dependencies
    //    installed from the lockfile in a sandbox (or a kept release, as it
    //    is). The data directory belongs to the application's identity.
    if let Some((uid, gid)) = root_owner(req.uid, req.gid) {
        scope
            .root
            .chown(&rel("data"), uid, gid)
            .map_err(Error::Io)?;
    }
    scope
        .root
        .set_mode(&rel("data"), 0o750)
        .map_err(Error::Io)?;
    let (release_id, release) = match (&artifact, manager) {
        (Some(artifact), manager) => {
            install_release(ctx, req, scope, progress, artifact, manager, cancel)?
        }
        _ => {
            let DeploySource::Release(kept) = req.source else {
                return Err(Error::Project("the release source is not usable"));
            };
            let release = scope
                .root
                .open_managed_dir(&rel(format!("releases/{kept}")))
                .map_err(|_| Error::Project("the release does not exist (it was removed)"))?;
            for needed in required_files(req.adapter) {
                if !release.exists(&rel(needed)) {
                    return Err(Error::Project("the release is incomplete"));
                }
            }
            (kept.to_string(), release)
        }
    };

    // 2. The application's own network, joined by the ingress.
    let exists = docker(
        ctx,
        &argv(&["network", "inspect", "--format", "{{.Name}}", &network]),
        DOCKER_TIMEOUT,
        cancel,
    )?;
    if !exited_ok(&exists) {
        docker_ok(
            ctx,
            "docker network create",
            &argv(&[
                "network",
                "create",
                "--label",
                &format!("{LABEL_APP}={domain}"),
                &network,
            ]),
            DOCKER_TIMEOUT,
            cancel,
        )?;
    }
    let connect = docker(
        ctx,
        &argv(&["network", "connect", &network, INGRESS_CONTAINER]),
        DOCKER_TIMEOUT,
        cancel,
    )?;
    if !exited_ok(&connect) && !connect.stderr.text().contains("already exists") {
        return Err(Error::Docker {
            step: "docker network connect",
            diagnostics: SubprocessDiagnostics::from_output(ctx.docker_program, &connect),
        });
    }

    // 4. The new container. Secrets reach it through a root-only env file that
    //    is removed when the deploy ends (the guard), on every path.
    let secret_file = secret_env_file(scope, id, &req.secret_env)?;
    let env_file = secret_file.as_ref().map(|(_, path)| path.as_path());
    if req.backend_network {
        require_backend_network(ctx, cancel)?;
    }

    // 3b. The database migration runs in a one-shot container of the new
    //     release while the previous application still serves. A migration
    //     that already ran is not undone by a later failure; the caller is
    //     told (the deploy fails after it, not before).
    if req.migrate {
        docker_quiet(
            ctx,
            &argv(&["rm", "-f", &role_container(domain, Role::Migrate)]),
        );
        let migrated = docker(
            ctx,
            &run_args(ctx, req, scope, &release_id, Role::Migrate, env_file),
            MIGRATE_TIMEOUT,
            cancel,
        );
        let migrated = match migrated {
            Ok(output) => output,
            Err(error) => {
                docker_quiet(
                    ctx,
                    &argv(&["rm", "-f", &role_container(domain, Role::Migrate)]),
                );
                return Err(error);
            }
        };
        if !exited_ok(&migrated) {
            docker_quiet(
                ctx,
                &argv(&["rm", "-f", &role_container(domain, Role::Migrate)]),
            );
            return Err(Error::Docker {
                step: Role::Migrate.what(),
                diagnostics: SubprocessDiagnostics::from_output(ctx.docker_program, &migrated),
            });
        }
    }
    rotate_previous(ctx, domain, &container, &previous_name, progress, cancel)?;
    let started = docker(
        ctx,
        &run_args(ctx, req, scope, &release_id, Role::App, env_file),
        Duration::from_secs(120),
        cancel,
    )?;
    progress.new_container = true;
    if !exited_ok(&started) {
        return Err(Error::Docker {
            step: "docker run",
            diagnostics: SubprocessDiagnostics::from_output(ctx.docker_program, &started),
        });
    }
    if req.backend_network {
        // Created on the data network; the ingress reaches it on its own, and
        // the application listens only there.
        docker_ok(
            ctx,
            "docker network connect",
            &argv(&[
                "network",
                "connect",
                "--alias",
                &own_alias(req.request_id),
                &network,
                &container,
            ]),
            DOCKER_TIMEOUT,
            cancel,
        )?;
        docker_ok(
            ctx,
            "docker start",
            &argv(&["start", &container]),
            DOCKER_TIMEOUT,
            cancel,
        )?;
    }
    let poll = if req.adapter.is_compiled() {
        ctx.poll_interval.min(RUST_POLL_INTERVAL)
    } else {
        ctx.poll_interval
    };
    wait_healthy(ctx, &container, poll, cancel)?;

    // 5. The hashed client files go where the ingress serves them from, then
    //    the route, then proof through the ingress itself. A file the ingress
    //    cannot find there still reaches the application.
    publish_assets(ctx, domain, &release)?;
    activate_route(ctx, domain, &wanted, previous_route.as_deref())?;
    progress.route_changed = Some(previous_route.clone());
    probe_through_ingress(ctx, domain)?;
    if req.adapter.is_laravel() {
        replace_companions(
            ctx,
            req,
            scope,
            &release_id,
            env_file,
            progress,
            cancel,
            &[Role::Queue, Role::Schedule],
        )?;
    }

    // 6. Committed: the previous container and old releases go.
    docker_quiet(ctx, &argv(&["rm", "-f", &previous_name]));
    for role in [Role::Queue, Role::Schedule] {
        docker_quiet(
            ctx,
            &argv(&[
                "rm",
                "-f",
                &format!("{}-previous", role_container(domain, role)),
            ]),
        );
    }
    prune_releases(scope, &release_id);
    Ok(DeployResult {
        domain: domain.to_string(),
        release_id: RequestId::parse(&release_id)
            .map_err(|_| Error::Project("the release id is not usable"))?,
        container,
        network,
        image: req.image.as_str().to_owned(),
        port: APP_PORT,
        health: "healthy".into(),
        deployed_at_unix_secs: now_secs(),
    })
}

/// Keeps the newest releases (by modification time) and the one in use.
fn prune_releases(scope: &Scope, current: &str) {
    let Ok(dir) = scope.root.open_managed_dir(&rel("releases")) else {
        return;
    };
    let Ok(children) = dir.child_entries() else {
        return;
    };
    let mut entries: Vec<(SystemTime, SiteRelativePath, String)> = children
        .into_iter()
        .filter_map(|child| {
            let name = child.name.to_str()?.to_owned();
            let path = SiteRelativePath::parse(&name).ok()?;
            Some((dir.modified(&path).ok()?, path, name))
        })
        .collect();
    entries.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path, name) in entries.into_iter().skip(KEEP_RELEASES) {
        if name != current {
            let _ = dir.remove_dir_all(&path);
        }
    }
}

/// Puts the host back as it was before the deploy. `false` when a step of the
/// undo itself failed.
fn rollback(ctx: &Context<'_>, req: &DeployRequest, scope: &Scope, progress: &Progress) -> bool {
    let domain = &req.domain;
    let container = node_ingress::container_name(domain);
    let previous_name = format!("{container}-previous");
    let mut clean = true;
    docker_quiet(
        ctx,
        &argv(&["rm", "-f", &format!("wcp-node-install-{}", req.request_id)]),
    );
    if let Some(previous_route) = &progress.route_changed {
        let wanted = route_for(domain, req.adapter);
        let restored = match previous_route {
            Some(text) => activate_route(ctx, domain, text, Some(&wanted)).is_ok(),
            None => remove_route(ctx, domain, &wanted).is_ok(),
        };
        clean &= restored;
    }
    if progress.new_container {
        clean &= docker_quiet(ctx, &argv(&["rm", "-f", &container]));
    }
    for companion in &progress.companions {
        let name = role_container(domain, companion.role);
        if companion.started {
            clean &= docker_quiet(ctx, &argv(&["rm", "-f", &name]));
        }
        if let Some(was_running) = companion.previous {
            clean &= docker_quiet(ctx, &argv(&["rename", &format!("{name}-previous"), &name]));
            if was_running {
                clean &= docker_quiet(ctx, &argv(&["start", &name]));
            }
        }
    }
    docker_quiet(
        ctx,
        &argv(&["rm", "-f", &role_container(domain, Role::Migrate)]),
    );
    if let Some(was_running) = progress.previous {
        clean &= docker_quiet(ctx, &argv(&["rename", &previous_name, &container]));
        if was_running {
            clean &= docker_quiet(ctx, &argv(&["start", &container]));
        }
    }
    if progress.release {
        clean &= scope
            .root
            .remove_dir_all(&rel(format!("releases/{}", req.request_id)))
            .is_ok();
    }
    clean
}

pub fn deploy(
    ctx: &Context<'_>,
    req: &DeployRequest,
    cancel: &CancellationToken,
) -> Result<DeployResult, Error> {
    let scope = open_scope(ctx, &req.domain)?;
    let value = transact(
        &scope,
        DEPLOY,
        req.request_id,
        req.idempotency_key.as_ref(),
        || {
            let mut progress = Progress::default();
            match deploy_steps(ctx, req, &scope, &mut progress, cancel) {
                Ok(result) => Ok(serde_json::to_value(&result).unwrap()),
                Err(error) => {
                    if rollback(ctx, req, &scope, &progress) {
                        Err(error)
                    } else {
                        Err(Error::RollbackIncomplete(Box::new(error)))
                    }
                }
            }
        },
    );
    typed(value)
}

fn typed<T: serde::de::DeserializeOwned>(
    value: Result<serde_json::Value, Error>,
) -> Result<T, Error> {
    match value {
        Ok(value) => {
            serde_json::from_value(value).map_err(|error| Error::Io(io::Error::other(error)))
        }
        Err(Error::PostCommit { result }) => Err(Error::PostCommit { result }),
        Err(error) => Err(error),
    }
}

// ───────────────────────────── status / restart / remove ─────────────────────────────

/// The release ids on disk, newest first (by modification time).
fn kept_releases(ctx: &Context<'_>, domain: &Domain) -> Option<Vec<String>> {
    let dir = ctx
        .engine_state
        .open_managed_dir(&rel(format!("node-app/{domain}/releases")))
        .ok()?;
    let mut entries: Vec<(SystemTime, String)> = dir
        .child_entries()
        .ok()?
        .into_iter()
        .filter_map(|child| {
            let name = child.name.to_str()?.to_owned();
            RequestId::parse(&name).ok()?;
            Some((dir.modified(&rel(name.as_str())).ok()?, name))
        })
        .collect();
    entries.sort_by(|a, b| b.0.cmp(&a.0));
    Some(entries.into_iter().map(|(_, name)| name).collect())
}

pub fn status(ctx: &Context<'_>, domain: &Domain) -> Result<AppStatus, Error> {
    let container = node_ingress::container_name(domain);
    let facts = inspect(ctx, &container)?;
    let route_managed = read_route(ctx, &route_path(domain)).ok().map(|route| {
        route
            .as_deref()
            .is_some_and(|text| node_ingress::is_managed(domain, text))
    });
    let releases = kept_releases(ctx, domain);
    Ok(match facts {
        None => AppStatus {
            domain: domain.to_string(),
            state: "absent".into(),
            health: None,
            restart_count: None,
            oom_killed: None,
            last_exit_code: None,
            memory_limit_mb: None,
            started_at: None,
            image: None,
            release_id: None,
            route_managed,
            releases,
            queue: companion_state(ctx, domain, Role::Queue),
            schedule: companion_state(ctx, domain, Role::Schedule),
        },
        Some(facts) => AppStatus {
            domain: domain.to_string(),
            state: facts.status,
            health: Some(facts.health),
            restart_count: Some(facts.restart_count),
            oom_killed: facts.oom_killed,
            last_exit_code: facts.exit_code,
            memory_limit_mb: facts.memory_limit_mb,
            started_at: Some(facts.started_at),
            image: Some(facts.image),
            release_id: (!facts.release.is_empty()).then_some(facts.release),
            route_managed,
            releases,
            queue: companion_state(ctx, domain, Role::Queue),
            schedule: companion_state(ctx, domain, Role::Schedule),
        },
    })
}

/// The state of a companion container: docker's own word, `absent` when there
/// is none, `None` when docker could not be asked.
fn companion_state(ctx: &Context<'_>, domain: &Domain, role: Role) -> Option<String> {
    match inspect(ctx, &role_container(domain, role)) {
        Ok(Some(facts)) => Some(facts.status),
        Ok(None) => Some("absent".into()),
        Err(_) => None,
    }
}

/// Starts or stops the queue worker and the scheduler of the running release
/// and nothing else: the application is not restarted and a container that
/// already is as asked is left alone. The request is a deploy request that
/// names the running release (`releaseId`), so the secrets come from the
/// caller as at a deploy and the engine keeps none; a release that is not the
/// running one is refused. Only Laravel Rust has these containers.
pub fn set_companions(
    ctx: &Context<'_>,
    req: &DeployRequest,
    cancel: &CancellationToken,
) -> Result<CompanionsResult, Error> {
    let DeploySource::Release(release) = req.source else {
        return Err(Error::Project("name the running release (releaseId)"));
    };
    if !req.adapter.is_laravel() {
        return Err(Error::Project(
            "only a Laravel Rust application has a queue worker and a scheduler",
        ));
    }
    let scope = open_scope(ctx, &req.domain)?;
    let value = transact(
        &scope,
        SET_COMPANIONS,
        req.request_id,
        req.idempotency_key.as_ref(),
        || {
            let mut progress = Progress::default();
            match set_companions_steps(
                ctx,
                req,
                &scope,
                &release.to_string(),
                &mut progress,
                cancel,
            ) {
                Ok(result) => Ok(serde_json::to_value(&result).unwrap()),
                Err(error) => {
                    if rollback(ctx, req, &scope, &progress) {
                        Err(error)
                    } else {
                        Err(Error::RollbackIncomplete(Box::new(error)))
                    }
                }
            }
        },
    );
    typed(value)
}

fn set_companions_steps(
    ctx: &Context<'_>,
    req: &DeployRequest,
    scope: &Scope,
    release: &str,
    progress: &mut Progress,
    cancel: &CancellationToken,
) -> Result<CompanionsResult, Error> {
    let container = node_ingress::container_name(&req.domain);
    let app = inspect(ctx, &container)?.ok_or(Error::Project("the application is not deployed"))?;
    if app.release != release {
        return Err(Error::Conflict("another release is running"));
    }
    if app.status != "running" {
        return Err(Error::Conflict("the application is not running"));
    }
    // Only a container that is not as asked is touched.
    let mut roles = Vec::new();
    for (role, wanted) in [(Role::Queue, req.queue), (Role::Schedule, req.schedule)] {
        let state = companion_state(ctx, &req.domain, role);
        let state = state.as_deref();
        if (wanted && state != Some("running")) || (!wanted && state != Some("absent")) {
            roles.push(role);
        }
    }
    if !roles.is_empty() {
        if req.backend_network {
            require_backend_network(ctx, cancel)?;
        }
        let secret_file = secret_env_file(scope, req.request_id, &req.secret_env)?;
        let env_file = secret_file.as_ref().map(|(_, path)| path.as_path());
        replace_companions(ctx, req, scope, release, env_file, progress, cancel, &roles)?;
        for role in roles {
            docker_quiet(
                ctx,
                &argv(&[
                    "rm",
                    "-f",
                    &format!("{}-previous", role_container(&req.domain, role)),
                ]),
            );
        }
    }
    Ok(CompanionsResult {
        domain: req.domain.to_string(),
        queue: companion_state(ctx, &req.domain, Role::Queue),
        schedule: companion_state(ctx, &req.domain, Role::Schedule),
        changed_at_unix_secs: now_secs(),
    })
}

pub fn restart(
    ctx: &Context<'_>,
    req: &DomainRequest,
    cancel: &CancellationToken,
) -> Result<RestartResult, Error> {
    let scope = open_scope(ctx, &req.domain)?;
    let value = transact(
        &scope,
        RESTART,
        req.request_id,
        req.idempotency_key.as_ref(),
        || {
            let container = node_ingress::container_name(&req.domain);
            if inspect(ctx, &container)?.is_none() {
                return Err(Error::Project("the application is not deployed"));
            }
            docker_ok(
                ctx,
                "docker restart",
                &argv(&["restart", &container]),
                Duration::from_secs(90),
                cancel,
            )?;
            wait_healthy(ctx, &container, ctx.poll_interval, cancel)?;
            // The worker and the scheduler restart with the application: they
            // hold the same release in memory.
            for role in [Role::Queue, Role::Schedule] {
                let name = role_container(&req.domain, role);
                if inspect(ctx, &name)?.is_some() {
                    docker_ok(
                        ctx,
                        "docker restart",
                        &argv(&["restart", &name]),
                        Duration::from_secs(90),
                        cancel,
                    )?;
                }
            }
            Ok(serde_json::to_value(RestartResult {
                domain: req.domain.to_string(),
                health: "healthy".into(),
                restarted_at_unix_secs: now_secs(),
            })
            .unwrap())
        },
    );
    typed(value)
}

pub fn remove(
    ctx: &Context<'_>,
    req: &DomainRequest,
    cancel: &CancellationToken,
) -> Result<RemoveResult, Error> {
    let scope = open_scope(ctx, &req.domain)?;
    let value = transact(
        &scope,
        REMOVE,
        req.request_id,
        req.idempotency_key.as_ref(),
        || {
            let domain = &req.domain;
            let container = node_ingress::container_name(domain);
            let network = node_ingress::network_name(domain);
            // The route first, so no request reaches a container being removed.
            let mut route_removed = false;
            if let Some(route) = read_route(ctx, &route_path(domain))? {
                if node_ingress::is_managed(domain, &route) {
                    remove_route(ctx, domain, &route)?;
                    route_removed = true;
                }
            }
            let mut names = vec![container.clone(), format!("{container}-previous")];
            for role in [Role::Queue, Role::Schedule, Role::Migrate] {
                let name = role_container(domain, role);
                names.push(format!("{name}-previous"));
                names.push(name);
            }
            for name in names {
                let output = docker(ctx, &argv(&["rm", "-f", &name]), DOCKER_TIMEOUT, cancel)?;
                if !exited_ok(&output) && !output.stderr.text().contains("No such") {
                    return Err(Error::Docker {
                        step: "docker rm",
                        diagnostics: SubprocessDiagnostics::from_output(
                            ctx.docker_program,
                            &output,
                        ),
                    });
                }
            }
            docker_quiet(
                ctx,
                &argv(&[
                    "network",
                    "disconnect",
                    "--force",
                    &network,
                    INGRESS_CONTAINER,
                ]),
            );
            docker_quiet(ctx, &argv(&["network", "rm", &network]));
            if let Ok(static_root) = ManagedRoot::open(ctx.static_root) {
                for suffix in ["", ".new", ".old"] {
                    let path = rel(format!("{}{suffix}", node_ingress::assets_dir_name(domain)));
                    if static_root.symlink_metadata(&path).is_ok() {
                        static_root.remove_dir_all(&path).map_err(Error::Io)?;
                    }
                }
            }
            scope
                .root
                .remove_dir_all(&rel("releases"))
                .map_err(Error::Io)?;
            scope
                .root
                .create_dir_all(&rel("releases"))
                .map_err(Error::Io)?;
            if req.delete_data {
                scope.root.remove_dir_all(&rel("data")).map_err(Error::Io)?;
                scope.root.create_dir_all(&rel("data")).map_err(Error::Io)?;
            }
            Ok(serde_json::to_value(RemoveResult {
                domain: domain.to_string(),
                route_removed,
                data_deleted: req.delete_data,
                removed_at_unix_secs: now_secs(),
            })
            .unwrap())
        },
    );
    typed(value)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    const ID: &str = "123e4567-e89b-12d3-a456-426614174000";
    const ID2: &str = "123e4567-e89b-12d3-a456-426614174001";
    const ID3: &str = "123e4567-e89b-12d3-a456-426614174002";
    const BUILD: &str = "123e4567-e89b-12d3-a456-4266141740aa";
    const DOMAIN: &str = "app.example.test";
    const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    const ROOT: &str = "/var/www/app.example.test";

    struct Host {
        dir: tempfile::TempDir,
        state: PathBuf,
        ingress: TrustedRoot,
        static_root: TrustedRoot,
        compose: compose::Access,
        docker: String,
    }

    fn managed(path: &Path) -> ManagedRoot {
        ManagedRoot::open(&TrustedRoot::parse(path).unwrap()).unwrap()
    }

    /// A host with a fake `docker` that keeps container state in files
    /// (`c-<name>` holds `status|health|restarts|started|image|release|oom|exit|memory`), logs
    /// every call and fails the steps named by `fail-*` marker files; and a
    /// fake `docker compose exec` that answers the ingress probe.
    fn host() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let ingress = dir.path().join("ingress");
        let control = dir.path().join("control");
        for path in [
            &state,
            &ingress,
            &control,
            &dir.path().join("bin"),
            &dir.path().join("static"),
        ] {
            fs::create_dir(path).unwrap();
        }
        // An artifact of a server build.
        let hash = crate::transaction::resource_lock::canonical_hash(Path::new(ROOT));
        let artifact = state.join(format!("node-build/{hash}/artifacts/{BUILD}"));
        fs::create_dir_all(artifact.join("dist/server")).unwrap();
        fs::write(artifact.join("package.json"), "{}").unwrap();
        fs::write(artifact.join("package-lock.json"), "{}").unwrap();
        fs::write(artifact.join("dist/server/entry.mjs"), "// entry").unwrap();
        fs::create_dir_all(artifact.join("dist/client/_astro")).unwrap();
        fs::write(
            artifact.join("dist/client/_astro/app.abc123.js"),
            "// asset",
        )
        .unwrap();
        // The ingress container is up.
        fs::write(
            control.join("c-wcp-ingress-1"),
            "running|none|0|2026-01-01T00:00:00Z|ingress||false|0|0\n",
        )
        .unwrap();
        let docker = control.join("docker");
        fs::write(
            &docker,
            format!(
                r#"#!/bin/sh
C='{control}'
printf '%s\n' "$*" >> "$C/calls.log"
for last; do :; done
name=
prev=
for arg in "$@"; do
  [ "$prev" = "--name" ] && name="$arg"
  prev="$arg"
done
case "$1" in
  container)
    if [ -f "$C/c-$last" ]; then cat "$C/c-$last"; exit 0; fi
    echo "Error: No such container: $last" >&2; exit 1 ;;
  run|create)
    case "$*" in
      *"npm ci"*|*"corepack pnpm install"*|*"yarn install"*) [ -f "$C/fail-install" ] && exit 1; exit 0 ;;
      *"migrate --force"*) if [ -f "$C/fail-migrate" ]; then echo "migration boom" >&2; exit 1; fi; exit 0 ;;
      *"--detach"*|"create "*)
        [ -f "$C/fail-run" ] && exit 1
        case "$name" in *-queue) [ -f "$C/fail-queue" ] && exit 1 ;; esac
        health=healthy; [ -f "$C/unhealthy" ] && health=unhealthy
        rel=
        for arg in "$@"; do case "$arg" in wcp.node-release=*) rel="${{arg#wcp.node-release=}}" ;; esac; done
        echo "running|$health|0|2026-01-02T00:00:00Z|image@sha256:00|$rel|false|0|536870912" > "$C/c-$name"
        echo "container-id"; exit 0 ;;
    esac ;;
  rename) mv "$C/c-$2" "$C/c-$3" ;;
  pause) sed 's/^running/paused/' "$C/c-$last" > "$C/tmp" && mv "$C/tmp" "$C/c-$last" ;;
  unpause) sed 's/^paused/running/' "$C/c-$last" > "$C/tmp" && mv "$C/tmp" "$C/c-$last" ;;
  exec)
    case "$*" in
      *pg_dump*|*mariadb-dump*) [ -f "$C/fail-dump" ] && exit 1; echo "-- the dump" ;;
      *COUNT*|*count*) if [ -f "$C/db-not-empty" ]; then echo 3; else echo 0; fi ;;
      *ON_ERROR_STOP*) [ -f "$C/fail-load" ] && exit 1; cat > "$C/loaded.sql" ;;
    esac ;;
  stop) sed 's/^running/exited/' "$C/c-$last" > "$C/tmp" && mv "$C/tmp" "$C/c-$last" ;;
  start) sed 's/^exited/running/' "$C/c-$last" > "$C/tmp" && mv "$C/tmp" "$C/c-$last" ;;
  restart) [ -f "$C/c-$last" ] || exit 1 ;;
  rm) rm -f "$C/c-$last" ;;
  network)
    case "$2" in
      inspect) [ -f "$C/net-$last" ] || exit 1 ;;
      create) touch "$C/net-$last" ;;
      rm) rm -f "$C/net-$last" ;;
    esac ;;
esac
exit 0
"#,
                control = control.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
        compose::write_fake_docker(
            &dir.path().join("bin"),
            &format!(
                r#"control='{control}'
printf '%s\n' "$*" >> "$control/compose.calls"
case "$*" in
  *curl*) if [ -f "$control/probe-fail" ]; then printf 502; else printf 200; fi ;;
esac
exit 0"#,
                control = control.display()
            ),
        );
        let compose = compose::Access::default()
            .stack_dir(dir.path())
            .docker_path(dir.path().join("bin"));
        Host {
            state,
            ingress: TrustedRoot::parse(&ingress).unwrap(),
            static_root: TrustedRoot::parse(dir.path().join("static")).unwrap(),
            compose,
            docker: docker.to_string_lossy().into_owned(),
            dir,
        }
    }

    impl Host {
        fn control(&self, name: &str) -> PathBuf {
            self.dir.path().join("control").join(name)
        }
        fn mark(&self, name: &str) {
            fs::write(self.control(name), "").unwrap();
        }
        fn calls(&self) -> Vec<String> {
            fs::read_to_string(self.control("calls.log"))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }
        fn route(&self) -> Option<String> {
            fs::read_to_string(self.dir.path().join(format!("ingress/{DOMAIN}.caddyfile"))).ok()
        }
        fn container(&self, name: &str) -> Option<String> {
            fs::read_to_string(self.control(&format!("c-{name}"))).ok()
        }
        fn run<T>(&self, f: impl FnOnce(&Context<'_>) -> T) -> T {
            let state = managed(&self.state);
            let ctx = Context {
                engine_state: &state,
                state_path: &self.state,
                ingress_root: &self.ingress,
                static_root: &self.static_root,
                compose: &self.compose,
                docker_program: &self.docker,
                poll_interval: Duration::from_millis(5),
                health_timeout: Duration::from_millis(100),
            };
            f(&ctx)
        }
    }

    fn plan(extra: &str) -> String {
        format!(
            r#"{{"domain":"{DOMAIN}","projectRoot":"{ROOT}","buildId":"{BUILD}","image":"docker.io/library/node@sha256:{DIGEST}","uid":1000,"gid":1000,"adapter":"astro-node"{extra}}}"#
        )
    }

    fn deploy_with(
        h: &Host,
        extra: &str,
        id: &str,
        key: Option<&str>,
    ) -> Result<DeployResult, Error> {
        let request = DeployRequest::parse(&plan(extra), id, key).unwrap();
        h.run(|ctx| deploy(ctx, &request, &CancellationToken::default()))
    }

    fn name() -> String {
        node_ingress::container_name(&Domain::parse(DOMAIN).unwrap())
    }

    #[test]
    fn requests_are_validated_in_full() {
        let ok = |extra: &str| DeployRequest::parse(&plan(extra), ID, None);
        assert!(ok("").is_ok());
        assert!(
            ok(r#","memoryMb":1024,"env":{"PUBLIC_SITE":"x"},"secretEnv":{"API_KEY":"s3cret"}"#)
                .is_ok()
        );
        for (extra, error) in [
            (r#","command":"sh""#, RequestError::InvalidJson),
            (r#","memoryMb":64"#, RequestError::InvalidLimit),
            (r#","memoryMb":99999"#, RequestError::InvalidLimit),
            (r#","env":{"lower":"x"}"#, RequestError::InvalidEnv),
            (r#","env":{"1A":"x"}"#, RequestError::InvalidEnv),
            (r#","env":{"A B":"x"}"#, RequestError::InvalidEnv),
            (r#","env":{"PORT":"1"}"#, RequestError::InvalidEnv),
            (
                r#","env":{"NODE_OPTIONS":"--inspect"}"#,
                RequestError::InvalidEnv,
            ),
            (r#","env":{"A":"line\nbreak"}"#, RequestError::InvalidEnv),
            (
                r#","env":{"A":"1"},"secretEnv":{"A":"2"}"#,
                RequestError::InvalidEnv,
            ),
        ] {
            assert_eq!(ok(extra).unwrap_err(), error, "{extra}");
        }
        let with = |from: &str, to: &str| plan("").replace(from, to);
        let d = format!("docker.io/library/node@sha256:{DIGEST}");
        for (body, error) in [
            (
                with("app.example.test", "Bad_Domain"),
                RequestError::InvalidDomain,
            ),
            (with(ROOT, "var/www"), RequestError::InvalidRoot),
            (with(ROOT, "/var/www/../etc"), RequestError::InvalidRoot),
            (with(BUILD, "nope"), RequestError::InvalidBuildId),
            (with(&d, "node:24"), RequestError::InvalidImage),
            (
                with(
                    &d,
                    "evil.example.com/n@sha256:0000000000000000000000000000000000000000000000000000000000000000",
                ),
                RequestError::InvalidImage,
            ),
            (
                with("\"uid\":1000", "\"uid\":0"),
                RequestError::InvalidIdentity,
            ),
            (
                with("astro-node", "npm-start"),
                RequestError::InvalidAdapter,
            ),
        ] {
            assert_eq!(
                DeployRequest::parse(&body, ID, None).unwrap_err(),
                error,
                "{body}"
            );
        }
        assert_eq!(
            DeployRequest::parse(&plan(""), "x", None).unwrap_err(),
            RequestError::InvalidRequestId
        );
        // A secret never shows in the debug text of a request.
        let request =
            DeployRequest::parse(&plan(r#","secretEnv":{"API_KEY":"s3cret"}"#), ID, None).unwrap();
        assert!(!format!("{request:?}").contains("s3cret"));
    }

    #[test]
    fn deploys_in_a_sandbox_behind_its_own_route_and_replays() {
        let h = host();
        let result = deploy_with(&h, "", ID, Some("k1")).unwrap();
        assert_eq!(result.health, "healthy");
        assert_eq!(result.container, name());
        let domain = Domain::parse(DOMAIN).unwrap();
        assert_eq!(
            h.route().as_deref(),
            Some(node_ingress::render(&domain).as_str())
        );

        let calls = h.calls();
        let at = |needle: &str| {
            calls
                .iter()
                .position(|c| c.contains(needle))
                .unwrap_or_else(|| panic!("no call with {needle}: {calls:?}"))
        };
        // The order: ingress check, install, network, connect, run.
        assert!(at("container inspect") < at("npm ci"));
        assert!(at("npm ci") < at("network create"));
        assert!(at("network create") < at("network connect"));
        assert!(at("network connect") < at("--detach"));
        let run = &calls[at("--detach")];
        for flag in [
            "--user 1000:1000",
            "--cap-drop ALL",
            "--security-opt no-new-privileges",
            "--read-only",
            "--pids-limit 512",
            "--memory 512m",
            "--restart unless-stopped",
            "target=/app,readonly",
            "target=/data",
            "NODE_ENV=production",
            "--health-cmd",
            &format!("--network {}", node_ingress::network_name(&domain)),
            "node ./dist/server/entry.mjs",
        ] {
            assert!(run.contains(flag), "{flag} missing in {run}");
        }
        for forbidden in [
            "--publish",
            " -p ",
            "docker.sock",
            "--privileged",
            "--network host",
            "--pid host",
        ] {
            assert!(!run.contains(forbidden), "{forbidden} in {run}");
        }
        // The release holds the artifact; the data directory exists.
        let release = h.state.join(format!("node-app/{DOMAIN}/releases/{ID}"));
        assert!(release.join("dist/server/entry.mjs").exists());
        assert!(h.state.join(format!("node-app/{DOMAIN}/data")).is_dir());
        // The install ran in the sandbox on the release, production only.
        let install = &calls[at("npm ci")];
        assert!(install.contains("--cap-drop ALL") && install.contains("--read-only"));
        assert!(install.contains("npm ci --omit=dev --no-audit --no-fund"));

        let before = h.calls().len();
        let replay = deploy_with(&h, "", ID2, Some("k1")).unwrap();
        assert_eq!(replay.release_id, result.release_id);
        assert_eq!(h.calls().len(), before, "a replay must not touch docker");
    }

    fn rollback_plan(release: &str, extra: &str) -> String {
        format!(
            r#"{{"domain":"{DOMAIN}","projectRoot":"{ROOT}","releaseId":"{release}","image":"docker.io/library/node@sha256:{DIGEST}","uid":1000,"gid":1000,"adapter":"astro-node"{extra}}}"#
        )
    }

    fn rollback_to(h: &Host, release: &str, id: &str) -> Result<DeployResult, Error> {
        let request = DeployRequest::parse(&rollback_plan(release, ""), id, None).unwrap();
        h.run(|ctx| deploy(ctx, &request, &CancellationToken::default()))
    }

    #[test]
    fn a_release_is_named_by_exactly_one_of_build_and_release() {
        let both = plan(&format!(r#","releaseId":"{ID}""#));
        let neither = plan("").replace(&format!(r#""buildId":"{BUILD}","#), "");
        for (json, ok) in [
            (plan(""), true),
            (rollback_plan(ID, ""), true),
            (both, false),
            (neither, false),
            (rollback_plan("nope", ""), false),
        ] {
            assert_eq!(DeployRequest::parse(&json, ID2, None).is_ok(), ok, "{json}");
        }
    }

    #[test]
    fn a_manual_rollback_starts_a_kept_release_without_build_or_install() {
        let h = host();
        deploy_with(&h, "", ID, None).unwrap();
        deploy_with(&h, "", ID2, None).unwrap();
        let before = h.calls().len();
        let result = rollback_to(&h, ID, ID3).unwrap();
        assert_eq!(result.release_id.to_string(), ID);
        // The live container runs the older release again.
        assert!(h.container(&name()).unwrap().contains(&format!("|{ID}|")));
        assert!(h.container(&format!("{}-previous", name())).is_none());
        // No install ran, and the new request id made no release directory.
        let calls = h.calls()[before..].join("\n");
        assert!(
            !calls.contains("npm ci") && calls.contains("--detach"),
            "{calls}"
        );
        let releases = h.state.join(format!("node-app/{DOMAIN}/releases"));
        assert!(releases.join(ID).is_dir() && releases.join(ID2).is_dir());
        assert!(!releases.join(ID3).exists());
        // The status lists what a rollback can start, and the live release.
        let status = h
            .run(|ctx| status(ctx, &Domain::parse(DOMAIN).unwrap()))
            .unwrap();
        assert_eq!(status.release_id.as_deref(), Some(ID));
        let kept = status.releases.unwrap();
        assert_eq!(kept.len(), 2);
        assert!(kept.contains(&ID.to_owned()) && kept.contains(&ID2.to_owned()));
    }

    #[test]
    fn a_rollback_that_fails_keeps_the_live_release_and_the_kept_one() {
        let h = host();
        deploy_with(&h, "", ID, None).unwrap();
        deploy_with(&h, "", ID2, None).unwrap();
        h.mark("unhealthy");
        assert!(rollback_to(&h, ID, ID3).is_err());
        let _ = fs::remove_file(h.control("unhealthy"));
        assert!(h.container(&name()).unwrap().contains(&format!("|{ID2}|")));
        let releases = h.state.join(format!("node-app/{DOMAIN}/releases"));
        assert!(
            releases.join(ID).is_dir(),
            "the kept release survives a failed rollback"
        );
        // A release that is gone, or was never there, is refused up front.
        let (code, message) = rollback_to(&h, ID3, "123e4567-e89b-12d3-a456-4266141740bb")
            .unwrap_err()
            .protocol();
        assert_eq!(code, ErrorCode::InvalidInput);
        assert!(
            message.starts_with("the release does not exist"),
            "{message}"
        );
    }

    #[test]
    fn a_pnpm_or_yarn_artifact_installs_with_its_own_tool() {
        for (lock, installs) in [
            (
                "pnpm-lock.yaml",
                "corepack pnpm install --frozen-lockfile --prod",
            ),
            (
                "yarn.lock",
                "yarn install --frozen-lockfile --non-interactive --production",
            ),
        ] {
            let h = host();
            let hash = crate::transaction::resource_lock::canonical_hash(Path::new(ROOT));
            let artifact = h.state.join(format!("node-build/{hash}/artifacts/{BUILD}"));
            fs::remove_file(artifact.join("package-lock.json")).unwrap();
            fs::write(artifact.join(lock), "# yarn lockfile v1\n").unwrap();
            deploy_with(&h, "", ID, None).unwrap();
            let calls = h.calls().join("\n");
            assert!(calls.contains(installs), "{lock}: {calls}");
            assert!(!calls.contains("npm ci"), "{lock}");
        }
    }

    #[test]
    fn secrets_reach_the_container_only_through_a_removed_root_only_file() {
        let h = host();
        let secret = "s3cr3t-value-123";
        let result = deploy_with(
            &h,
            &format!(r#","env":{{"PUBLIC_SITE":"visible"}},"secretEnv":{{"API_KEY":"{secret}"}}"#),
            ID,
            None,
        )
        .unwrap();
        let calls = h.calls().join("\n");
        assert!(!calls.contains(secret), "the secret is in an argv");
        assert!(calls.contains("--env PUBLIC_SITE=visible"));
        assert!(calls.contains("--env-file"), "{calls}");
        assert!(
            !calls.contains("API_KEY"),
            "even the name stays out of argv"
        );
        assert!(!serde_json::to_string(&result).unwrap().contains(secret));
        // The env file is gone and nothing under the state tree holds the secret.
        let secrets = h.state.join(format!("node-app/{DOMAIN}/secrets"));
        assert_eq!(fs::read_dir(&secrets).unwrap().count(), 0);
        fn holds(dir: &Path, needle: &str) -> bool {
            fs::read_dir(dir).unwrap().flatten().any(|entry| {
                let path = entry.path();
                if path.is_dir() {
                    holds(&path, needle)
                } else {
                    fs::read_to_string(&path).is_ok_and(|text| text.contains(needle))
                }
            })
        }
        assert!(
            !holds(&h.state, secret),
            "the secret was recorded in the state tree"
        );
    }

    #[test]
    fn a_redeploy_replaces_the_container_and_keeps_the_route() {
        let h = host();
        deploy_with(&h, "", ID, None).unwrap();
        let first_route = h.route();
        let second = deploy_with(&h, "", ID2, None).unwrap();
        assert!(h.container(&name()).unwrap().contains(&format!("|{ID2}")));
        assert!(
            h.container(&format!("{}-previous", name())).is_none(),
            "the old one is removed"
        );
        assert_eq!(h.route(), first_route);
        assert_eq!(second.release_id.to_string(), ID2);
        let calls = h.calls().join("\n");
        assert!(calls.contains(&format!("rename {} {}-previous", name(), name())));
        // Only the newest two releases are kept.
        deploy_with(&h, "", ID3, None).unwrap();
        let releases = fs::read_dir(h.state.join(format!("node-app/{DOMAIN}/releases")))
            .unwrap()
            .count();
        assert_eq!(releases, KEEP_RELEASES);
    }

    #[test]
    fn an_unhealthy_application_is_rolled_back_to_the_previous_one() {
        let h = host();
        deploy_with(&h, "", ID, None).unwrap();
        let route = h.route();
        h.mark("unhealthy");
        let error = deploy_with(&h, "", ID2, None).unwrap_err();
        assert_eq!(error.protocol().1, "the application health check failed");
        // The previous container is back under its name and running; the new
        // one, its release and any route change are gone.
        assert!(h.container(&name()).unwrap().starts_with("running"));
        assert!(
            h.container(&name()).unwrap().contains(&format!("|{ID}|")),
            "{:?}",
            h.container(&name())
        );
        assert!(h.container(&format!("{}-previous", name())).is_none());
        assert!(
            !h.state
                .join(format!("node-app/{DOMAIN}/releases/{ID2}"))
                .exists()
        );
        assert_eq!(h.route(), route);
    }

    #[test]
    fn a_first_deploy_that_fails_leaves_nothing_behind() {
        for fail in ["fail-install", "fail-run", "unhealthy", "probe-fail"] {
            let h = host();
            h.mark(fail);
            let error = deploy_with(&h, "", ID, None).unwrap_err();
            assert!(
                !matches!(error, Error::RollbackIncomplete(_)),
                "{fail}: {error:?}"
            );
            assert!(h.container(&name()).is_none(), "{fail}: container");
            assert!(h.route().is_none(), "{fail}: route");
            assert!(
                !h.state
                    .join(format!("node-app/{DOMAIN}/releases/{ID}"))
                    .exists(),
                "{fail}: release"
            );
            // And the failure is what a retry sees.
        }
    }

    #[test]
    fn a_route_that_is_not_managed_node_hosting_is_never_replaced() {
        let h = host();
        fs::write(
            h.dir.path().join(format!("ingress/{DOMAIN}.caddyfile")),
            "app.example.test {\n    reverse_proxy runtime-fp1-php83:80\n}\n",
        )
        .unwrap();
        let error = deploy_with(&h, "", ID, None).unwrap_err();
        assert_eq!(error.protocol().0, ErrorCode::Conflict);
        assert!(h.route().unwrap().contains("runtime-fp1-php83"));
        assert!(
            h.calls()
                .iter()
                .all(|c| !c.contains("npm ci") && !c.contains("--detach"))
        );
    }

    #[test]
    fn only_a_server_artifact_is_deployed() {
        let h = host();
        let hash = crate::transaction::resource_lock::canonical_hash(Path::new(ROOT));
        let artifact = h.state.join(format!("node-build/{hash}/artifacts/{BUILD}"));
        fs::remove_file(artifact.join("dist/server/entry.mjs")).unwrap();
        let (code, message) = deploy_with(&h, "", ID, None).unwrap_err().protocol();
        assert_eq!(code, ErrorCode::InvalidInput);
        assert!(message.contains("server build"), "{message}");
        let other = DeployRequest::parse(&plan("").replace(BUILD, ID3), ID2, None).unwrap();
        let (_, missing) = h
            .run(|ctx| deploy(ctx, &other, &CancellationToken::default()))
            .unwrap_err()
            .protocol();
        assert_eq!(missing, "the build artifact does not exist");
    }

    #[test]
    fn a_stopped_ingress_refuses_the_deploy_before_anything_changes() {
        let h = host();
        fs::remove_file(h.control("c-wcp-ingress-1")).unwrap();
        let (code, _) = deploy_with(&h, "", ID, None).unwrap_err().protocol();
        assert_eq!(code, ErrorCode::Conflict);
        assert!(h.calls().iter().all(|c| !c.contains("npm ci")));
    }

    #[test]
    fn parse_facts_reads_the_oom_state_and_keeps_unknown_unknown() {
        let base = "exited|none|3|2026-01-02T00:00:00Z|img|rel";
        let cases = [
            ("true|137|536870912", Some(true), Some(137), Some(512)),
            ("false|0|536870912", Some(false), Some(0), Some(512)),
            ("<no value>|<no value>|<no value>", None, None, None),
            ("||", None, None, None),
            ("false|1|0", Some(false), Some(1), None),
        ];
        for (tail, oom, code, mem) in cases {
            let f = parse_facts(&format!("{base}|{tail}")).unwrap();
            assert_eq!(
                (f.oom_killed, f.exit_code, f.memory_limit_mb),
                (oom, code, mem),
                "{tail}"
            );
        }
        assert!(parse_facts(base).is_none());
    }

    #[test]
    fn status_reports_an_oom_kill() {
        let h = host();
        let domain = Domain::parse(DOMAIN).unwrap();
        deploy_with(&h, "", ID, None).unwrap();
        let name = node_ingress::container_name(&domain);
        fs::write(
            h.control(&format!("c-{name}")),
            "exited|none|2|2026-01-02T00:00:00Z|img|rel|true|137|536870912\n",
        )
        .unwrap();
        let s = h.run(|ctx| status(ctx, &domain)).unwrap();
        assert_eq!(
            (s.oom_killed, s.last_exit_code, s.memory_limit_mb),
            (Some(true), Some(137), Some(512))
        );
    }

    #[test]
    fn status_reports_what_docker_says_and_unknown_stays_unknown() {
        let h = host();
        let domain = Domain::parse(DOMAIN).unwrap();
        let absent = h.run(|ctx| status(ctx, &domain)).unwrap();
        assert_eq!(absent.state, "absent");
        assert_eq!(
            (absent.health, absent.restart_count, absent.route_managed),
            (None, None, Some(false))
        );
        deploy_with(&h, "", ID, None).unwrap();
        let running = h.run(|ctx| status(ctx, &domain)).unwrap();
        assert_eq!(running.state, "running");
        assert_eq!(running.health.as_deref(), Some("healthy"));
        assert_eq!(running.restart_count, Some(0));
        assert_eq!(running.oom_killed, Some(false));
        assert_eq!(running.last_exit_code, Some(0));
        assert_eq!(running.memory_limit_mb, Some(512));
        assert_eq!(running.release_id.as_deref(), Some(ID));
        assert_eq!(running.route_managed, Some(true));
        // A docker that fails in another way than "no such container" is an
        // error, never "absent".
        fs::write(&h.docker, "#!/bin/sh\necho boom >&2\nexit 1\n").unwrap();
        assert!(h.run(|ctx| status(ctx, &domain)).is_err());
    }

    #[test]
    fn deploy_publishes_the_hashed_client_files_and_remove_deletes_them() {
        use std::os::unix::fs::PermissionsExt;
        let h = host();
        let assets = h.dir.path().join(format!("static/{DOMAIN}-assets"));
        deploy_with(&h, "", ID, None).unwrap();
        let file = assets.join("_astro/app.abc123.js");
        assert_eq!(fs::read_to_string(&file).unwrap(), "// asset");
        // Readable by the ingress, writable only by the engine.
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(assets.join("_astro"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        // Nothing but the live copy is left behind.
        let names: Vec<_> = fs::read_dir(&assets)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, ["_astro"]);

        // A redeploy publishes the new files and keeps the previous hashed
        // one (a page cached before the deploy still points at it).
        let artifact = h.state.join(format!(
            "node-build/{}/artifacts/{BUILD}/dist/client/_astro",
            crate::transaction::resource_lock::canonical_hash(Path::new(ROOT))
        ));
        fs::remove_file(artifact.join("app.abc123.js")).unwrap();
        fs::write(artifact.join("app.def456.js"), "// next").unwrap();
        deploy_with(&h, "", ID2, None).unwrap();
        assert!(file.exists(), "the previous hashed file was dropped");
        assert!(assets.join("_astro/app.def456.js").exists());

        let request = DomainRequest::parse(
            &format!(r#"{{"domain":"{DOMAIN}"}}"#),
            "123e4567-e89b-12d3-a456-4266141740f0",
            None,
        )
        .unwrap();
        h.run(|ctx| remove(ctx, &request, &CancellationToken::default()))
            .unwrap();
        assert!(!assets.exists());
    }

    #[test]
    fn plain_client_files_are_published_pages_and_sources_are_not() {
        let h = host();
        let client = h.state.join(format!(
            "node-build/{}/artifacts/{BUILD}/dist/client",
            crate::transaction::resource_lock::canonical_hash(Path::new(ROOT))
        ));
        fs::write(client.join("robots.txt"), "User-agent: *").unwrap();
        fs::write(client.join("favicon.svg"), "<svg/>").unwrap();
        fs::create_dir_all(client.join("img")).unwrap();
        fs::write(client.join("img/logo.png"), "png").unwrap();
        for hidden in [
            "index.html",
            "about.htm",
            "x.php",
            "x.mjs",
            "app.js.map",
            ".secret",
            ".env",
        ] {
            fs::write(client.join(hidden), "no").unwrap();
        }
        deploy_with(&h, "", ID, None).unwrap();
        let assets = h.dir.path().join(format!("static/{DOMAIN}-assets"));
        for published in [
            "robots.txt",
            "favicon.svg",
            "img/logo.png",
            "_astro/app.abc123.js",
        ] {
            assert!(assets.join(published).is_file(), "{published}");
        }
        for hidden in [
            "index.html",
            "about.htm",
            "x.php",
            "x.mjs",
            "app.js.map",
            ".secret",
            ".env",
        ] {
            assert!(!assets.join(hidden).exists(), "{hidden}");
        }
    }

    #[test]
    fn a_hashed_file_older_than_the_keep_time_is_dropped_on_the_next_deploy() {
        let h = host();
        deploy_with(&h, "", ID, None).unwrap();
        let astro = h.dir.path().join(format!("static/{DOMAIN}-assets/_astro"));
        let old = astro.join("app.old000.js");
        let young = astro.join("app.young0.js");
        fs::write(&old, "old").unwrap();
        fs::write(&young, "young").unwrap();
        let long_ago = std::time::SystemTime::now() - KEEP_HASHED - Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
        deploy_with(&h, "", ID2, None).unwrap();
        assert!(!old.exists(), "a file past the keep time stays published");
        assert!(young.exists(), "a recent file was dropped");
        assert!(astro.join("app.abc123.js").exists());
    }

    #[test]
    fn a_build_without_client_assets_publishes_nothing() {
        let h = host();
        let artifact = h.state.join(format!(
            "node-build/{}/artifacts/{BUILD}/dist/client",
            crate::transaction::resource_lock::canonical_hash(Path::new(ROOT))
        ));
        fs::remove_dir_all(artifact).unwrap();
        deploy_with(&h, "", ID, None).unwrap();
        assert!(
            !h.dir
                .path()
                .join(format!("static/{DOMAIN}-assets"))
                .exists()
        );
    }

    #[test]
    fn a_host_still_on_the_proxy_only_route_is_adopted_by_the_next_deploy() {
        let h = host();
        let domain = Domain::parse(DOMAIN).unwrap();
        let legacy = node_ingress::render_legacy(&domain);
        fs::write(
            h.dir.path().join(format!("ingress/{DOMAIN}.caddyfile")),
            &legacy,
        )
        .unwrap();
        assert_eq!(
            h.run(|ctx| status(ctx, &domain)).unwrap().route_managed,
            Some(true)
        );
        deploy_with(&h, "", ID, None).unwrap();
        assert_eq!(
            h.route().as_deref(),
            Some(node_ingress::render(&domain).as_str())
        );
    }

    #[test]
    fn restart_waits_for_health_and_remove_cleans_up() {
        let h = host();
        let domain = Domain::parse(DOMAIN).unwrap();
        let request = |id: &str, extra: &str| {
            DomainRequest::parse(&format!(r#"{{"domain":"{DOMAIN}"{extra}}}"#), id, None).unwrap()
        };
        let missing = h
            .run(|ctx| restart(ctx, &request(ID, ""), &CancellationToken::default()))
            .unwrap_err();
        assert_eq!(missing.protocol().1, "the application is not deployed");
        deploy_with(&h, "", ID2, None).unwrap();
        let restarted = h
            .run(|ctx| restart(ctx, &request(ID3, ""), &CancellationToken::default()))
            .unwrap();
        assert_eq!(restarted.health, "healthy");

        fs::write(
            h.state.join(format!("node-app/{DOMAIN}/data/keep.txt")),
            "mine",
        )
        .unwrap();
        let removed = h
            .run(|ctx| {
                remove(
                    ctx,
                    &request("123e4567-e89b-12d3-a456-4266141740f0", ""),
                    &CancellationToken::default(),
                )
            })
            .unwrap();
        assert!(removed.route_removed && !removed.data_deleted);
        assert!(h.container(&name()).is_none() && h.route().is_none());
        assert!(
            h.state
                .join(format!("node-app/{DOMAIN}/data/keep.txt"))
                .exists()
        );
        assert_eq!(h.run(|ctx| status(ctx, &domain)).unwrap().state, "absent");
        let wiped = h
            .run(|ctx| {
                remove(
                    ctx,
                    &request(
                        "123e4567-e89b-12d3-a456-4266141740f1",
                        r#","deleteData":true"#,
                    ),
                    &CancellationToken::default(),
                )
            })
            .unwrap();
        assert!(wiped.data_deleted);
        assert!(
            !h.state
                .join(format!("node-app/{DOMAIN}/data/keep.txt"))
                .exists()
        );
    }

    #[test]
    fn remove_leaves_a_route_it_does_not_manage() {
        let h = host();
        fs::write(
            h.dir.path().join(format!("ingress/{DOMAIN}.caddyfile")),
            "app.example.test {\n    respond \"other\"\n}\n",
        )
        .unwrap();
        let request =
            DomainRequest::parse(&format!(r#"{{"domain":"{DOMAIN}"}}"#), ID, None).unwrap();
        let removed = h
            .run(|ctx| remove(ctx, &request, &CancellationToken::default()))
            .unwrap();
        assert!(!removed.route_removed);
        assert!(h.route().unwrap().contains("respond"));
    }

    // ── Laravel Rust ─────────────────────────────────────────────────────

    const RUST_BUILD: &str = "123e4567-e89b-12d3-a456-4266141740bb";
    const RUST_IMAGE: &str = "docker.io/library/debian@sha256";

    fn rust_artifact(h: &Host, id: &str) {
        let hash = crate::transaction::resource_lock::canonical_hash(Path::new(ROOT));
        let artifact = h.state.join(format!("node-build/{hash}/artifacts/{id}"));
        fs::create_dir_all(artifact.join("storage")).unwrap();
        fs::create_dir_all(artifact.join("public")).unwrap();
        fs::write(artifact.join("app"), "ELF").unwrap();
        fs::write(artifact.join("public/robots.txt"), "x").unwrap();
    }

    fn rust_plan(extra: &str) -> String {
        format!(
            r#"{{"domain":"{DOMAIN}","projectRoot":"{ROOT}","buildId":"{RUST_BUILD}","image":"{RUST_IMAGE}:{DIGEST}","uid":1000,"gid":1000,"adapter":"laravel-rust"{extra}}}"#
        )
    }

    fn rust_deploy(h: &Host, extra: &str, id: &str) -> Result<DeployResult, Error> {
        let request = DeployRequest::parse(&rust_plan(extra), id, None).unwrap();
        h.run(|ctx| deploy(ctx, &request, &CancellationToken::default()))
    }

    const ALL: &str = r#","migrate":true,"queue":true,"schedule":true,"backendNetwork":true,"secretEnv":{"APP_KEY":"base64:s3cret","DATABASE_URL":"postgres://u:p@postgres-18/db"}"#;

    fn run_calls(h: &Host) -> Vec<String> {
        h.calls()
            .into_iter()
            .filter(|c| c.starts_with("run ") || c.starts_with("create "))
            .collect()
    }

    #[test]
    fn the_rust_fields_belong_to_laravel_rust_only() {
        let ok = |extra: &str| DeployRequest::parse(&rust_plan(extra), ID, None);
        assert!(ok("").is_ok());
        assert!(ok(ALL).is_ok());
        assert!(ok(r#","healthPath":"/health/ready""#).is_ok());
        for path in ["up", "/a b", "/a?x=1", "/../x", "//x", "/x//y", "/ü"] {
            assert_eq!(
                ok(&format!(r#","healthPath":"{path}""#)).unwrap_err(),
                RequestError::InvalidHealthPath,
                "{path}"
            );
        }
        for field in [
            r#","migrate":true"#,
            r#","queue":true"#,
            r#","schedule":true"#,
            r#","backendNetwork":true"#,
            r#","healthPath":"/up""#,
        ] {
            assert_eq!(
                DeployRequest::parse(&plan(field), ID, None).unwrap_err(),
                RequestError::InvalidAdapter,
                "{field}"
            );
        }
        for name in ["SERVER_HOST", "SERVER_PORT"] {
            assert_eq!(
                ok(&format!(r#","env":{{"{name}":"1"}}"#)).unwrap_err(),
                RequestError::InvalidEnv
            );
        }
    }

    #[test]
    fn a_rust_release_is_migrated_first_and_runs_with_a_worker_and_a_scheduler() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        h.mark("net-wcp_backend");
        let result = rust_deploy(&h, ALL, ID).unwrap();
        assert_eq!(result.health, "healthy");

        let runs = run_calls(&h);
        assert_eq!(runs.len(), 4, "{runs:?}");
        assert!(
            !h.calls().iter().any(|c| c.contains("wcp-node-install")),
            "nothing is installed"
        );
        let (migrate, app, queue, schedule) = (&runs[0], &runs[1], &runs[2], &runs[3]);
        assert!(
            migrate.contains("--rm") && migrate.contains(&format!("--name {}-migrate", name())),
            "{migrate}"
        );
        assert!(migrate.ends_with(" ./app migrate --force"), "{migrate}");
        assert!(migrate.contains("--network wcp_backend"), "{migrate}");
        assert!(
            migrate.contains("--env-file"),
            "the secrets reach the migration through the file"
        );
        // Isolated: created, given an address of its own network, started.
        let alias = format!("wcp-self-{ID}");
        assert!(app.starts_with("create "), "{app}");
        assert!(
            app.ends_with(&format!(" sh -c {ISOLATED_APP_SCRIPT} sh {alias}")),
            "{app}"
        );
        for flag in [
            "--read-only",
            "--cap-drop ALL",
            "--user 1000:1000",
            "SERVER_PORT=4321",
            "APP_ENV=production",
            "APP_DEBUG=false",
            "target=/app,readonly",
            "target=/app/storage",
            "--network wcp_backend",
            "/dev/tcp/wcp-self-",
            "--ulimit nofile=65536:65536",
            "--stop-timeout 25",
            "--health-start-interval 1s",
            "GET /up HTTP/1.0",
        ] {
            assert!(app.contains(flag), "{flag} missing in {app}");
        }
        assert!(
            !app.contains("SERVER_HOST=0.0.0.0"),
            "it must not listen on the backend network: {app}"
        );
        assert!(
            !app.contains("NODE_ENV") && !app.contains("s3cret"),
            "{app}"
        );
        assert!(
            queue.ends_with(" ./app queue:work") && queue.contains("wcp.node-role=queue"),
            "{queue}"
        );
        assert!(
            schedule.ends_with(
                "while true; do sleep $((60 - $(date +%s) % 60)); ./app schedule:run; done"
            ),
            "{schedule}"
        );
        assert!(!queue.contains("--health-cmd") && !schedule.contains("--health-cmd"));

        // The application joins its own network next to the backend one.
        let calls = h.calls();
        let at = |wanted: String| {
            calls
                .iter()
                .position(|c| *c == wanted)
                .unwrap_or_else(|| panic!("{wanted} in {calls:?}"))
        };
        let network = node_ingress::network_name(&Domain::parse(DOMAIN).unwrap());
        assert!(
            at(format!(
                "network connect --alias {alias} {network} {}",
                name()
            )) < at(format!("start {}", name())),
            "the alias exists before the first start"
        );
        // Companions run the same release; the secret file is gone.
        let release = result.release_id.to_string();
        for role in ["queue", "schedule"] {
            let container = h.container(&format!("{}-{role}", name())).unwrap();
            assert!(
                container.starts_with("running|") && container.contains(&release),
                "{container}"
            );
        }
        let secrets = h.state.join(format!("node-app/{DOMAIN}/secrets"));
        assert_eq!(fs::read_dir(secrets).unwrap().count(), 0);
        let status = h
            .run(|ctx| status(ctx, &Domain::parse(DOMAIN).unwrap()))
            .unwrap();
        assert_eq!(
            (status.queue.as_deref(), status.schedule.as_deref()),
            (Some("running"), Some("running"))
        );
    }

    #[test]
    fn the_migration_runs_before_the_old_application_steps_aside() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        h.mark("net-wcp_backend");
        rust_deploy(&h, ALL, ID).unwrap();
        let before = h.calls().len();
        rust_deploy(&h, ALL, ID2).unwrap();
        let second: Vec<String> = h.calls().into_iter().skip(before).collect();
        let index = |needle: &str| {
            second
                .iter()
                .position(|c| c.contains(needle))
                .unwrap_or_else(|| panic!("{needle} in {second:?}"))
        };
        assert!(
            index("migrate --force") < index("rename"),
            "the old application serves during the migration: {second:?}"
        );
    }

    #[test]
    fn a_failed_migration_leaves_the_running_release_and_every_container_alone() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        h.mark("net-wcp_backend");
        let first = rust_deploy(&h, ALL, ID).unwrap();
        h.mark("fail-migrate");
        let error = rust_deploy(&h, ALL, ID2).unwrap_err();
        let (code, message) = error.protocol();
        assert_eq!(code, ErrorCode::SubprocessFailed);
        assert!(
            message.starts_with("the database migration failed"),
            "{message}"
        );
        let app = h.container(&name()).unwrap();
        assert!(
            app.starts_with("running|") && app.contains(&first.release_id.to_string()),
            "{app}"
        );
        assert!(
            h.container(&format!("{}-previous", name())).is_none(),
            "the application never stepped aside"
        );
        assert!(
            h.container(&format!("{}-queue", name()))
                .unwrap()
                .starts_with("running|")
        );
        let releases = fs::read_dir(h.state.join(format!("node-app/{DOMAIN}/releases")))
            .unwrap()
            .count();
        assert_eq!(releases, 1, "the new release was removed");
        let secrets = h.state.join(format!("node-app/{DOMAIN}/secrets"));
        assert_eq!(
            fs::read_dir(secrets).unwrap().count(),
            0,
            "the secret file is removed on a failure too"
        );
    }

    #[test]
    fn a_worker_that_does_not_start_puts_the_previous_one_and_the_application_back() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        h.mark("net-wcp_backend");
        let first = rust_deploy(&h, ALL, ID).unwrap();
        h.mark("fail-queue");
        let error = rust_deploy(&h, ALL, ID2).unwrap_err();
        assert_eq!(error.protocol().0, ErrorCode::SubprocessFailed);
        assert!(
            error.protocol().1.contains("queue worker"),
            "{:?}",
            error.protocol()
        );
        for container in [
            name(),
            format!("{}-queue", name()),
            format!("{}-schedule", name()),
        ] {
            let text = h.container(&container).unwrap_or_default();
            assert!(
                text.starts_with("running|") && text.contains(&first.release_id.to_string()),
                "{container}: {text}"
            );
        }
        assert!(h.container(&format!("{}-previous", name())).is_none());
        assert!(h.route().is_some_and(|route| node_ingress::is_managed(
            &Domain::parse(DOMAIN).unwrap(),
            &route
        )));
    }

    #[test]
    fn switching_the_worker_off_stops_it_and_a_missing_backend_network_is_refused() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        // The data network is not there: refused before anything changes.
        let error = rust_deploy(&h, r#","backendNetwork":true"#, ID).unwrap_err();
        assert!(
            error.protocol().1.contains("backend network"),
            "{:?}",
            error.protocol()
        );
        assert!(h.container(&name()).is_none());

        h.mark("net-wcp_backend");
        rust_deploy(&h, ALL, ID2).unwrap();
        assert!(h.container(&format!("{}-queue", name())).is_some());
        rust_deploy(&h, r#","backendNetwork":true,"schedule":true"#, ID3).unwrap();
        assert!(
            h.container(&format!("{}-queue", name())).is_none(),
            "the worker was switched off"
        );
        assert!(h.container(&format!("{}-schedule", name())).is_some());
    }

    fn companions_plan(release: &str, extra: &str) -> String {
        format!(
            r#"{{"domain":"{DOMAIN}","projectRoot":"{ROOT}","releaseId":"{release}","image":"{RUST_IMAGE}:{DIGEST}","uid":1000,"gid":1000,"adapter":"laravel-rust"{extra}}}"#
        )
    }

    fn set_companions_for(
        h: &Host,
        release: &str,
        extra: &str,
        id: &str,
    ) -> Result<CompanionsResult, Error> {
        let request = DeployRequest::parse(&companions_plan(release, extra), id, None).unwrap();
        h.run(|ctx| set_companions(ctx, &request, &CancellationToken::default()))
    }

    #[test]
    fn a_worker_is_switched_on_and_off_without_touching_the_application() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        let release = rust_deploy(&h, r#","secretEnv":{"APP_KEY":"base64:s3cret"}"#, ID)
            .unwrap()
            .release_id
            .to_string();
        let before = h.calls().len();

        let on = set_companions_for(
            &h,
            &release,
            r#","queue":true,"secretEnv":{"APP_KEY":"base64:s3cret"}"#,
            ID2,
        )
        .unwrap();
        assert_eq!(on.queue.as_deref(), Some("running"));
        assert_eq!(on.schedule.as_deref(), Some("absent"));
        let calls: Vec<String> = h.calls().split_off(before);
        let runs: Vec<&String> = calls.iter().filter(|c| c.starts_with("run ")).collect();
        assert_eq!(runs.len(), 1, "{calls:?}");
        assert!(runs[0].ends_with(" ./app queue:work"), "{}", runs[0]);
        assert!(runs[0].contains("--env-file"), "the secrets come as a file");
        assert!(
            !runs[0].contains("s3cret"),
            "the secret is never in argv: {}",
            runs[0]
        );
        let app = name();
        assert!(
            !calls.iter().any(|c| c.contains(&format!(" {app}"))
                && (c.starts_with("restart")
                    || c.starts_with("stop")
                    || c.starts_with("rm") && !c.contains("-previous"))),
            "the application was not touched: {calls:?}"
        );
        assert!(h.container(&app).unwrap().starts_with("running|"));

        // Asking for what already is does nothing.
        let after_on = h.calls().len();
        set_companions_for(&h, &release, r#","queue":true"#, ID3).unwrap();
        assert!(
            !h.calls()
                .split_off(after_on)
                .iter()
                .any(|c| c.starts_with("run ") || c.starts_with("stop")),
            "an unchanged worker is left alone"
        );

        let off =
            set_companions_for(&h, &release, "", "123e4567-e89b-12d3-a456-426614174003").unwrap();
        assert_eq!(off.queue.as_deref(), Some("absent"));
        assert!(h.container(&format!("{app}-queue")).is_none());
    }

    #[test]
    fn a_worker_is_only_changed_for_the_running_release_of_a_rust_application() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        // Nothing is deployed.
        let other = "123e4567-e89b-12d3-a456-4266141740cc";
        assert!(
            set_companions_for(&h, other, r#","queue":true"#, ID)
                .unwrap_err()
                .protocol()
                .1
                .contains("not deployed")
        );
        rust_deploy(&h, "", ID2).unwrap();
        let error = set_companions_for(&h, other, r#","queue":true"#, ID3).unwrap_err();
        assert_eq!(error.protocol().0, ErrorCode::Conflict);
        assert!(h.container(&format!("{}-queue", name())).is_none());

        // The request must name a release and the Rust adapter.
        assert!(
            DeployRequest::parse(&rust_plan(r#","queue":true"#), ID, None)
                .map(|request| h.run(|ctx| set_companions(
                    ctx,
                    &request,
                    &CancellationToken::default()
                )))
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn a_worker_that_does_not_start_leaves_nothing_behind_and_the_application_running() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        let release = rust_deploy(&h, r#","schedule":true"#, ID)
            .unwrap()
            .release_id
            .to_string();
        h.mark("fail-queue");
        let error =
            set_companions_for(&h, &release, r#","queue":true,"schedule":true"#, ID2).unwrap_err();
        assert_eq!(error.protocol().0, ErrorCode::SubprocessFailed);
        assert!(error.protocol().1.contains("queue worker"));
        let app = name();
        assert!(h.container(&format!("{app}-queue")).is_none());
        assert!(
            h.container(&format!("{app}-schedule"))
                .unwrap()
                .starts_with("running|"),
            "the scheduler that was already right is untouched"
        );
        assert!(h.container(&app).unwrap().starts_with("running|"));
    }

    #[test]
    fn without_the_backend_network_the_application_listens_as_before() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        rust_deploy(&h, "", ID).unwrap();
        let app = &run_calls(&h)[0];
        assert!(
            app.starts_with("run --detach ") && app.ends_with(" ./app"),
            "{app}"
        );
        for flag in ["SERVER_HOST=0.0.0.0", "/dev/tcp/127.0.0.1/4321"] {
            assert!(app.contains(flag), "{flag} missing in {app}");
        }
    }

    #[test]
    fn the_stop_grace_is_above_the_applications_shutdown_timeout() {
        let grace = |value: Option<&str>| {
            let env = value
                .map(|v| ("SERVER_SHUTDOWN_TIMEOUT".to_owned(), v.to_owned()))
                .into_iter()
                .collect();
            rust_stop_grace(&env, &BTreeMap::new())
        };
        for (value, expected) in [
            (None, 25),
            (Some("5"), 10),
            (Some("60"), 65),
            (Some("600"), 80),
            (Some("4294967295"), 80),
            (Some("soon"), 25),
        ] {
            assert_eq!(grace(value), expected, "{value:?}");
        }
    }

    #[test]
    fn restart_and_remove_reach_the_companions() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        h.mark("net-wcp_backend");
        rust_deploy(&h, ALL, ID).unwrap();
        let request =
            DomainRequest::parse(&format!(r#"{{"domain":"{DOMAIN}"}}"#), ID2, None).unwrap();
        h.run(|ctx| restart(ctx, &request, &CancellationToken::default()))
            .unwrap();
        for role in ["queue", "schedule"] {
            assert!(
                h.calls()
                    .iter()
                    .any(|c| c == &format!("restart {}-{role}", name())),
                "{role} restarted: {:?}",
                h.calls()
            );
        }
        let request =
            DomainRequest::parse(&format!(r#"{{"domain":"{DOMAIN}"}}"#), ID3, None).unwrap();
        h.run(|ctx| remove(ctx, &request, &CancellationToken::default()))
            .unwrap();
        for container in [
            name(),
            format!("{}-queue", name()),
            format!("{}-schedule", name()),
        ] {
            assert!(h.container(&container).is_none(), "{container}");
        }
    }

    #[test]
    fn a_node_artifact_is_not_a_rust_release_and_the_other_way_round() {
        let h = host();
        // The Node artifact has no `app`.
        let request =
            DeployRequest::parse(&rust_plan("").replace(RUST_BUILD, BUILD), ID, None).unwrap();
        let error = h
            .run(|ctx| deploy(ctx, &request, &CancellationToken::default()))
            .unwrap_err();
        assert!(
            error.protocol().1.contains("not a Rust build"),
            "{:?}",
            error.protocol()
        );
        // A Rust artifact has no entry.mjs.
        rust_artifact(&h, RUST_BUILD);
        let request =
            DeployRequest::parse(&plan("").replace(BUILD, RUST_BUILD), ID2, None).unwrap();
        let error = h
            .run(|ctx| deploy(ctx, &request, &CancellationToken::default()))
            .unwrap_err();
        assert!(
            error.protocol().1.contains("not a server build"),
            "{:?}",
            error.protocol()
        );
    }

    // ── node.cloneApp ────────────────────────────────────────────────────

    const COPY: &str = "copy.example.test";

    /// A deployed source with files, data, a worker and a scheduler.
    fn clone_host() -> (Host, PathBuf) {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        h.mark("net-wcp_backend");
        rust_deploy(&h, ALL, ID).unwrap();
        let www = h.dir.path().join("www");
        let source = www.join(DOMAIN);
        for (path, text) in [
            ("src/app.rs", "app"),
            ("Cargo.toml", "[package]"),
            ("target/debug/big", "x"),
            (".env", "DATABASE_URL=secret"),
            (".env.example", "A="),
        ] {
            let file = source.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, text).unwrap();
        }
        let data = h.state.join(format!("node-app/{DOMAIN}/data"));
        fs::create_dir_all(data.join("app/public")).unwrap();
        fs::write(data.join("app/public/upload.txt"), "mine").unwrap();
        std::os::unix::fs::symlink("app/public", data.join("link")).unwrap();
        (h, www)
    }

    fn clone_request(www: &Path, id: &str) -> site_clone::CloneRequest {
        let www = www.display();
        let json = format!(
            r#"{{"sourceDomain":"{DOMAIN}","sourceRoot":"{www}/{DOMAIN}","domain":"{COPY}","projectRoot":"{www}/{COPY}","image":"{RUST_IMAGE}:{DIGEST}","uid":1000,"gid":1000,"backendNetwork":true,"secretEnv":{{"APP_KEY":"base64:s3cret"}},"database":{{"engine":"postgres","container":"pg","rootPassword":"rootpw","source":"a_db","target":"b_db","user":"b_user","password":"newpw"}}}}"#
        );
        site_clone::CloneRequest::parse(&json, id, None).unwrap()
    }

    fn run_clone(h: &Host, www: &Path, id: &str) -> Result<DeployResult, Error> {
        let content = TrustedRoot::parse(www).unwrap();
        let request = clone_request(www, id);
        h.run(|ctx| site_clone::clone_app(ctx, &content, &request, &CancellationToken::default()))
    }

    fn copy_name() -> String {
        node_ingress::container_name(&Domain::parse(COPY).unwrap())
    }

    fn copy_route(h: &Host) -> PathBuf {
        h.dir.path().join(format!("ingress/{COPY}.caddyfile"))
    }

    #[test]
    fn a_clone_is_a_second_site_and_the_source_is_paused_only_for_the_copy() {
        let (h, www) = clone_host();
        let before = h.route();
        let result = run_clone(&h, &www, ID2).unwrap();
        assert_eq!(result.domain, COPY);
        assert_eq!(result.health, "healthy");
        let root = www.join(COPY);
        assert_eq!(fs::read_to_string(root.join("src/app.rs")).unwrap(), "app");
        assert!(root.join(".env.example").exists());
        assert!(!root.join(".env").exists() && !root.join("target").exists());
        let scope = h.state.join(format!("node-app/{COPY}"));
        assert_eq!(
            fs::read_to_string(scope.join("data/link/upload.txt")).unwrap(),
            "mine"
        );
        assert!(scope.join(format!("releases/{ID}/app")).exists());
        // Its own copy, not the source's file.
        fs::write(scope.join("data/app/public/upload.txt"), "theirs").unwrap();
        let source_upload = h
            .state
            .join(format!("node-app/{DOMAIN}/data/app/public/upload.txt"));
        assert_eq!(fs::read_to_string(source_upload).unwrap(), "mine");
        assert!(copy_route(&h).exists() && h.route() == before);
        assert!(!scope.join("clone-pending.json").exists() && !scope.join("clone").exists());
        assert_eq!(
            fs::read_to_string(h.control("loaded.sql")).unwrap(),
            "-- the dump\n"
        );
        // Paused before the dump, unpaused before the load; no password in argv.
        let calls = h.calls();
        let at = |needle: &str| calls.iter().position(|c| c.contains(needle)).unwrap();
        assert!(at(&format!("pause {}", name())) < at("pg_dump"));
        assert!(at("pg_dump") < at(&format!("unpause {}", name())));
        assert!(at(&format!("unpause {}", name())) < at("ON_ERROR_STOP"));
        assert!(h.container(&name()).unwrap().starts_with("running"));
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("rootpw") || c.contains("newpw"))
        );
        // No worker, no scheduler, no migration for the copy.
        for suffix in ["-queue", "-schedule", "-migrate"] {
            assert!(h.container(&format!("{}{suffix}", copy_name())).is_none());
        }
        // The same request again answers from the record.
        assert!(run_clone(&h, &www, ID2).is_err(), "the domain is taken now");
    }

    #[test]
    fn a_failed_clone_leaves_nothing_and_the_source_running() {
        for failure in ["fail-dump", "fail-load", "unhealthy", "probe-fail"] {
            let (h, www) = clone_host();
            h.mark(failure);
            assert!(run_clone(&h, &www, ID2).is_err(), "{failure}");
            let scope = h.state.join(format!("node-app/{COPY}"));
            assert!(!www.join(COPY).exists(), "{failure}");
            assert!(!copy_route(&h).exists(), "{failure}");
            assert!(h.container(&copy_name()).is_none(), "{failure}");
            assert!(!scope.join("clone-pending.json").exists(), "{failure}");
            for child in ["releases", "data"] {
                assert_eq!(
                    fs::read_dir(scope.join(child)).unwrap().count(),
                    0,
                    "{failure}"
                );
            }
            assert!(
                h.container(&name()).unwrap().starts_with("running"),
                "{failure}"
            );
        }
    }

    #[test]
    fn a_clone_never_writes_over_something_that_is_there() {
        let (h, www) = clone_host();
        h.mark("db-not-empty");
        assert!(run_clone(&h, &www, ID2).is_err());
        assert!(!h.calls().iter().any(|c| c.starts_with("pause ")));

        let (h, www) = clone_host();
        fs::create_dir_all(www.join(COPY)).unwrap();
        fs::write(www.join(COPY).join("index.html"), "kept").unwrap();
        assert!(matches!(run_clone(&h, &www, ID2), Err(Error::Conflict(_))));
        assert!(www.join(COPY).join("index.html").exists());

        let (h, www) = clone_host();
        std::os::unix::fs::symlink("/etc", www.join(DOMAIN).join("etc")).unwrap();
        assert!(matches!(run_clone(&h, &www, ID2), Err(Error::Project(_))));
        assert!(!www.join(COPY).exists());
    }

    #[test]
    fn an_interrupted_clone_is_undone_and_the_source_unpaused() {
        let (h, www) = clone_host();
        let content = [TrustedRoot::parse(&www).unwrap()];
        let scope = h.state.join(format!("node-app/{COPY}"));
        // As a killed engine leaves it: paused source, half a copy, a record.
        for child in ["locks", "transactions", "audit", "releases/r", "data/half"] {
            fs::create_dir_all(scope.join(child)).unwrap();
        }
        fs::create_dir_all(www.join(COPY)).unwrap();
        fs::write(www.join(COPY).join("half"), "x").unwrap();
        fs::write(
            h.control(&format!("c-{}", name())),
            "paused|healthy|0|2026-01-01T00:00:00Z|image||false|0|0\n",
        )
        .unwrap();
        fs::write(
            scope.join("clone-pending.json"),
            format!(
                r#"{{"requestId":"{ID2}","domain":"{COPY}","targetRoot":"{}","hadTargetRoot":false,"paused":["{}"]}}"#,
                www.join(COPY).display(),
                name()
            ),
        )
        .unwrap();
        let state = managed(&h.state);
        assert_eq!(site_clone::pending(&state), [Domain::parse(COPY).unwrap()]);
        let recovered = h
            .run(|ctx| {
                site_clone::recover(
                    ctx,
                    &content,
                    &Domain::parse(COPY).unwrap(),
                    RequestId::parse(ID3).unwrap(),
                )
            })
            .unwrap();
        assert_eq!(recovered, site_clone::Recovered::RolledBack);
        assert!(h.container(&name()).unwrap().starts_with("running"));
        assert!(!www.join(COPY).exists() && !scope.join("data/half").exists());
        assert!(site_clone::pending(&state).is_empty());
    }

    // ── Other compiled applications (Go, plain Rust) ──────────────────────

    fn compiled_plan(extra: &str) -> String {
        format!(
            r#"{{"domain":"{DOMAIN}","projectRoot":"{ROOT}","buildId":"{RUST_BUILD}","image":"{RUST_IMAGE}:{DIGEST}","uid":1000,"gid":1000,"adapter":"compiled"{extra}}}"#
        )
    }

    fn compiled_deploy(h: &Host, extra: &str, id: &str) -> Result<DeployResult, Error> {
        let request = DeployRequest::parse(&compiled_plan(extra), id, None).unwrap();
        h.run(|ctx| deploy(ctx, &request, &CancellationToken::default()))
    }

    #[test]
    fn the_fields_of_laravel_are_refused_for_a_compiled_application() {
        let ok = |extra: &str| DeployRequest::parse(&compiled_plan(extra), ID, None);
        assert!(ok("").is_ok());
        assert!(ok(r#","healthPath":"/healthz""#).is_ok());
        assert!(ok(r#","backendNetwork":true"#).is_ok());
        for field in [
            r#","migrate":true"#,
            r#","queue":true"#,
            r#","schedule":true"#,
        ] {
            assert_eq!(
                ok(field).unwrap_err(),
                RequestError::InvalidAdapter,
                "{field}"
            );
        }
        for name in ["PORT", "HOST", "SERVER_HOST", "SERVER_PORT"] {
            assert_eq!(
                ok(&format!(r#","env":{{"{name}":"1"}}"#)).unwrap_err(),
                RequestError::InvalidEnv,
                "{name}"
            );
        }
        // The root answers unless the caller names another path.
        assert_eq!(ok("").unwrap().health_path, "/");
        assert_eq!(
            DeployRequest::parse(&rust_plan(""), ID, None)
                .unwrap()
                .health_path,
            "/up"
        );
    }

    #[test]
    fn a_compiled_application_runs_as_app_with_its_port_and_a_data_directory() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        let result = compiled_deploy(&h, r#","env":{"GREETING":"hi"}"#, ID).unwrap();
        assert_eq!(result.health, "healthy");
        let runs = run_calls(&h);
        assert_eq!(runs.len(), 1, "no migration, worker or scheduler: {runs:?}");
        let app = &runs[0];
        for flag in [
            "--read-only",
            "--cap-drop ALL",
            "--user 1000:1000",
            "PORT=4321",
            "SERVER_PORT=4321",
            "HOST=0.0.0.0",
            "SERVER_HOST=0.0.0.0",
            "WCP_DATA_DIR=/data",
            "target=/app,readonly",
            "target=/data",
            "GREETING=hi",
            "-lt 500",
            "GET / HTTP/1.0",
        ] {
            assert!(app.contains(flag), "{flag} missing in {app}");
        }
        for absent in [
            "APP_ENV",
            "APP_DEBUG",
            "/app/storage",
            "NODE_ENV",
            "GET /up ",
        ] {
            assert!(!app.contains(absent), "{absent} in {app}");
        }
        assert!(app.ends_with(" ./app"), "{app}");
        // Its own route: the retry, none of Laravel's paths.
        let route = h.route().expect("a route");
        assert!(route.contains("lb_try_duration 15s"), "{route}");
        assert!(!route.contains("/build/assets"), "{route}");
        assert!(node_ingress::is_managed(
            &Domain::parse(DOMAIN).unwrap(),
            &route
        ));
    }

    #[test]
    fn a_compiled_application_has_no_workers_to_switch() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        let release = compiled_deploy(&h, "", ID).unwrap().release_id.to_string();
        let plan = format!(
            r#"{{"domain":"{DOMAIN}","projectRoot":"{ROOT}","releaseId":"{release}","image":"{RUST_IMAGE}:{DIGEST}","uid":1000,"gid":1000,"adapter":"compiled"}}"#
        );
        let request = DeployRequest::parse(&plan, ID2, None).unwrap();
        let error = h
            .run(|ctx| set_companions(ctx, &request, &CancellationToken::default()))
            .unwrap_err();
        assert_eq!(error.protocol().0, ErrorCode::InvalidInput);
        assert!(error.protocol().1.contains("Laravel Rust"));
    }

    #[test]
    fn a_compiled_application_is_isolated_on_the_data_network_like_laravel() {
        let h = host();
        rust_artifact(&h, RUST_BUILD);
        h.mark("net-wcp_backend");
        compiled_deploy(&h, r#","backendNetwork":true"#, ID).unwrap();
        let app = &run_calls(&h)[0];
        assert!(app.starts_with("create "), "{app}");
        assert!(app.contains("--network wcp_backend"), "{app}");
        assert!(
            app.ends_with(&format!(" sh -c {ISOLATED_APP_SCRIPT} sh wcp-self-{ID}")),
            "{app}"
        );
        assert!(!app.contains("SERVER_HOST=0.0.0.0"), "{app}");
    }
}
