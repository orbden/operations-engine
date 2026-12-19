use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "ops-engine", version, about)]
pub struct Cli {
    #[arg(long, value_enum, default_value_t = OutputFormat::Json, global = true)]
    pub output: OutputFormat,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    Json,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Backup artifact operations.
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Print engine and protocol version information.
    Version,

    /// List the operations and protocol features supported by this build.
    Capabilities,

    /// Inspect whether the current host can run planned operations.
    Doctor,

    /// Read durable mutation state without retrying the mutation.
    Operation {
        #[command(subcommand)]
        command: OperationCommand,
    },

    /// Site-scoped mutation operations.
    Site {
        #[command(subcommand)]
        command: SiteCommand,
    },

    /// Engine binary install/rollback operations.
    Engine {
        #[command(subcommand)]
        command: EngineCommand,
    },

    /// Ingress route-configuration operations.
    Ingress {
        #[command(subcommand)]
        command: IngressCommand,
    },

    /// Per-site runtime-service configuration operations.
    Runtime {
        #[command(subcommand)]
        command: RuntimeCommand,
    },

    /// Host crontab operations.
    Cron {
        #[command(subcommand)]
        command: CronCommand,
    },

    /// Database restore operations.
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },

    /// Docker Compose stack configuration operations.
    Compose {
        #[command(subcommand)]
        command: ComposeCommand,
    },

    /// Controlled Meilisearch lifecycle operations.
    Meilisearch {
        #[command(subcommand)]
        command: MeilisearchCommand,
    },

    /// Host content ownership repair operations.
    Permissions {
        #[command(subcommand)]
        command: PermissionsCommand,
    },

    /// Install a Composer application into an empty site.
    Application {
        #[command(subcommand)]
        command: ApplicationCommand,
    },

    /// Bounded WordPress application operations.
    Wordpress {
        #[command(subcommand)]
        command: WordpressCommand,
    },

    /// Typed Drupal application operations (Drush with a fixed argv).
    Drupal {
        #[command(subcommand)]
        command: DrupalCommand,
    },

    /// Typed Joomla application operations.
    Joomla {
        #[command(subcommand)]
        command: JoomlaCommand,
    },

    /// Typed Nextcloud application operations.
    Nextcloud {
        #[command(subcommand)]
        command: NextcloudCommand,
    },

    /// Typed CMS application operations that are not tied to one CMS's own
    /// command group.
    Cms {
        #[command(subcommand)]
        command: CmsCommand,
    },

    /// Node.js project operations (build in a throw-away container).
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },

    /// Host-managed tools (pinned, SHA-256-verified) mounted into runtime
    /// containers.
    Tool {
        #[command(subcommand)]
        command: ToolCommand,
    },

    /// Security feed consumer (check only): policy, refresh and status.
    Security {
        #[command(subcommand)]
        command: SecurityCommand,
    },

    /// Configuration for bundled host agents.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },

    /// Host-wide system configuration operations.
    System {
        #[command(subcommand)]
        command: SystemCommand,
    },

    /// Managed WCP Compose stack operations.
    Stack {
        #[command(subcommand)]
        command: StackCommand,
    },

    /// The server-side change journal (who changed what, when, with which
    /// result). Never carries secrets or one-time links.
    #[command(name = "change-log")]
    Journal {
        #[command(subcommand)]
        command: JournalCommand,
    },

    /// The panel's non-secret settings, kept on the server so a second
    /// computer sees them.
    #[command(name = "panel-state")]
    PanelState {
        #[command(subcommand)]
        command: PanelStateCommand,
    },
}

impl Command {
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Capabilities => "capabilities",
            Self::Doctor => "doctor",
            Self::Operation { command } => command.operation(),
            Self::Backup { command } => command.operation(),
            Self::Site { command } => command.operation(),
            Self::Engine { command } => command.operation(),
            Self::Ingress { command } => command.operation(),
            Self::Runtime { command } => command.operation(),
            Self::Cron { command } => command.operation(),
            Self::Db { command } => command.operation(),
            Self::Compose { command } => command.operation(),
            Self::Meilisearch { command } => command.operation(),
            Self::Permissions { command } => command.operation(),
            Self::Application { command } => command.operation(),
            Self::Wordpress { command } => command.operation(),
            Self::Drupal { command } => command.operation(),
            Self::Joomla { command } => command.operation(),
            Self::Nextcloud { command } => command.operation(),
            Self::Cms { command } => command.operation(),
            Self::Node { command } => command.operation(),
            Self::Tool { command } => command.operation(),
            Self::Security { command } => command.operation(),
            Self::Agent { command } => command.operation(),
            Self::System { command } => command.operation(),
            Self::Stack { command } => command.operation(),
            Self::Journal { command } => command.operation(),
            Self::PanelState { command } => command.operation(),
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum JournalCommand {
    /// Append one change event. The engine assigns `seq` and the time; the
    /// request id is the entry id, so a retry returns the original entry.
    Append {
        /// Who made the change (panel user id or email, 1-64 chars).
        #[arg(long)]
        actor: String,
        /// Namespaced action, e.g. `cms.adminLogin` or `wordpress.updateCore`.
        #[arg(long)]
        action: String,
        /// `ok`, `failed`, `denied` or `cancelled`.
        #[arg(long)]
        result: String,
        #[arg(long)]
        site: Option<String>,
        /// Network subsite (WordPress multisite and similar).
        #[arg(long)]
        subsite: Option<String>,
        /// `production`, `staging` or `development`.
        #[arg(long)]
        environment: Option<String>,
        /// The panel operation this event belongs to.
        #[arg(long = "operation-id")]
        operation_id: Option<String>,
        /// The thing acted on, e.g. an admin user name. Never a link.
        #[arg(long)]
        target: Option<String>,
        #[arg(long = "error-code")]
        error_code: Option<String>,
        /// Short redacted note (200 chars); rejected if it looks like a URL
        /// or a secret.
        #[arg(long, allow_hyphen_values = true)]
        summary: Option<String>,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// List change events, newest first (read-only).
    List {
        #[arg(long)]
        site: Option<String>,
        #[arg(long)]
        subsite: Option<String>,
        #[arg(long)]
        environment: Option<String>,
        /// Only events at or after this Unix time (seconds).
        #[arg(long)]
        since: Option<u64>,
        /// Only actions starting with this text, e.g. `cms.`.
        #[arg(long = "action-prefix")]
        action_prefix: Option<String>,
        #[arg(long)]
        result: Option<String>,
        /// `api` (site.changeLog.append) or `engine` (written by the engine).
        #[arg(long)]
        source: Option<String>,
        /// Page size; defaults to 50 and is clamped to 200.
        #[arg(long)]
        limit: Option<usize>,
        /// Only events older than this `seq` (the previous `nextCursor`).
        #[arg(long = "before-seq")]
        before_seq: Option<u64>,
    },
}

impl JournalCommand {
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::Append { .. } => "site.changeLog.append",
            Self::List { .. } => "site.changeLog.list",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum PanelStateCommand {
    /// Read one settings document, or the index of all of them (read-only).
    Get {
        /// `index`, `server`, `site`, `retired` or `user`.
        #[arg(long)]
        scope: String,
        /// The site, for `site` and `retired`.
        #[arg(long = "site-id")]
        site_id: Option<String>,
        /// The SSH user, for `user`.
        #[arg(long)]
        user: Option<String>,
    },
    /// List one user's configuration history of a kind, newest first (read-only).
    HistoryList {
        #[arg(long)]
        user: String,
        /// `siteConfig`, `compose` or `stackDeploy`.
        #[arg(long)]
        kind: String,
        #[arg(long)]
        key: Option<String>,
        /// At most 200 (the default).
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Append one history entry; an entry that is already there is not added twice.
    HistoryAppend {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Write one settings document if its revision is the expected one.
    Put {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Move a site's settings aside; they are kept 180 days, then removed.
    Retire {
        #[arg(long = "site-id")]
        site_id: String,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
}

impl PanelStateCommand {
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::Get { .. } => "panelState.get",
            Self::Put { .. } => "panelState.put",
            Self::Retire { .. } => "panelState.retire",
            Self::HistoryList { .. } => "panelState.historyList",
            Self::HistoryAppend { .. } => "panelState.historyAppend",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum ToolCommand {
    /// Install the pinned release of a catalog tool (e.g. `wp-cli`).
    Install {
        #[arg(long)]
        tool: String,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Remove an installed catalog tool.
    Remove {
        #[arg(long)]
        tool: String,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Report every catalog tool: pinned/installed version, selection, integrity.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum SecurityCommand {
    /// Set the server policy: `off` (default, nothing is fetched) or `check-only`.
    SetPolicy {
        #[arg(long)]
        mode: String,
        #[arg(long = "request-id")]
        request_id: String,
    },
    /// Fetch and validate the public feed once. Refused unless the policy is `check-only`.
    Refresh {
        #[arg(long = "request-id")]
        request_id: String,
    },
    /// Report the policy, the accepted feed revision, its freshness and the last check.
    Status,
    /// Report which managed PHP runtimes run an image the accepted feed names (local, read-only).
    Affected,
    /// Replace the image of one managed PHP runtime with an accepted catalog fix's
    /// digest (manual, confirmed, rolled back on failure).
    DockerImageReplace {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Switch the daily automatic application of accepted security fixes on or
    /// off (root-owned request file with the time and the confirmation phrase).
    SetAutomatic {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
    },
    /// The daily run of the automatic security updates (started by the timer).
    RunAutomatic {
        #[arg(long = "request-id")]
        request_id: String,
    },
    /// Report the automatic security updates setting, its blocks and last run (read-only).
    AutomaticStatus,
    /// List the most recent checks (read-only, newest first).
    History {
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Hash the application's PHP files into a new candidate baseline (never replaces the accepted one).
    BaselineCapture {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Compare the PHP files with a stored baseline generation (reads only the site).
    BaselineCompare {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
    },
    /// Accept the reviewed candidate as the baseline (explicit, journaled).
    BaselineAccept {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Remove stored baseline generations.
    BaselinePrune {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
}

impl SecurityCommand {
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::SetPolicy { .. } => "security.setPolicy",
            Self::Refresh { .. } => "security.refresh",
            Self::Status => "security.status",
            Self::History { .. } => "security.history",
            Self::Affected => "security.affected",
            Self::SetAutomatic { .. } => "security.setAutomatic",
            Self::RunAutomatic { .. } => "security.runAutomatic",
            Self::AutomaticStatus => "security.automaticStatus",
            Self::DockerImageReplace { .. } => "security.dockerImageReplace",
            Self::BaselineCapture { .. } => "security.baselineCapture",
            Self::BaselineCompare { .. } => "security.baselineCompare",
            Self::BaselineAccept { .. } => "security.baselineAccept",
            Self::BaselinePrune { .. } => "security.baselinePrune",
        }
    }
}

impl ToolCommand {
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::Install { .. } => "tool.install",
            Self::Remove { .. } => "tool.remove",
            Self::Status => "tool.status",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum DrupalCommand {
    /// Run `drush cache:rebuild` as the site user under one
    /// lock/idempotency/transaction/audit-backed request.
    CacheRebuild {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Run Drupal cron (`drush core:cron`) as the site user under one
    /// lock/idempotency/transaction/audit-backed request.
    CronRun {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Set `automated_cron.settings:interval` through Drush `config:set`
    /// (default `0` = off, or the `interval` of the request to restore it);
    /// returns the previous and the new value and does nothing when equal.
    AutomatedCron {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Install Drush into the site's Composer project
    /// (`composer require drush/drush` with the engine-managed Composer) as
    /// the site user.
    InstallDrush {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Apply pending database updates (`drush updatedb`) when
    /// `updatedb:status` lists any, and verify none remain.
    UpdateDb {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Update Drupal core in a single-site Composer project: recovery bundle first, then Composer, `updatedb`, a health probe, and an automatic rollback if anything fails.
    UpdateCore {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Update named, already installed Composer packages the same recovery-first way.
    UpdatePackages {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Put a kept recovery bundle back (files and database) and run the health probe.
    RestoreUpdate {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Turn maintenance mode on or off (explicit `state` in the request)
    /// and verify the mode Drupal reports afterwards.
    Maintenance {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Read the newest entries of Drupal's database log
    /// (`drush watchdog:show`): bounded, optionally filtered by severity and
    /// type, with messages redacted (read-only).
    Watchdog {
        #[arg(long = "request-file")]
        request_file: PathBuf,
    },
    /// Clone a Drupal site's files and database into a staging directory on
    /// the same server, with its own database credentials, a new hash salt
    /// and the chosen safety defaults, under one lock/idempotency/
    /// transaction/audit-backed request.
    Clone {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
}

impl DrupalCommand {
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::CacheRebuild { .. } => "drupal.cacheRebuild",
            Self::CronRun { .. } => "drupal.cronRun",
            Self::AutomatedCron { .. } => "drupal.automatedCron",
            Self::Maintenance { .. } => "drupal.maintenance",
            Self::InstallDrush { .. } => "drupal.installDrush",
            Self::UpdateDb { .. } => "drupal.updateDb",
            Self::UpdateCore { .. } => "drupal.updateCore",
            Self::UpdatePackages { .. } => "drupal.updatePackages",
            Self::RestoreUpdate { .. } => "drupal.restoreUpdate",
            Self::Watchdog { .. } => "drupal.watchdog",
            Self::Clone { .. } => "drupal.clone",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum JoomlaCommand {
    /// Clone a Joomla 4+ site's files and database into a staging directory
    /// on the same server, with its own database credentials, a new secret
    /// and the chosen safety defaults, under one lock/idempotency/
    /// transaction/audit-backed request.
    Clone {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Update Joomla core with its own console after writing a recovery
    /// bundle (files and database); a failed update is rolled back by the
    /// engine and a major-version jump is refused.
    UpdateCore {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Put a kept recovery bundle back (files and database) and run the health probe.
    RestoreUpdate {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Empty the contents of `cache/` and `administrator/cache/` (no symlink
    /// is followed; the directories and everything else stay).
    ClearCache {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
}

impl JoomlaCommand {
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::Clone { .. } => "joomla.clone",
            Self::UpdateCore { .. } => "joomla.updateCore",
            Self::RestoreUpdate { .. } => "joomla.restoreUpdate",
            Self::ClearCache { .. } => "joomla.clearCache",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum NextcloudCommand {
    /// Update Nextcloud to the pinned release archive after writing a
    /// recovery bundle (code and database); a failed update is rolled back by
    /// the engine, a downgrade and a skipped major version are refused.
    UpdateCore {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Put a kept recovery bundle back (code and database) and run the health probe.
    RestoreUpdate {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
}

impl NextcloudCommand {
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::UpdateCore { .. } => "nextcloud.updateCore",
            Self::RestoreUpdate { .. } => "nextcloud.restoreUpdate",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum CmsCommand {
    /// Clear the application caches of a Laravel project with artisan's
    /// own `optimize:clear` (fixed argv, site user).
    ClearCache {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Turn maintenance mode on or off for a Joomla (`site:down`/`site:up`)
    /// or Laravel (`artisan down --secret`/`up`) project; explicit `state`
    /// in the request.
    Maintenance {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Safe mode ("disable all extensions") for WordPress (all plugins off,
    /// saved list, exact restore) and Drupal (maintenance on, module list
    /// only); `state` is `on`, `off` or `status` in the request.
    SafeMode {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
}

impl CmsCommand {
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::ClearCache { .. } => "cms.clearCache",
            Self::Maintenance { .. } => "cms.maintenance",
            Self::SafeMode { .. } => "cms.safeMode",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum NodeCommand {
    /// Build a Node.js project with `npm ci` and `npm run <script>` in a
    /// throw-away container of a digest-pinned image, on a private copy of the
    /// project, and keep the output directory as an engine-owned artifact.
    Build {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Run the server artifact of a build as the domain's Node application:
    /// its own container and network, a health check, the ingress route; the
    /// previous container and route come back if any step fails.
    DeployApp {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Start or stop the queue worker and the scheduler of the running Laravel
    /// Rust release, without touching the application.
    SetCompanions {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Remove the Go and Rust build caches of one project. Refused while a
    /// build of the same project runs.
    ClearBuildCache {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        /// Accepted like every node command; clearing is idempotent by nature.
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Read the state of a domain's Node application container.
    AppStatus {
        #[arg(long = "domain")]
        domain: String,
    },
    /// Restart a domain's Node application and wait until it is healthy.
    RestartApp {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Make a second, independent Laravel Rust site from a deployed one: its
    /// own project directory, release, storage, database content (into an
    /// empty database of the caller's), container and route.
    CloneApp {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Undo every interrupted clone: unpause its source and remove what was
    /// made under the new domain. A clone that is running is left alone.
    RecoverClones {
        #[arg(long = "request-id")]
        request_id: String,
    },
    /// Remove a domain's Node application: route, container, network and
    /// releases (its data directory only when the request says so).
    RemoveApp {
        #[arg(long = "request-file")]
        request_file: PathBuf,
        #[arg(long = "request-id")]
        request_id: String,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
}

impl NodeCommand {
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::Build { .. } => "node.build",
            Self::DeployApp { .. } => "node.deployApp",
            Self::SetCompanions { .. } => "node.setCompanions",
            Self::ClearBuildCache { .. } => "node.clearBuildCache",
            Self::AppStatus { .. } => "node.appStatus",
            Self::RestartApp { .. } => "node.restartApp",
            Self::RemoveApp { .. } => "node.removeApp",
            Self::CloneApp { .. } => "node.cloneApp",
            Self::RecoverClones { .. } => "node.recoverClones",
        }
    }
}

mod agent;
mod application;
mod data;
mod ingress;
mod site;
mod stack;
mod system;
mod wordpress;

pub use agent::*;
pub use application::*;
pub use data::*;
pub use ingress::*;
pub use site::*;
pub use stack::*;
pub use system::*;
pub use wordpress::*;
