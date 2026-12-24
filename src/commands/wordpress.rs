use crate::{
    cli::WordpressCommand,
    commands::read_root_owned_content_file,
    error::ErrorCode,
    protocol::{Response, ResponseBuildError},
    tool_manage, wordpress, wordpress_bounded_action, wordpress_clone, wordpress_drop_tables,
    wordpress_import, wordpress_install,
    wordpress_migrate_export::EXPORT_OPERATION,
    wordpress_migrate_import, wordpress_multisite_delete_site, wordpress_rotate_credentials,
    wordpress_smtp_relay, wordpress_update, wordpress_valkey_config,
};

/// The operation name of a command that runs WP-CLI inside the site's
/// container, or `None` for one that never does.
fn wp_cli_operation(command: &WordpressCommand) -> Option<&'static str> {
    Some(match command {
        WordpressCommand::Import { .. } => wordpress_import::OPERATION,
        WordpressCommand::Cleanup { .. } => wordpress::OPERATION,
        WordpressCommand::Install { .. } => wordpress_install::OPERATION,
        WordpressCommand::Clone { .. } => wordpress_clone::OPERATION,
        WordpressCommand::MigrateExport { .. } => EXPORT_OPERATION,
        WordpressCommand::MigrateImport { .. } => wordpress_migrate_import::OPERATION,
        WordpressCommand::UpdateCore { .. } => wordpress_update::OPERATION,
        WordpressCommand::RestoreUpdate { .. } => wordpress_update::RESTORE_OPERATION,
        WordpressCommand::UpdatePlugins { .. } => wordpress_update::PLUGINS_OPERATION,
        WordpressCommand::UpdateThemes { .. } => wordpress_update::THEMES_OPERATION,
        WordpressCommand::RotateCredentials { .. } => wordpress_rotate_credentials::OPERATION,
        WordpressCommand::MultisiteDeleteSite { .. } => wordpress_multisite_delete_site::OPERATION,
        WordpressCommand::DropTables { .. } => wordpress_drop_tables::OPERATION,
        WordpressCommand::BoundedAction { .. } => wordpress_bounded_action::OPERATION,
        WordpressCommand::SetSmtpRelay { .. } => wordpress_smtp_relay::OPERATION,
        WordpressCommand::SetValkeyAccess { .. } => wordpress_valkey_config::OPERATION,
        WordpressCommand::MigrateDiscard { .. } | WordpressCommand::RotateDebugLog { .. } => {
            return None;
        }
    })
}

/// The `DEPENDENCY_UNAVAILABLE` response for a command that needs the managed
/// WP-CLI while `tools_dir` has none (WP-CLI is not part of the runtime
/// images), or `None` when the command can go ahead.
fn wp_cli_missing(
    command: &WordpressCommand,
    tools_dir: &std::path::Path,
) -> Option<Result<Response, ResponseBuildError>> {
    let operation = wp_cli_operation(command)?;
    if tool_manage::wp_cli_installed(tools_dir) {
        return None;
    }
    Some(Ok(Response::failure(
        operation,
        ErrorCode::DependencyUnavailable,
        tool_manage::WP_CLI_MISSING_MESSAGE,
    )))
}

pub fn run(command: WordpressCommand) -> Result<Response, ResponseBuildError> {
    if let Some(response) = wp_cli_missing(&command, std::path::Path::new(tool_manage::TOOLS_DIR)) {
        return response;
    }
    match command {
        WordpressCommand::Import {
            request_file,
            request_id,
            idempotency_key,
        } => import(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::Cleanup { request_file } => cleanup(&request_file),
        WordpressCommand::Install {
            request_file,
            request_id,
            idempotency_key,
        } => install(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::Clone {
            request_file,
            request_id,
            idempotency_key,
        } => clone(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::MigrateExport {
            request_file,
            request_id,
            idempotency_key,
        } => migrate_export(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::MigrateImport {
            request_file,
            request_id,
            idempotency_key,
        } => migrate_import(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::MigrateDiscard {
            export_id,
            request_id,
        } => migrate_discard(&export_id, &request_id),
        WordpressCommand::UpdateCore {
            request_file,
            request_id,
            idempotency_key,
        } => update_core(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::RestoreUpdate {
            request_file,
            request_id,
            idempotency_key,
        } => restore_update(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::UpdatePlugins {
            request_file,
            request_id,
            idempotency_key,
        } => update_plugins(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::UpdateThemes {
            request_file,
            request_id,
            idempotency_key,
        } => update_themes(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::RotateCredentials {
            request_file,
            request_id,
            idempotency_key,
        } => rotate_credentials(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::MultisiteDeleteSite {
            request_file,
            request_id,
            idempotency_key,
        } => multisite_delete_site(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::DropTables {
            request_file,
            request_id,
            idempotency_key,
        } => drop_tables(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::BoundedAction {
            request_file,
            request_id,
            idempotency_key,
        } => bounded_action(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::SetSmtpRelay {
            request_file,
            request_id,
            idempotency_key,
        } => set_smtp_relay(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::SetValkeyAccess {
            request_file,
            request_id,
            idempotency_key,
        } => set_valkey_access(&request_file, &request_id, idempotency_key.as_deref()),
        WordpressCommand::RotateDebugLog {
            path,
            keep,
            compress,
            request_id,
            idempotency_key,
        } => rotate_debug_log(
            &path,
            keep,
            compress,
            &request_id,
            idempotency_key.as_deref(),
        ),
    }
}

fn import(
    path: &std::path::Path,
    request_id: &str,
    key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        use crate::filesystem::ManagedRoot;
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_import::OPERATION,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_import::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let request = match wordpress_import::Request::parse(&json, request_id, key) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_import::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file is not a valid WordPress import plan",
                ));
            }
        };
        if !config
            .content_roots
            .iter()
            .any(|root| request.root().starts_with(root.as_path()))
        {
            return Ok(Response::failure(
                wordpress_import::OPERATION,
                ErrorCode::InvalidInput,
                "WordPress root is outside configured content roots",
            ));
        }
        let state = match ManagedRoot::open(&config.state_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_import::OPERATION,
                    ErrorCode::Internal,
                    "engine state root is unavailable",
                ));
            }
        };
        let context = wordpress_import::Context {
            engine_state: &state,
            artifact_dir: std::path::Path::new("/etc/operations-engine/staging"),
            artifact_owner_uid: 0,
            docker_program: "docker",
        };
        match wordpress_import::execute(
            &context,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(v) | Err(wordpress_import::Error::PostCommit { result: v }) => {
                Response::success(wordpress_import::OPERATION, v)
            }
            Err(e) => {
                let (code, message) = e.protocol();
                Ok(Response::failure(
                    wordpress_import::OPERATION,
                    code,
                    &message,
                ))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, key);
        Ok(Response::failure(
            wordpress_import::OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.import requires a Unix host",
        ))
    }
}

fn update_themes(
    path: &std::path::Path,
    request_id: &str,
    key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    update(path, request_id, key, Kind::Themes)
}

fn update_plugins(
    path: &std::path::Path,
    request_id: &str,
    key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    update(path, request_id, key, Kind::Plugins)
}

fn restore_update(
    path: &std::path::Path,
    request_id: &str,
    key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    update(path, request_id, key, Kind::Restore)
}

fn update_core(
    path: &std::path::Path,
    request_id: &str,
    key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    update(path, request_id, key, Kind::Core)
}

#[derive(Clone, Copy)]
enum Kind {
    Core,
    Plugins,
    Themes,
    Restore,
}

fn update(
    path: &std::path::Path,
    request_id: &str,
    key: Option<&str>,
    kind: Kind,
) -> Result<Response, ResponseBuildError> {
    let operation = match kind {
        Kind::Core => wordpress_update::OPERATION,
        Kind::Plugins => wordpress_update::PLUGINS_OPERATION,
        Kind::Themes => wordpress_update::THEMES_OPERATION,
        Kind::Restore => wordpress_update::RESTORE_OPERATION,
    };
    #[cfg(unix)]
    {
        use crate::{backup_delete::BACKUP_ROOT, filesystem::ManagedRoot, site::TrustedRoot};
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    operation,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    operation,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let parsed = match kind {
            Kind::Plugins => wordpress_update::Request::parse_plugins(&json, request_id, key),
            Kind::Themes => wordpress_update::Request::parse_themes(&json, request_id, key),
            Kind::Restore => wordpress_update::Request::parse_restore(&json, request_id, key),
            Kind::Core => wordpress_update::Request::parse(&json, request_id, key),
        };
        let request = match parsed {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    operation,
                    ErrorCode::InvalidInput,
                    "request-file is not a valid WordPress core update plan",
                ));
            }
        };
        if !config
            .content_roots
            .iter()
            .any(|root| request.root().starts_with(root.as_path()))
        {
            return Ok(Response::failure(
                operation,
                ErrorCode::InvalidInput,
                "WordPress root is outside configured content roots",
            ));
        }
        let state = match ManagedRoot::open(&config.state_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    operation,
                    ErrorCode::Internal,
                    "engine state root is unavailable",
                ));
            }
        };
        if std::fs::create_dir_all(BACKUP_ROOT).is_err() {
            return Ok(Response::failure(
                operation,
                ErrorCode::Internal,
                "backup root is unavailable",
            ));
        }
        let backups = match TrustedRoot::parse(std::path::Path::new(BACKUP_ROOT)).and_then(|root| {
            ManagedRoot::open(&root).map_err(|_| crate::site::ValidationError::PathResolutionFailed)
        }) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    operation,
                    ErrorCode::Internal,
                    "backup root is unavailable",
                ));
            }
        };
        let context = wordpress_update::Context {
            engine_state: &state,
            backup_root: &backups,
            docker_program: "docker",
            tar_program: "tar",
        };
        let cancel = crate::process::CancellationToken::default();
        if matches!(kind, Kind::Restore) {
            return match wordpress_update::restore(&context, &request, &cancel) {
                Ok(v) => Response::success(operation, v),
                Err(wordpress_update::Error::PostCommit { result }) => Response::success(
                    operation,
                    serde_json::from_str::<wordpress_update::RestoreResult>(&result.output)
                        .unwrap_or(wordpress_update::RestoreResult {
                            outcome: "restored".into(),
                            recovery_id: result.recovery_id,
                            completed_at_unix_secs: result.completed_at_unix_secs,
                        }),
                ),
                Err(e) => {
                    let (code, message) = e.protocol();
                    Ok(Response::failure(operation, code, &message))
                }
            };
        }
        match wordpress_update::execute(&context, &request, &cancel) {
            Ok(v) | Err(wordpress_update::Error::PostCommit { result: v }) => {
                Response::success(operation, v)
            }
            Err(e) => {
                let (code, message) = e.protocol();
                Ok(Response::failure(operation, code, &message))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, key, kind);
        Ok(Response::failure(
            operation,
            ErrorCode::UnsupportedPlatform,
            "wordpress.updateCore requires a Unix host",
        ))
    }
}

fn install(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        use crate::filesystem::ManagedRoot;
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_install::OPERATION,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_install::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let request = match wordpress_install::Request::parse(&json, request_id, idempotency_key) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_install::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file is not a valid WordPress install plan",
                ));
            }
        };
        let content_root = match config
            .content_roots
            .iter()
            .find(|root| request.root().starts_with(root.as_path()))
        {
            Some(v) => v,
            None => {
                return Ok(Response::failure(
                    wordpress_install::OPERATION,
                    ErrorCode::InvalidInput,
                    "WordPress root is outside configured content roots",
                ));
            }
        };
        let state = match ManagedRoot::open(&config.state_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_install::OPERATION,
                    ErrorCode::Internal,
                    "engine state root is unavailable",
                ));
            }
        };
        let context = wordpress_install::Context {
            engine_state: &state,
            docker_program: "docker",
        };
        match wordpress_install::execute(
            &context,
            content_root,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(v) | Err(wordpress_install::Error::PostCommit { result: v }) => {
                Response::success(wordpress_install::OPERATION, v)
            }
            Err(e) => {
                let (code, message) = e.protocol();
                Ok(Response::failure(
                    wordpress_install::OPERATION,
                    code,
                    &message,
                ))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            wordpress_install::OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.install requires a Unix host",
        ))
    }
}

fn rotate_credentials(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        use crate::filesystem::ManagedRoot;
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_rotate_credentials::OPERATION,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_rotate_credentials::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let request = match wordpress_rotate_credentials::Request::parse(
            &json,
            request_id,
            idempotency_key,
        ) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_rotate_credentials::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file is not a valid WordPress credential rotation plan",
                ));
            }
        };
        if !config
            .content_roots
            .iter()
            .any(|root| request.root().starts_with(root.as_path()))
        {
            return Ok(Response::failure(
                wordpress_rotate_credentials::OPERATION,
                ErrorCode::InvalidInput,
                "WordPress root is outside configured content roots",
            ));
        }
        let state = match ManagedRoot::open(&config.state_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_rotate_credentials::OPERATION,
                    ErrorCode::Internal,
                    "engine state root is unavailable",
                ));
            }
        };
        let context = wordpress_rotate_credentials::Context {
            engine_state: &state,
            docker_program: "docker",
        };
        match wordpress_rotate_credentials::execute(
            &context,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(v) | Err(wordpress_rotate_credentials::Error::PostCommit { result: v }) => {
                Response::success(wordpress_rotate_credentials::OPERATION, v)
            }
            Err(e) => {
                let (code, message) = e.protocol();
                Ok(Response::failure(
                    wordpress_rotate_credentials::OPERATION,
                    code,
                    &message,
                ))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            wordpress_rotate_credentials::OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.rotateCredentials requires a Unix host",
        ))
    }
}

fn multisite_delete_site(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        use crate::filesystem::ManagedRoot;
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_multisite_delete_site::OPERATION,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_multisite_delete_site::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let request = match wordpress_multisite_delete_site::Request::parse(
            &json,
            request_id,
            idempotency_key,
        ) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_multisite_delete_site::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file is not a valid multisite delete-site plan",
                ));
            }
        };
        if !config
            .content_roots
            .iter()
            .any(|root| request.root().starts_with(root.as_path()))
        {
            return Ok(Response::failure(
                wordpress_multisite_delete_site::OPERATION,
                ErrorCode::InvalidInput,
                "WordPress root is outside configured content roots",
            ));
        }
        let state = match ManagedRoot::open(&config.state_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_multisite_delete_site::OPERATION,
                    ErrorCode::Internal,
                    "engine state root is unavailable",
                ));
            }
        };
        let context = wordpress_multisite_delete_site::Context {
            engine_state: &state,
            docker_program: "docker",
        };
        match wordpress_multisite_delete_site::execute(
            &context,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(v) | Err(wordpress_multisite_delete_site::Error::PostCommit { result: v }) => {
                Response::success(wordpress_multisite_delete_site::OPERATION, v)
            }
            Err(e) => {
                let (code, message) = e.protocol();
                Ok(Response::failure(
                    wordpress_multisite_delete_site::OPERATION,
                    code,
                    &message,
                ))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            wordpress_multisite_delete_site::OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.multisiteDeleteSite requires a Unix host",
        ))
    }
}

fn drop_tables(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        use crate::filesystem::ManagedRoot;
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_drop_tables::OPERATION,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_drop_tables::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let request =
            match wordpress_drop_tables::Request::parse(&json, request_id, idempotency_key) {
                Ok(v) => v,
                Err(_) => {
                    return Ok(Response::failure(
                        wordpress_drop_tables::OPERATION,
                        ErrorCode::InvalidInput,
                        "request-file is not a valid drop-tables plan",
                    ));
                }
            };
        if !config
            .content_roots
            .iter()
            .any(|root| request.root().starts_with(root.as_path()))
        {
            return Ok(Response::failure(
                wordpress_drop_tables::OPERATION,
                ErrorCode::InvalidInput,
                "WordPress root is outside configured content roots",
            ));
        }
        let state = match ManagedRoot::open(&config.state_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_drop_tables::OPERATION,
                    ErrorCode::Internal,
                    "engine state root is unavailable",
                ));
            }
        };
        let context = wordpress_drop_tables::Context {
            engine_state: &state,
            docker_program: "docker",
        };
        match wordpress_drop_tables::execute(
            &context,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(v) | Err(wordpress_drop_tables::Error::PostCommit { result: v }) => {
                Response::success(wordpress_drop_tables::OPERATION, v)
            }
            Err(e) => {
                let (code, message) = e.protocol();
                Ok(Response::failure(
                    wordpress_drop_tables::OPERATION,
                    code,
                    &message,
                ))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            wordpress_drop_tables::OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.dropTables requires a Unix host",
        ))
    }
}

fn bounded_action(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        use crate::filesystem::ManagedRoot;
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_bounded_action::OPERATION,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_bounded_action::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let request =
            match wordpress_bounded_action::Request::parse(&json, request_id, idempotency_key) {
                Ok(v) => v,
                Err(_) => {
                    return Ok(Response::failure(
                        wordpress_bounded_action::OPERATION,
                        ErrorCode::InvalidInput,
                        "request-file is not a valid bounded WordPress action plan",
                    ));
                }
            };
        if !config
            .content_roots
            .iter()
            .any(|root| request.root().starts_with(root.as_path()))
        {
            return Ok(Response::failure(
                wordpress_bounded_action::OPERATION,
                ErrorCode::InvalidInput,
                "WordPress root is outside configured content roots",
            ));
        }
        let state = match ManagedRoot::open(&config.state_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_bounded_action::OPERATION,
                    ErrorCode::Internal,
                    "engine state root is unavailable",
                ));
            }
        };
        let context = wordpress_bounded_action::Context {
            engine_state: &state,
            docker_program: "docker",
        };
        match wordpress_bounded_action::execute(
            &context,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(v) | Err(wordpress_bounded_action::Error::PostCommit { result: v }) => {
                Response::success(wordpress_bounded_action::OPERATION, v)
            }
            Err(e) => {
                let (code, message) = e.protocol();
                Ok(Response::failure(
                    wordpress_bounded_action::OPERATION,
                    code,
                    &message,
                ))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            wordpress_bounded_action::OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.boundedAction requires a Unix host",
        ))
    }
}

fn rotate_debug_log(
    path: &str,
    keep: Option<u32>,
    compress: bool,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        use crate::wordpress_debug_log::{OPERATION, RotateRequest};

        let request = match RotateRequest::parse(path, keep, compress, request_id, idempotency_key)
        {
            Ok(request) => request,
            Err(error) => {
                return Ok(Response::failure(
                    OPERATION,
                    ErrorCode::InvalidInput,
                    error.message(),
                ));
            }
        };
        crate::commands::site::run_site_root(OPERATION, |engine_state, config| {
            crate::wordpress_debug_log::rotate_debug_log(
                engine_state,
                &config.content_roots,
                &request,
            )
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (path, keep, compress, request_id, idempotency_key);
        Ok(Response::failure(
            "wordpress.rotateDebugLog",
            ErrorCode::UnsupportedPlatform,
            "wordpress.rotateDebugLog requires a Unix host",
        ))
    }
}

fn set_smtp_relay(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        use crate::filesystem::ManagedRoot;
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_smtp_relay::OPERATION,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_smtp_relay::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let request = match wordpress_smtp_relay::Request::parse(&json, request_id, idempotency_key)
        {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_smtp_relay::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file is not a valid SMTP relay plan",
                ));
            }
        };
        if !config
            .content_roots
            .iter()
            .any(|root| request.root().starts_with(root.as_path()))
        {
            return Ok(Response::failure(
                wordpress_smtp_relay::OPERATION,
                ErrorCode::InvalidInput,
                "WordPress root is outside configured content roots",
            ));
        }
        let state = match ManagedRoot::open(&config.state_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_smtp_relay::OPERATION,
                    ErrorCode::Internal,
                    "engine state root is unavailable",
                ));
            }
        };
        let context = wordpress_smtp_relay::Context {
            engine_state: &state,
            docker_program: "docker",
        };
        match wordpress_smtp_relay::execute(
            &context,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(v) | Err(wordpress_smtp_relay::Error::PostCommit { result: v }) => {
                Response::success(wordpress_smtp_relay::OPERATION, v)
            }
            Err(e) => {
                let (code, message) = e.protocol();
                Ok(Response::failure(
                    wordpress_smtp_relay::OPERATION,
                    code,
                    &message,
                ))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            wordpress_smtp_relay::OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.setSmtpRelay requires a Unix host",
        ))
    }
}

fn set_valkey_access(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        use crate::filesystem::ManagedRoot;
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_valkey_config::OPERATION,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_valkey_config::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let request =
            match wordpress_valkey_config::Request::parse(&json, request_id, idempotency_key) {
                Ok(v) => v,
                Err(_) => {
                    return Ok(Response::failure(
                        wordpress_valkey_config::OPERATION,
                        ErrorCode::InvalidInput,
                        "request-file is not a valid Valkey access plan",
                    ));
                }
            };
        if !config
            .content_roots
            .iter()
            .any(|root| request.root().starts_with(root.as_path()))
        {
            return Ok(Response::failure(
                wordpress_valkey_config::OPERATION,
                ErrorCode::InvalidInput,
                "WordPress root is outside configured content roots",
            ));
        }
        let state = match ManagedRoot::open(&config.state_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_valkey_config::OPERATION,
                    ErrorCode::Internal,
                    "engine state root is unavailable",
                ));
            }
        };
        let context = wordpress_valkey_config::Context {
            engine_state: &state,
            docker_program: "docker",
        };
        match wordpress_valkey_config::execute(
            &context,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(v) | Err(wordpress_valkey_config::Error::PostCommit { result: v }) => {
                Response::success(wordpress_valkey_config::OPERATION, v)
            }
            Err(e) => {
                let (code, message) = e.protocol();
                Ok(Response::failure(
                    wordpress_valkey_config::OPERATION,
                    code,
                    &message,
                ))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            wordpress_valkey_config::OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.setValkeyAccess requires a Unix host",
        ))
    }
}

fn clone(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        use crate::{backup_delete::BACKUP_ROOT, filesystem::ManagedRoot, site::TrustedRoot};
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_clone::OPERATION,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_clone::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let request = match wordpress_clone::Request::parse(&json, request_id, idempotency_key) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_clone::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file is not a valid WordPress clone plan",
                ));
            }
        };
        let source_content_root = match config
            .content_roots
            .iter()
            .find(|root| request.source_root().starts_with(root.as_path()))
        {
            Some(v) => v,
            None => {
                return Ok(Response::failure(
                    wordpress_clone::OPERATION,
                    ErrorCode::InvalidInput,
                    "WordPress source root is outside configured content roots",
                ));
            }
        };
        let staging_content_root = match config
            .content_roots
            .iter()
            .find(|root| request.staging_root().starts_with(root.as_path()))
        {
            Some(v) => v,
            None => {
                return Ok(Response::failure(
                    wordpress_clone::OPERATION,
                    ErrorCode::InvalidInput,
                    "WordPress staging root is outside configured content roots",
                ));
            }
        };
        let state = match ManagedRoot::open(&config.state_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_clone::OPERATION,
                    ErrorCode::Internal,
                    "engine state root is unavailable",
                ));
            }
        };
        if std::fs::create_dir_all(BACKUP_ROOT).is_err() {
            return Ok(Response::failure(
                wordpress_clone::OPERATION,
                ErrorCode::Internal,
                "backup root is unavailable",
            ));
        }
        let dump_root = match TrustedRoot::parse(std::path::Path::new(BACKUP_ROOT)) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_clone::OPERATION,
                    ErrorCode::Internal,
                    "backup root is unavailable",
                ));
            }
        };
        let dump_managed = match ManagedRoot::open(&dump_root) {
            Ok(v) => v,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress_clone::OPERATION,
                    ErrorCode::Internal,
                    "backup root is unavailable",
                ));
            }
        };
        let context = wordpress_clone::Context {
            engine_state: &state,
            dump_managed: &dump_managed,
            dump_root: &dump_root,
            docker_program: "docker",
            cp_program: "cp",
        };
        match wordpress_clone::execute(
            &context,
            source_content_root,
            staging_content_root,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(v) | Err(wordpress_clone::Error::PostCommit { result: v }) => {
                Response::success(wordpress_clone::OPERATION, v)
            }
            Err(e) => {
                let (code, message) = e.protocol();
                Ok(Response::failure(
                    wordpress_clone::OPERATION,
                    code,
                    &message,
                ))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            wordpress_clone::OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.clone requires a Unix host",
        ))
    }
}

fn cleanup(path: &std::path::Path) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        let config = match crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) {
            Ok(value) => value,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress::OPERATION,
                    ErrorCode::Internal,
                    crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
                ));
            }
        };
        let json = match read_root_owned_content_file(path) {
            Ok(value) => value,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file must be a root-owned regular file",
                ));
            }
        };
        let request = match wordpress::Request::parse(&json) {
            Ok(value) => value,
            Err(_) => {
                return Ok(Response::failure(
                    wordpress::OPERATION,
                    ErrorCode::InvalidInput,
                    "request-file is not a valid WordPress cleanup plan",
                ));
            }
        };
        if !config
            .content_roots
            .iter()
            .any(|root| request.root().starts_with(root.as_path()))
        {
            return Ok(Response::failure(
                wordpress::OPERATION,
                ErrorCode::InvalidInput,
                "WordPress root is outside configured content roots",
            ));
        }
        let mut note = None;
        if request.needs_snapshot() {
            use crate::{backup_delete::BACKUP_ROOT, filesystem::ManagedRoot, site::TrustedRoot};
            let backups = std::fs::create_dir_all(BACKUP_ROOT)
                .ok()
                .and_then(|()| TrustedRoot::parse(std::path::Path::new(BACKUP_ROOT)).ok())
                .and_then(|root| ManagedRoot::open(&root).ok());
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let taken = match backups {
                Some(root) => wordpress::snapshot(&request, "docker", &root, stamp),
                None => Err(wordpress::ExecuteError::Snapshot),
            };
            match taken {
                Ok(relative) => note = Some(relative),
                Err(error) => {
                    let (code, message) = error.protocol();
                    return Ok(Response::failure(wordpress::OPERATION, code, message));
                }
            }
        }
        match wordpress::execute(&request, "docker") {
            Ok(mut value) => {
                if let Some(relative) = note {
                    value.output = format!(
                        "{}Database backup: {}/{relative}\n",
                        value.output,
                        crate::backup_delete::BACKUP_ROOT
                    );
                }
                Response::success(wordpress::OPERATION, value)
            }
            Err(error) => {
                let (code, message) = error.protocol();
                Ok(Response::failure(wordpress::OPERATION, code, message))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(Response::failure(
            wordpress::OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.cleanup requires a Unix host",
        ))
    }
}

fn migrate_export(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    use crate::wordpress_migrate_export::{self as export, EXPORT_OPERATION};
    #[cfg(unix)]
    {
        use crate::filesystem::ManagedRoot;
        let fail = |code, message: &str| Ok(Response::failure(EXPORT_OPERATION, code, message));
        let Ok(config) = crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) else {
            return fail(
                ErrorCode::Internal,
                crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
            );
        };
        let Ok(json) = read_root_owned_content_file(path) else {
            return fail(
                ErrorCode::InvalidInput,
                "request-file must be a root-owned regular file",
            );
        };
        let Ok(request) = export::ExportRequest::parse(&json, request_id, idempotency_key) else {
            return fail(
                ErrorCode::InvalidInput,
                "request-file is not a valid WordPress migration export plan",
            );
        };
        let Some(content_root) = config
            .content_roots
            .iter()
            .find(|root| request.source_root().starts_with(root.as_path()))
        else {
            return fail(
                ErrorCode::InvalidInput,
                "WordPress source root is outside configured content roots",
            );
        };
        let Ok(state) = ManagedRoot::open(&config.state_root) else {
            return fail(ErrorCode::Internal, "engine state root is unavailable");
        };
        let context = export::Context {
            engine_state: &state,
            state_root: &config.state_root,
            content_root,
            docker_program: "docker",
            tar_program: "tar",
            gzip_program: "gzip",
        };
        match export::export(
            &context,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(result) => Response::success(EXPORT_OPERATION, result),
            Err(export::Error::PostCommit(result)) => Response::success(EXPORT_OPERATION, *result),
            Err(error) => {
                let (code, message) = error.protocol();
                Ok(Response::failure(EXPORT_OPERATION, code, &message))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            EXPORT_OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.migrateExport requires a Unix host",
        ))
    }
}

fn migrate_discard(export_id: &str, request_id: &str) -> Result<Response, ResponseBuildError> {
    use crate::wordpress_migrate_export::{self as export, DISCARD_OPERATION};
    let Ok(request) = export::DiscardRequest::parse(export_id, request_id) else {
        return Ok(Response::failure(
            DISCARD_OPERATION,
            ErrorCode::InvalidInput,
            "export-id and request-id must be canonical UUIDs",
        ));
    };
    let Ok(config) = crate::config::EngineConfig::load_root_owned(std::path::Path::new(
        "/etc/operations-engine/config.json",
    )) else {
        return Ok(Response::failure(
            DISCARD_OPERATION,
            ErrorCode::Internal,
            crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
        ));
    };
    let Ok(state) = crate::filesystem::ManagedRoot::open(&config.state_root) else {
        return Ok(Response::failure(
            DISCARD_OPERATION,
            ErrorCode::Internal,
            "engine state root is unavailable",
        ));
    };
    match export::discard(&state, &request) {
        Ok(result) => Response::success(DISCARD_OPERATION, result),
        Err(error) => {
            let (code, message) = error.protocol();
            Ok(Response::failure(DISCARD_OPERATION, code, &message))
        }
    }
}

fn migrate_import(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    use crate::wordpress_migrate_import::{self as import, OPERATION};
    #[cfg(unix)]
    {
        use crate::{backup_delete::BACKUP_ROOT, filesystem::ManagedRoot, site::TrustedRoot};
        let fail = |code, message: &str| Ok(Response::failure(OPERATION, code, message));
        let Ok(config) = crate::config::EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) else {
            return fail(
                ErrorCode::Internal,
                crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
            );
        };
        let Ok(json) = read_root_owned_content_file(path) else {
            return fail(
                ErrorCode::InvalidInput,
                "request-file must be a root-owned regular file",
            );
        };
        let Ok(request) = import::Request::parse(&json, request_id, idempotency_key) else {
            return fail(
                ErrorCode::InvalidInput,
                "request-file is not a valid WordPress migration import plan",
            );
        };
        let Some(content_root) = config
            .content_roots
            .iter()
            .find(|root| request.dest_root().starts_with(root.as_path()))
        else {
            return fail(
                ErrorCode::InvalidInput,
                "WordPress destination root is outside configured content roots",
            );
        };
        let Ok(state) = ManagedRoot::open(&config.state_root) else {
            return fail(ErrorCode::Internal, "engine state root is unavailable");
        };
        if std::fs::create_dir_all(BACKUP_ROOT).is_err() {
            return fail(ErrorCode::Internal, "backup root is unavailable");
        }
        let Ok(recovery_root) = TrustedRoot::parse(std::path::Path::new(BACKUP_ROOT)) else {
            return fail(ErrorCode::Internal, "backup root is unavailable");
        };
        let Ok(recovery_managed) = ManagedRoot::open(&recovery_root) else {
            return fail(ErrorCode::Internal, "backup root is unavailable");
        };
        let context = import::Context {
            engine_state: &state,
            content_root,
            recovery_managed: &recovery_managed,
            recovery_root: &recovery_root,
            artifact_dir: std::path::Path::new("/etc/operations-engine/staging"),
            artifact_owner_uid: 0,
            docker_program: "docker",
            gunzip_program: "gunzip",
        };
        match import::execute(
            &context,
            &request,
            &crate::process::CancellationToken::default(),
        ) {
            Ok(result) | Err(import::Error::PostCommit(result)) => {
                Response::success(OPERATION, result)
            }
            Err(error) => {
                let (code, message) = error.protocol();
                Ok(Response::failure(OPERATION, code, &message))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            OPERATION,
            ErrorCode::UnsupportedPlatform,
            "wordpress.migrateImport requires a Unix host",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn command(name: &str) -> WordpressCommand {
        let request_file = PathBuf::from("/nonexistent");
        let request_id = "00000000-0000-4000-8000-000000000000".to_owned();
        match name {
            "drop" => WordpressCommand::DropTables {
                request_file,
                request_id,
                idempotency_key: None,
            },
            "cleanup" => WordpressCommand::Cleanup { request_file },
            _ => WordpressCommand::MigrateDiscard {
                export_id: "x".into(),
                request_id,
            },
        }
    }

    #[test]
    fn wp_cli_commands_fail_clearly_while_the_managed_tool_is_missing() {
        let tools = tempfile::tempdir().unwrap();
        for name in ["drop", "cleanup"] {
            let response = wp_cli_missing(&command(name), tools.path())
                .expect("blocked")
                .unwrap();
            let json = serde_json::to_string(&response).unwrap();
            assert!(json.contains("DEPENDENCY_UNAVAILABLE"), "{json}");
            assert!(json.contains("tool.install --tool wp-cli"), "{json}");
        }
    }

    #[test]
    fn commands_proceed_once_wp_cli_is_installed_or_when_they_never_use_it() {
        let tools = tempfile::tempdir().unwrap();
        assert!(wp_cli_missing(&command("discard"), tools.path()).is_none());
        std::fs::create_dir_all(tools.path().join("wp-cli/2.12.0")).unwrap();
        std::fs::write(tools.path().join("wp-cli/2.12.0/wp.phar"), b"x").unwrap();
        std::os::unix::fs::symlink("2.12.0", tools.path().join("wp-cli/current")).unwrap();
        assert!(wp_cli_missing(&command("drop"), tools.path()).is_none());
    }
}
