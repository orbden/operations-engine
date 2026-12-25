use crate::{
    cli::SecurityCommand,
    error::ErrorCode,
    protocol::{Response, ResponseBuildError},
    security_baseline::{self, Op},
    security_feed,
};

pub fn run(command: SecurityCommand) -> Result<Response, ResponseBuildError> {
    match command {
        SecurityCommand::SetPolicy { mode, request_id } => {
            let mode = match mode.as_str() {
                "off" => security_feed::Mode::Off,
                "check-only" => security_feed::Mode::CheckOnly,
                _ => {
                    return Ok(Response::failure(
                        security_feed::SET_POLICY,
                        ErrorCode::InvalidInput,
                        "mode must be off or check-only",
                    ));
                }
            };
            mutate(security_feed::SET_POLICY, &request_id, |state, id| {
                security_feed::set_policy(state, mode, id).map(|()| {
                    let timer = crate::security_timer::sync(
                        mode == security_feed::Mode::CheckOnly,
                        std::path::Path::new(crate::security_timer::UNIT_DIR),
                        std::path::Path::new(crate::security_timer::RUN_DIR),
                        "systemctl",
                    );
                    serde_json::json!({
                        "mode": if mode == security_feed::Mode::Off { "off" } else { "checkOnly" },
                        "timer": timer.name(),
                    })
                })
            })
        }
        SecurityCommand::Refresh { request_id } => {
            mutate(security_feed::REFRESH, &request_id, |state, id| {
                security_feed::refresh(
                    state,
                    &security_feed::Http,
                    &security_feed::origin_from_env(),
                    security_feed::now_unix(),
                    id,
                )
                .map(|result| serde_json::to_value(result).unwrap())
            })
        }
        SecurityCommand::Status => with_state(security_feed::STATUS, |state| {
            Response::success(
                security_feed::STATUS,
                security_feed::status(state, security_feed::now_unix()),
            )
        }),
        SecurityCommand::Affected => with_state(security_feed::AFFECTED, |state| {
            let status = security_feed::status(state, security_feed::now_unix());
            let (rules, skipped) = status.accepted.as_ref().map_or((Vec::new(), 0), |a| {
                (a.image_rules.clone(), a.skipped_rules)
            });
            Response::success(
                security_feed::AFFECTED,
                crate::security_affected::evaluate(
                    &crate::security_affected::Docker { program: "docker" },
                    &rules,
                    skipped,
                    status.freshness,
                ),
            )
        }),
        SecurityCommand::BaselineCapture {
            request_file,
            request_id,
            idempotency_key,
        } => baseline(
            Op::Capture,
            &request_file,
            &request_id,
            idempotency_key.as_deref(),
        ),
        SecurityCommand::BaselineCompare {
            request_file,
            request_id,
        } => baseline(Op::Compare, &request_file, &request_id, None),
        SecurityCommand::BaselineAccept {
            request_file,
            request_id,
            idempotency_key,
        } => baseline(
            Op::Accept,
            &request_file,
            &request_id,
            idempotency_key.as_deref(),
        ),
        SecurityCommand::BaselinePrune {
            request_file,
            request_id,
            idempotency_key,
        } => baseline(
            Op::Prune,
            &request_file,
            &request_id,
            idempotency_key.as_deref(),
        ),
        SecurityCommand::DockerImageReplace {
            request_file,
            request_id,
            idempotency_key,
        } => docker_image_replace(&request_file, &request_id, idempotency_key.as_deref()),
        SecurityCommand::SetAutomatic {
            request_file,
            request_id,
        } => set_automatic(&request_file, &request_id),
        SecurityCommand::RunAutomatic { request_id } => run_automatic(&request_id),
        SecurityCommand::AutomaticStatus => automatic_status(),
        SecurityCommand::History { limit } => with_state(security_feed::HISTORY, |state| {
            Response::success(
                security_feed::HISTORY,
                security_feed::history(
                    state,
                    limit.unwrap_or(security_feed::DEFAULT_HISTORY_LIMIT),
                ),
            )
        }),
    }
}

#[cfg(unix)]
fn docker_image_replace(
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    use crate::{
        config::EngineConfig,
        error::WarningCode,
        filesystem::ManagedRoot,
        process::CancellationToken,
        protocol::Warning,
        stack_deploy::{
            Context, Timing,
            patch::{self, PatchError},
        },
    };
    const OPERATION: &str = patch::SECURITY_OPERATION;
    let Ok(config) =
        EngineConfig::load_root_owned(std::path::Path::new("/etc/operations-engine/config.json"))
    else {
        return Ok(Response::failure(
            OPERATION,
            ErrorCode::Internal,
            crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
        ));
    };
    let Ok(json) = crate::commands::read_root_owned_content_file(path) else {
        return Ok(Response::failure(
            OPERATION,
            ErrorCode::InvalidInput,
            "request-file must be a root-owned regular file",
        ));
    };
    if !cfg!(target_os = "linux") {
        return Ok(Response::failure(
            OPERATION,
            ErrorCode::UnsupportedPlatform,
            "security.dockerImageReplace requires a Linux host",
        ));
    }
    let Ok(engine_state) = ManagedRoot::open(&config.state_root) else {
        return Ok(Response::failure(
            OPERATION,
            ErrorCode::Internal,
            "engine state root is unavailable",
        ));
    };
    // The rules come from the engine's own accepted catalog, never the caller.
    let status = security_feed::status(&engine_state, security_feed::now_unix());
    let rules = status
        .accepted
        .as_ref()
        .map(|a| a.image_rules.clone())
        .unwrap_or_default();
    let fresh = status.freshness == security_feed::Freshness::Fresh;
    let request =
        match patch::Request::parse_security(&json, request_id, idempotency_key, &rules, fresh) {
            Ok(request) => request,
            Err(error) => {
                return Ok(Response::failure(
                    OPERATION,
                    ErrorCode::InvalidInput,
                    error.message(),
                ));
            }
        };
    let Some((stack_root, owner)) = crate::commands::stack::prepare_stack_root() else {
        return Ok(Response::failure(
            OPERATION,
            ErrorCode::Internal,
            "stack directory is unavailable",
        ));
    };
    let context = Context {
        engine_state: &engine_state,
        stack_root: &stack_root,
        docker: "docker",
        timing: Timing::PRODUCTION,
        owner,
        refresh_site_configs: None,
    };
    match patch::execute(&context, &request, &CancellationToken::default()) {
        Ok(result) => Response::success(OPERATION, result),
        Err(PatchError::PostCommit { result }) => Response::success(OPERATION, result).map(|r| {
            r.with_warnings(vec![Warning {
                code: WarningCode::TransactionRecordIncomplete,
                message: "the service was updated but its transaction record could not be saved"
                    .to_owned(),
            }])
        }),
        Err(error) => {
            let (code, message) = error.protocol();
            Ok(Response::failure(OPERATION, code, &message))
        }
    }
}

#[cfg(not(unix))]
fn docker_image_replace(
    _path: &std::path::Path,
    _request_id: &str,
    _idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    Ok(Response::failure(
        security_feed::SET_POLICY,
        ErrorCode::UnsupportedPlatform,
        "security.dockerImageReplace requires a Linux host",
    ))
}

fn with_state(
    operation: &'static str,
    f: impl FnOnce(&crate::filesystem::ManagedRoot) -> Result<Response, ResponseBuildError>,
) -> Result<Response, ResponseBuildError> {
    use crate::{config::EngineConfig, filesystem::ManagedRoot};
    let Ok(config) =
        EngineConfig::load_root_owned(std::path::Path::new("/etc/operations-engine/config.json"))
    else {
        return Ok(Response::failure(
            operation,
            ErrorCode::Internal,
            crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
        ));
    };
    let Ok(state) = ManagedRoot::open(&config.state_root) else {
        return Ok(Response::failure(
            operation,
            ErrorCode::Internal,
            "engine state root is unavailable",
        ));
    };
    f(&state)
}

fn mutate(
    operation: &'static str,
    request_id: &str,
    f: impl FnOnce(
        &crate::filesystem::ManagedRoot,
        crate::transaction::RequestId,
    ) -> Result<serde_json::Value, security_feed::Error>,
) -> Result<Response, ResponseBuildError> {
    let Ok(id) = crate::transaction::RequestId::parse(request_id) else {
        return Ok(Response::failure(
            operation,
            ErrorCode::InvalidInput,
            "request-id is invalid",
        ));
    };
    with_state(operation, |state| match f(state, id) {
        Ok(value) => Response::success(operation, value),
        Err(error) => {
            let (code, message) = error.protocol();
            Ok(Response::failure(operation, code, &message))
        }
    })
}

fn baseline(
    op: Op,
    path: &std::path::Path,
    request_id: &str,
    idempotency_key: Option<&str>,
) -> Result<Response, ResponseBuildError> {
    let operation = match op {
        Op::Capture => security_baseline::CAPTURE,
        Op::Compare => security_baseline::COMPARE,
        Op::Accept => security_baseline::ACCEPT,
        Op::Prune => security_baseline::PRUNE,
    };
    #[cfg(unix)]
    {
        use crate::{config::EngineConfig, filesystem::ManagedRoot};
        let Ok(config) = EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        )) else {
            return Ok(Response::failure(
                operation,
                ErrorCode::Internal,
                crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
            ));
        };
        let Ok(json) = crate::commands::read_root_owned_content_file(path) else {
            return Ok(Response::failure(
                operation,
                ErrorCode::InvalidInput,
                "request-file must be a root-owned regular file",
            ));
        };
        let request =
            match security_baseline::Request::parse(op, &json, request_id, idempotency_key) {
                Ok(request) => request,
                Err(_) => {
                    return Ok(Response::failure(
                        operation,
                        ErrorCode::InvalidInput,
                        "request-file is not a valid baseline request",
                    ));
                }
            };
        let content_roots: Vec<std::path::PathBuf> = config
            .content_roots
            .iter()
            .filter_map(|root| std::fs::canonicalize(root.as_path()).ok())
            .collect();
        let Ok(state) = ManagedRoot::open(&config.state_root) else {
            return Ok(Response::failure(
                operation,
                ErrorCode::Internal,
                "engine state root is unavailable",
            ));
        };
        let context = security_baseline::Context {
            engine_state: &state,
            content_roots,
            limits: security_baseline::scan::Limits::DEFAULT,
        };
        let result = match op {
            Op::Capture => security_baseline::capture(&context, &request),
            Op::Compare => security_baseline::compare(&context, &request),
            Op::Accept => security_baseline::accept(&context, &request),
            Op::Prune => security_baseline::prune(&context, &request),
        };
        match result {
            Ok(value) | Err(security_baseline::Error::PostCommit { result: value }) => {
                Response::success(operation, value)
            }
            Err(error) => {
                let (code, message) = error.protocol();
                Ok(Response::failure(operation, code, &message))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request_id, idempotency_key);
        Ok(Response::failure(
            operation,
            ErrorCode::UnsupportedPlatform,
            "security baselines require a Unix host",
        ))
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `security.setAutomatic`: stores the owner's approval and installs or
/// removes the daily timer. Switching on needs the feed policy `checkOnly`
/// (without it no feed is ever accepted), so it is refused otherwise. A timer
/// that cannot be installed is reported, never hidden.
#[cfg(unix)]
fn set_automatic(path: &std::path::Path, request_id: &str) -> Result<Response, ResponseBuildError> {
    use crate::security_automatic as automatic;
    let op = automatic::SET_OPERATION;
    if crate::transaction::RequestId::parse(request_id).is_err() {
        return Ok(Response::failure(
            op,
            ErrorCode::InvalidInput,
            "request-id is not a canonical UUID",
        ));
    }
    let Ok(json) = crate::commands::read_root_owned_content_file(path) else {
        return Ok(Response::failure(
            op,
            ErrorCode::InvalidInput,
            "request-file must be a root-owned regular file",
        ));
    };
    let request = match automatic::SetRequest::parse(&json) {
        Ok(request) => request,
        Err(error) => {
            return Ok(Response::failure(
                op,
                ErrorCode::InvalidInput,
                &error.message(),
            ));
        }
    };
    if request.enabled {
        let checking = with_policy(|state| {
            security_feed::read_policy(state) == security_feed::PolicyState::CheckOnly
        });
        if checking != Some(true) {
            return Ok(Response::failure(
                op,
                ErrorCode::Conflict,
                "the security updates policy is not checkOnly; automatic updates need the feed",
            ));
        }
    }
    let config = std::path::Path::new(automatic::CONFIG_PATH);
    let stored = (|| {
        if let Some(dir) = config.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let previous = automatic::load(config)?;
        let next = automatic::after_set(previous, &request, now_secs());
        automatic::store(config, &next)?;
        Ok::<_, std::io::Error>(next)
    })();
    let Ok(next) = stored else {
        return Ok(Response::failure(
            op,
            ErrorCode::Internal,
            "the automatic security updates setting could not be stored",
        ));
    };
    let timer = automatic::sync_timer(
        &next,
        std::path::Path::new(crate::security_timer::UNIT_DIR),
        std::path::Path::new(crate::security_timer::RUN_DIR),
        "systemctl",
    );
    Response::success(
        op,
        serde_json::json!({
            "enabled": next.enabled,
            "hour": next.hour,
            "minute": next.minute,
            "timer": timer.name(),
        }),
    )
}

#[cfg(not(unix))]
fn set_automatic(
    _path: &std::path::Path,
    _request_id: &str,
) -> Result<Response, ResponseBuildError> {
    Ok(Response::failure(
        crate::security_automatic::SET_OPERATION,
        ErrorCode::UnsupportedPlatform,
        "automatic security updates require a Linux host",
    ))
}

/// Runs `f` with the engine state, or `None` when it cannot be opened.
#[cfg(unix)]
fn with_policy<T>(f: impl FnOnce(&crate::filesystem::ManagedRoot) -> T) -> Option<T> {
    use crate::{config::EngineConfig, filesystem::ManagedRoot};
    let config =
        EngineConfig::load_root_owned(std::path::Path::new("/etc/operations-engine/config.json"))
            .ok()?;
    let state = ManagedRoot::open(&config.state_root).ok()?;
    Some(f(&state))
}

/// `security.runAutomatic`: the daily run. Every runtime the accepted, fresh
/// feed names as affected goes through the same replacement as the manual
/// `security.dockerImageReplace` (rolled back on failure); a failure is blocked
/// and told to the webhook channels.
#[cfg(unix)]
fn run_automatic(request_id: &str) -> Result<Response, ResponseBuildError> {
    use crate::{
        config::EngineConfig,
        filesystem::ManagedRoot,
        process::CancellationToken,
        security_automatic as automatic,
        stack_deploy::{Context, Timing, patch},
    };
    let op = automatic::RUN_OPERATION;
    if crate::transaction::RequestId::parse(request_id).is_err() {
        return Ok(Response::failure(
            op,
            ErrorCode::InvalidInput,
            "request-id is not a canonical UUID",
        ));
    }
    if !cfg!(target_os = "linux") {
        return Ok(Response::failure(
            op,
            ErrorCode::UnsupportedPlatform,
            "automatic security updates require a Linux host",
        ));
    }
    let Ok(config) =
        EngineConfig::load_root_owned(std::path::Path::new("/etc/operations-engine/config.json"))
    else {
        return Ok(Response::failure(
            op,
            ErrorCode::Internal,
            crate::commands::CONFIG_UNAVAILABLE_MESSAGE,
        ));
    };
    let Ok(engine_state) = ManagedRoot::open(&config.state_root) else {
        return Ok(Response::failure(
            op,
            ErrorCode::Internal,
            "engine state root is unavailable",
        ));
    };
    let Some((stack_root, owner)) = crate::commands::stack::prepare_stack_root() else {
        return Ok(Response::failure(
            op,
            ErrorCode::Internal,
            "stack directory is unavailable",
        ));
    };
    let context = Context {
        engine_state: &engine_state,
        stack_root: &stack_root,
        docker: "docker",
        timing: Timing::PRODUCTION,
        owner,
        refresh_site_configs: None,
    };
    // The rules and their freshness are the engine's own, never a caller's.
    let status = security_feed::status(&engine_state, security_feed::now_unix());
    let rules = status
        .accepted
        .as_ref()
        .map(|a| a.image_rules.clone())
        .unwrap_or_default();
    let skipped = status.accepted.as_ref().map_or(0, |a| a.skipped_rules);
    let fresh = status.freshness == security_feed::Freshness::Fresh
        && security_feed::read_policy(&engine_state) == security_feed::PolicyState::CheckOnly;
    let affected = crate::security_affected::evaluate(
        &crate::security_affected::Docker { program: "docker" },
        &rules,
        skipped,
        status.freshness,
    );
    let candidates = automatic::candidates(&affected);
    let cancel = CancellationToken::default();
    let mut apply = |candidate: &automatic::Candidate| -> automatic::Applied {
        // The owner's confirmation was given when the mode was switched on;
        // `parse_security` still checks the fix, the catalog image and the
        // freshness, and the image is the accepted rule's, not ours.
        let request = serde_json::json!({
            "fixId": candidate.fix_id,
            "service": candidate.service,
            "sites": [],
            "confirm": format!("RESTART {}", candidate.service),
        })
        .to_string();
        let parsed = patch::Request::parse_security(
            &request,
            &uuid::Uuid::new_v4().to_string(),
            None,
            &rules,
            fresh,
        )
        .map_err(|error| error.message().to_owned())?;
        match patch::execute(&context, &parsed, &cancel) {
            Ok(result) => Ok(result.changed),
            Err(patch::PatchError::PostCommit { result }) => Ok(result.changed),
            Err(error) => Err(error.protocol().1),
        }
    };
    match automatic::run(
        std::path::Path::new(automatic::CONFIG_PATH),
        now_secs(),
        fresh,
        &candidates,
        &mut apply,
    ) {
        Ok(last) => {
            if let Some((text, payload)) = automatic::failure_summary(&last) {
                crate::service_patch_window::notify_failure(
                    &crate::agent_helper::state_dir(),
                    // SAFETY: geteuid has no preconditions.
                    unsafe { libc::geteuid() },
                    &text,
                    &payload,
                    &mut crate::service_patch_window::curl_post,
                );
            }
            Response::success(op, last)
        }
        Err(automatic::RunError::NotEnabled) => Response::success(
            op,
            serde_json::json!({ "atUnixSecs": now_secs(), "results": [] }),
        ),
        Err(automatic::RunError::Io(_)) => Ok(Response::failure(
            op,
            ErrorCode::Internal,
            "the automatic security updates setting could not be read or recorded",
        )),
    }
}

#[cfg(not(unix))]
fn run_automatic(_request_id: &str) -> Result<Response, ResponseBuildError> {
    Ok(Response::failure(
        crate::security_automatic::RUN_OPERATION,
        ErrorCode::UnsupportedPlatform,
        "automatic security updates require a Linux host",
    ))
}

/// `security.automaticStatus`: read-only.
fn automatic_status() -> Result<Response, ResponseBuildError> {
    use crate::security_automatic as automatic;
    match automatic::load(std::path::Path::new(automatic::CONFIG_PATH)) {
        Ok(stored) => Response::success(
            automatic::STATUS_OPERATION,
            serde_json::json!({
                "configured": stored.is_some(),
                "automatic": stored,
                "timerInstalled": automatic::timer_installed(std::path::Path::new(
                    crate::security_timer::UNIT_DIR
                )),
            }),
        ),
        Err(_) => Ok(Response::failure(
            automatic::STATUS_OPERATION,
            ErrorCode::Internal,
            "the automatic security updates file could not be read",
        )),
    }
}
