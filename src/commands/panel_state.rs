//! `panelState.get`, `panelState.put` and `panelState.retire` command handlers.

use crate::{
    cli::PanelStateCommand,
    protocol::{Response, ResponseBuildError},
};

pub fn run(command: PanelStateCommand) -> Result<Response, ResponseBuildError> {
    #[cfg(unix)]
    {
        unix::run(command)
    }
    #[cfg(not(unix))]
    {
        Ok(Response::failure(
            command.operation(),
            crate::error::ErrorCode::UnsupportedPlatform,
            "panel state requires a Unix host",
        ))
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::{
        cli::PanelStateCommand,
        commands::read_root_owned_content_file_bounded,
        config::EngineConfig,
        error::ErrorCode,
        filesystem::ManagedRoot,
        panel_state::{
            self, GET_OPERATION, MAX_DOCUMENT_BYTES, PUT_OPERATION, PanelStateError, PutRequest,
            Query, RETIRE_OPERATION,
            history::{self, AppendRequest, ListRequest},
        },
        site::SiteId,
        transaction::{IdempotencyKey, RequestId},
    };

    pub fn run(command: PanelStateCommand) -> Result<Response, ResponseBuildError> {
        match command {
            PanelStateCommand::Get {
                scope,
                site_id,
                user,
            } => get(&scope, site_id.as_deref(), user.as_deref()),
            PanelStateCommand::HistoryList {
                user,
                kind,
                key,
                limit,
            } => history_list(&user, &kind, key.as_deref(), limit),
            PanelStateCommand::HistoryAppend {
                request_file,
                request_id,
                idempotency_key,
            } => history_append(&request_file, &request_id, idempotency_key.as_deref()),
            PanelStateCommand::Put {
                request_file,
                request_id,
                idempotency_key,
            } => put(&request_file, &request_id, idempotency_key.as_deref()),
            PanelStateCommand::Retire {
                site_id,
                request_id,
                idempotency_key,
            } => retire(&site_id, &request_id, idempotency_key.as_deref()),
        }
    }

    fn invalid(operation: &'static str, message: &str) -> Result<Response, ResponseBuildError> {
        Ok(Response::failure(
            operation,
            ErrorCode::InvalidInput,
            message,
        ))
    }

    fn state_root(operation: &'static str) -> Result<ManagedRoot, Response> {
        let fail = |message: &str| Response::failure(operation, ErrorCode::Internal, message);
        let config = EngineConfig::load_root_owned(std::path::Path::new(
            "/etc/operations-engine/config.json",
        ))
        .map_err(|_| fail(crate::commands::CONFIG_UNAVAILABLE_MESSAGE))?;
        ManagedRoot::open(&config.state_root).map_err(|_| fail("engine state root is unavailable"))
    }

    fn failure(operation: &'static str, error: PanelStateError) -> Response {
        let (code, message) = match error {
            PanelStateError::Busy => (ErrorCode::Conflict, "the panel state is busy; retry"),
            PanelStateError::Io => (ErrorCode::Internal, "the panel state is unavailable"),
            PanelStateError::Corrupt => (
                ErrorCode::Internal,
                "a panel state document cannot be read; its state is unknown",
            ),
            PanelStateError::Conflict { current_revision } => {
                // The revision is not a secret and lets the client re-read.
                return Response::failure(
                    operation,
                    ErrorCode::Conflict,
                    &format!(
                        "the document changed since it was read (current revision {current_revision})"
                    ),
                );
            }
            PanelStateError::TooMany => (ErrorCode::InvalidInput, "too many site documents"),
            PanelStateError::TooLarge => (ErrorCode::InvalidInput, "the document is too large"),
        };
        Response::failure(operation, code, message)
    }

    /// The request id and optional idempotency key, validated.
    fn identity(
        operation: &'static str,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<RequestId, Result<Response, ResponseBuildError>> {
        let id = RequestId::parse(request_id)
            .map_err(|_| invalid(operation, "request-id is not a canonical UUID"))?;
        if let Some(key) = key {
            IdempotencyKey::parse(key)
                .map_err(|_| invalid(operation, "idempotency-key is invalid"))?;
        }
        Ok(id)
    }

    fn get(
        scope: &str,
        site_id: Option<&str>,
        user: Option<&str>,
    ) -> Result<Response, ResponseBuildError> {
        let query = match Query::parse(scope, site_id, user) {
            Ok(query) => query,
            Err(rejected) => return invalid(GET_OPERATION, rejected.message()),
        };
        let state = match state_root(GET_OPERATION) {
            Ok(state) => state,
            Err(response) => return Ok(response),
        };
        match panel_state::get(&state, &query, crate::clock::unix_now_secs()) {
            Ok(outcome) => Response::success(GET_OPERATION, outcome),
            Err(error) => Ok(failure(GET_OPERATION, error)),
        }
    }

    fn put(
        path: &std::path::Path,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Response, ResponseBuildError> {
        let request_id = match identity(PUT_OPERATION, request_id, key) {
            Ok(id) => id,
            Err(response) => return response,
        };
        let json = match read_root_owned_content_file_bounded(path, MAX_DOCUMENT_BYTES) {
            Ok(json) => json,
            Err(_) => {
                return invalid(
                    PUT_OPERATION,
                    "request-file must be a root-owned regular file within the size limit",
                );
            }
        };
        let request = match PutRequest::parse(&json) {
            Ok(request) => request,
            Err(rejected) => return invalid(PUT_OPERATION, rejected.message()),
        };
        let state = match state_root(PUT_OPERATION) {
            Ok(state) => state,
            Err(response) => return Ok(response),
        };
        match panel_state::put(&state, &request, &request_id, crate::clock::unix_now_secs()) {
            Ok(outcome) => Response::success(PUT_OPERATION, outcome),
            Err(error) => Ok(failure(PUT_OPERATION, error)),
        }
    }

    fn retire(
        site_id: &str,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Response, ResponseBuildError> {
        let request_id = match identity(RETIRE_OPERATION, request_id, key) {
            Ok(id) => id,
            Err(response) => return response,
        };
        let Ok(site) = SiteId::parse(site_id) else {
            return invalid(RETIRE_OPERATION, "site-id is invalid");
        };
        let state = match state_root(RETIRE_OPERATION) {
            Ok(state) => state,
            Err(response) => return Ok(response),
        };
        match panel_state::retire(&state, &site, &request_id, crate::clock::unix_now_secs()) {
            Ok(outcome) => Response::success(RETIRE_OPERATION, outcome),
            Err(error) => Ok(failure(RETIRE_OPERATION, error)),
        }
    }

    fn history_list(
        user: &str,
        kind: &str,
        key: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Response, ResponseBuildError> {
        let request = match ListRequest::parse(user, kind, key, limit) {
            Ok(request) => request,
            Err(rejected) => return invalid(history::LIST_OPERATION, rejected.message()),
        };
        let state = match state_root(history::LIST_OPERATION) {
            Ok(state) => state,
            Err(response) => return Ok(response),
        };
        match history::list(&state, &request) {
            Ok(outcome) => Response::success(history::LIST_OPERATION, outcome),
            Err(error) => Ok(failure(history::LIST_OPERATION, error)),
        }
    }

    fn history_append(
        path: &std::path::Path,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Response, ResponseBuildError> {
        if let Err(response) = identity(history::APPEND_OPERATION, request_id, key) {
            return response;
        }
        let json = match read_root_owned_content_file_bounded(path, history::MAX_FILE_BYTES) {
            Ok(json) => json,
            Err(_) => {
                return invalid(
                    history::APPEND_OPERATION,
                    "request-file must be a root-owned regular file within the size limit",
                );
            }
        };
        let request = match AppendRequest::parse(&json) {
            Ok(request) => request,
            Err(rejected) => return invalid(history::APPEND_OPERATION, rejected.message()),
        };
        let state = match state_root(history::APPEND_OPERATION) {
            Ok(state) => state,
            Err(response) => return Ok(response),
        };
        match history::append(&state, &request) {
            Ok(outcome) => Response::success(history::APPEND_OPERATION, outcome),
            Err(error) => Ok(failure(history::APPEND_OPERATION, error)),
        }
    }
}
