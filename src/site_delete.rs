//! A confirmed managed-site deletion can be resumed on the server by request ID.
//! The pending record contains validated targets and fingerprints, never secrets.

use serde::{Deserialize, Serialize};

use crate::{
    error::ErrorCode,
    filesystem::ManagedRoot,
    ingress::ConfigHash,
    mutation::preflight,
    site::{Domain, RuntimeId, SiteRelativePath},
    site_migrate_runtime::StepError,
    site_root::{RemovalTarget, RemoveRequest},
    transaction::{
        IdempotencyKey, RequestId,
        audit::{self, AuditRecord},
        lock,
        state::{self, TransactionState, TransactionStatus},
    },
};

pub const OPERATION: &str = "site.delete";
pub const RESUME_OPERATION: &str = "site.resumeDelete";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Plan {
    pub domain: String,
    pub runtime_id: String,
    pub route_hash: ConfigHash,
    pub maintenance_hash: Option<ConfigHash>,
    pub runtime_hash: ConfigHash,
    pub files: Option<Files>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Files {
    pub relative_root: Option<String>,
    pub site_id: Option<String>,
    #[serde(default)]
    pub data_dir: bool,
}

impl Plan {
    pub fn validate(&self, id: RequestId) -> Result<(Domain, RuntimeId), StepError> {
        let domain = Domain::parse(&self.domain).map_err(|_| invalid())?;
        let runtime = RuntimeId::parse(&self.runtime_id).map_err(|_| invalid())?;
        if domain.as_str() == "sites" {
            return Err(invalid());
        }
        for hash in [
            Some(&self.route_hash),
            self.maintenance_hash.as_ref(),
            Some(&self.runtime_hash),
        ]
        .into_iter()
        .flatten()
        {
            if ConfigHash::parse(hash.as_str()).ok().as_ref() != Some(hash) {
                return Err(invalid());
            }
        }
        self.file_request(id)?;
        Ok((domain, runtime))
    }

    pub(crate) fn file_request(&self, id: RequestId) -> Result<Option<RemoveRequest>, StepError> {
        self.files
            .as_ref()
            .map(|files| {
                if files.relative_root.is_some() && files.site_id.is_some() {
                    return Err(invalid());
                }
                let mut request = RemoveRequest::parse(
                    &self.domain,
                    files.relative_root.as_deref(),
                    files.site_id.as_deref(),
                    true,
                    &id.to_string(),
                    None,
                )
                .map_err(|_| invalid())?;
                request.data_dir = files.data_dir;
                Ok(request)
            })
            .transpose()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Witness {
    pub route_enabled: bool,
    pub file_targets: Vec<RemovalTarget>,
    pub service: Option<RemovalTarget>,
    pub identity_hash: Option<ConfigHash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    Route,
    Runtime,
    Service,
    Files,
    Finalize,
    Complete,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pending {
    request_id: RequestId,
    plan: Plan,
    witness: Witness,
    phase: Phase,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteResult {
    pub domain: String,
    pub runtime_id: String,
    pub files_requested: bool,
    pub replayed: bool,
    pub plan_hash: ConfigHash,
}

fn plan_hash(plan: &Plan) -> Result<ConfigHash, StepError> {
    let bytes = serde_json::to_vec(plan).map_err(|_| internal())?;
    Ok(ConfigHash::of(&bytes))
}

pub trait Backend {
    fn prepare(&self, plan: &Plan, id: RequestId) -> Result<Witness, StepError>;
    fn apply(
        &self,
        plan: &Plan,
        witness: &Witness,
        phase: Phase,
        id: RequestId,
    ) -> Result<(), StepError>;
}

fn rel(path: &str) -> SiteRelativePath {
    SiteRelativePath::parse(path).expect("fixed path or validated identifier")
}

fn scope_path(domain: &Domain) -> SiteRelativePath {
    rel(&format!("site-delete/{domain}"))
}

fn pending_path() -> SiteRelativePath {
    rel("pending.json")
}

fn record_path(id: RequestId) -> SiteRelativePath {
    rel(&format!("transactions/{id}.json"))
}

fn invalid() -> StepError {
    StepError::new(ErrorCode::InvalidInput, "invalid site deletion plan")
}

fn internal() -> StepError {
    StepError::new(ErrorCode::Internal, "site deletion journal is unavailable")
}

fn conflict() -> StepError {
    StepError::new(
        ErrorCode::Conflict,
        "a site deletion is running or awaits explicit recovery",
    )
}

fn load_pending(scope: &ManagedRoot) -> Result<Option<Pending>, StepError> {
    match scope.open_regular_read(&pending_path()) {
        Ok(file) => {
            let bytes = crate::util::read_bounded(file, 32 * 1024)
                .map_err(|_| internal())?
                .ok_or_else(internal)?;
            serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| internal())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(internal()),
    }
}

pub(crate) fn available(scope: &ManagedRoot, record: &TransactionState) -> bool {
    record.operation == OPERATION
        && record.status == TransactionStatus::InProgress
        && load_pending(scope)
            .is_ok_and(|pending| pending.is_some_and(|j| j.request_id == record.request_id))
}

fn save(scope: &ManagedRoot, pending: &Pending) -> Result<(), StepError> {
    let bytes = serde_json::to_vec(pending).map_err(|_| internal())?;
    scope
        .write_atomic_private(&pending_path(), &bytes)
        .map_err(|_| internal())
}

fn load_record(scope: &ManagedRoot, id: RequestId) -> Result<TransactionState, StepError> {
    let record = state::load(scope, &record_path(id)).map_err(|error| {
        if error == state::StateError::NotFound {
            StepError::new(ErrorCode::NotFound, "site deletion record was not found")
        } else {
            internal()
        }
    })?;
    if record.request_id != id || record.operation != OPERATION {
        return Err(invalid());
    }
    Ok(record)
}

fn replay(record: TransactionState) -> Result<DeleteResult, StepError> {
    let Some(outcome) = record.outcome else {
        return Err(conflict());
    };
    if outcome.ok {
        let mut result: DeleteResult =
            serde_json::from_value(outcome.result.ok_or_else(internal)?).map_err(|_| internal())?;
        result.replayed = true;
        return Ok(result);
    }
    Err(StepError::new(
        outcome.error_code.unwrap_or(ErrorCode::Internal),
        outcome
            .error_message
            .unwrap_or_else(|| "site deletion failed".into()),
    ))
}

pub fn execute(
    engine_state: &ManagedRoot,
    backend: &impl Backend,
    plan: Plan,
    request_id: RequestId,
    key: &IdempotencyKey,
) -> Result<DeleteResult, StepError> {
    let (domain, _) = plan.validate(request_id)?;
    let path = scope_path(&domain);
    engine_state.create_dir_all(&path).map_err(|_| internal())?;
    let scope = engine_state
        .open_managed_dir(&path)
        .map_err(|_| internal())?;
    for path in ["locks", "transactions", "audit"] {
        scope.create_dir_all(&rel(path)).map_err(|_| internal())?;
    }
    let admitted = preflight::run(&scope, request_id, Some(key), OPERATION).map_err(|error| {
        if matches!(error, preflight::Error::Lock(_)) {
            conflict()
        } else {
            internal()
        }
    })?;
    let preflight::Admitted {
        lock: _lock,
        mut state,
    } = match admitted {
        preflight::Outcome::Proceed(value) => value,
        preflight::Outcome::Replay(id) => {
            let result = replay(load_record(&scope, id)?)?;
            if result.plan_hash != plan_hash(&plan)? {
                return Err(conflict());
            }
            return Ok(result);
        }
    };
    let pending = (|| {
        if let Some(previous) = load_pending(&scope)? {
            // A crash after commit can leave an inert marker.
            if load_record(&scope, previous.request_id)?.status == TransactionStatus::InProgress {
                return Err(conflict());
            }
        }
        let witness = backend.prepare(&plan, request_id)?;
        let pending = Pending {
            request_id,
            plan,
            witness,
            phase: Phase::Route,
        };
        save(&scope, &pending)?;
        Ok::<_, StepError>(pending)
    })();
    let pending = match pending {
        Ok(pending) => pending,
        Err(error) => {
            state
                .mark_failed(error.code, &error.message)
                .map_err(|_| internal())?;
            state::save(&scope, &record_path(request_id), &state).map_err(|_| internal())?;
            log_result(&scope, request_id, Some(error.code));
            return Err(error);
        }
    };
    complete(&scope, backend, state, pending)
}

pub fn resume(
    engine_state: &ManagedRoot,
    backend: &impl Backend,
    domain: &str,
    request_id: RequestId,
) -> Result<DeleteResult, StepError> {
    let domain = Domain::parse(domain).map_err(|_| invalid())?;
    let scope = engine_state
        .open_managed_dir(&scope_path(&domain))
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                StepError::new(ErrorCode::NotFound, "site deletion record was not found")
            } else {
                internal()
            }
        })?;
    let _lock =
        lock::acquire(&scope, &preflight::lock_path(), request_id).map_err(|_| conflict())?;
    let state = load_record(&scope, request_id)?;
    if state.status != TransactionStatus::InProgress {
        return replay(state);
    }
    let pending = load_pending(&scope)?.ok_or_else(conflict)?;
    if pending.request_id != request_id || pending.plan.domain != domain.as_str() {
        return Err(conflict());
    }
    complete(&scope, backend, state, pending)
}

fn complete(
    scope: &ManagedRoot,
    backend: &impl Backend,
    mut state: TransactionState,
    mut pending: Pending,
) -> Result<DeleteResult, StepError> {
    pending.plan.validate(pending.request_id)?;
    while pending.phase != Phase::Complete {
        let phase = pending.phase;
        if let Err(error) =
            backend.apply(&pending.plan, &pending.witness, phase, pending.request_id)
        {
            log_result(scope, pending.request_id, Some(error.code));
            return Err(StepError::new(ErrorCode::RollbackIncomplete, error.message));
        }
        // The helper may be replayed if this write is interrupted. Every phase
        // checks its witnesses before touching live resources.
        pending.phase = match phase {
            Phase::Route => Phase::Runtime,
            Phase::Runtime => Phase::Service,
            Phase::Service => Phase::Files,
            Phase::Files => Phase::Finalize,
            Phase::Finalize | Phase::Complete => Phase::Complete,
        };
        save(scope, &pending)?;
        if phase == Phase::Route {
            crate::failpoint::hit("site-delete-after-route");
        }
    }
    let plan_hash = plan_hash(&pending.plan)?;
    let result = DeleteResult {
        domain: pending.plan.domain,
        runtime_id: pending.plan.runtime_id,
        files_requested: pending.plan.files.is_some(),
        replayed: false,
        plan_hash,
    };
    state
        .mark_committed(serde_json::to_value(&result).map_err(|_| internal())?)
        .map_err(|_| internal())?;
    state::save(scope, &record_path(pending.request_id), &state).map_err(|_| internal())?;
    log_result(scope, pending.request_id, None);
    let _ = scope.remove_file(&pending_path());
    Ok(result)
}

fn log_result(scope: &ManagedRoot, id: RequestId, code: Option<ErrorCode>) {
    let _ = audit::append(
        scope,
        &rel("audit/events.jsonl"),
        &AuditRecord::result(id, code.is_none(), code),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    struct BackendFixture {
        stop_at: Cell<Option<Phase>>,
        completed: RefCell<Vec<Phase>>,
    }

    impl Backend for BackendFixture {
        fn prepare(&self, _: &Plan, _: RequestId) -> Result<Witness, StepError> {
            Ok(Witness {
                route_enabled: true,
                file_targets: vec![],
                service: None,
                identity_hash: None,
            })
        }

        fn apply(
            &self,
            _: &Plan,
            _: &Witness,
            phase: Phase,
            _: RequestId,
        ) -> Result<(), StepError> {
            if self.stop_at.get() == Some(phase) {
                return Err(StepError::new(
                    ErrorCode::SubprocessFailed,
                    "phase did not complete",
                ));
            }
            self.completed.borrow_mut().push(phase);
            Ok(())
        }
    }

    fn plan() -> Plan {
        Plan {
            domain: "shop.test".into(),
            runtime_id: "fp1-php83".into(),
            route_hash: ConfigHash::of(b"route"),
            maintenance_hash: None,
            runtime_hash: ConfigHash::of(b"runtime"),
            files: Some(Files {
                relative_root: None,
                site_id: None,
                data_dir: false,
            }),
        }
    }

    #[test]
    fn a_fresh_reader_can_resume_after_the_route_has_gone() {
        let dir = tempfile::tempdir().unwrap();
        let root = crate::site::TrustedRoot::parse(dir.path()).unwrap();
        let first = ManagedRoot::open(&root).unwrap();
        let id = RequestId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap();
        let another = RequestId::parse("123e4567-e89b-12d3-a456-426614174001").unwrap();
        let key = IdempotencyKey::parse("original").unwrap();
        let backend = BackendFixture::default();
        backend.stop_at.set(Some(Phase::Runtime));
        assert_eq!(
            execute(&first, &backend, plan(), id, &key)
                .unwrap_err()
                .code,
            ErrorCode::RollbackIncomplete
        );
        assert_eq!(*backend.completed.borrow(), [Phase::Route]);
        let interrupted = crate::operation_status::incomplete(&first, dir.path(), None).unwrap();
        assert_eq!(interrupted.interrupted.len(), 1);
        assert_eq!(
            interrupted.interrupted[0].recovered_by,
            Some(RESUME_OPERATION)
        );

        let second = ManagedRoot::open(&root).unwrap();
        let resumed = BackendFixture::default();
        let scope = second
            .open_managed_dir(&scope_path(&Domain::parse("shop.test").unwrap()))
            .unwrap();
        let held = lock::acquire(&scope, &preflight::lock_path(), id).unwrap();
        assert_eq!(
            resume(&second, &resumed, "shop.test", id).unwrap_err().code,
            ErrorCode::Conflict
        );
        drop(held);
        assert_eq!(
            resume(&second, &resumed, "shop.test", another)
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
        assert_eq!(
            execute(
                &second,
                &resumed,
                plan(),
                another,
                &IdempotencyKey::parse("different").unwrap()
            )
            .unwrap_err()
            .code,
            ErrorCode::Conflict
        );

        let result = resume(&second, &resumed, "shop.test", id).unwrap();
        assert!(result.files_requested);
        assert!(!result.replayed);
        assert_eq!(
            *resumed.completed.borrow(),
            [
                Phase::Runtime,
                Phase::Service,
                Phase::Files,
                Phase::Finalize
            ]
        );
        assert!(resume(&second, &resumed, "shop.test", id).unwrap().replayed);
        let mut changed = plan();
        changed.files = None;
        assert_eq!(
            execute(&second, &resumed, changed, another, &key)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        assert!(
            crate::operation_status::incomplete(&second, dir.path(), None)
                .unwrap()
                .interrupted
                .is_empty()
        );
    }

    #[test]
    fn the_plan_rejects_unmanaged_targets_and_arbitrary_hash_values() {
        let id = RequestId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap();
        for (domain, relative_root, site_id, hash) in [
            ("../shop.test", None, None, ConfigHash::of(b"route")),
            ("shop.test", Some("../data"), None, ConfigHash::of(b"route")),
            (
                "shop.test",
                Some("public"),
                Some("123e4567-e89b-12d3-a456-426614174000"),
                ConfigHash::of(b"route"),
            ),
            (
                "shop.test",
                None,
                None,
                serde_json::from_str("\"unexpected\"").unwrap(),
            ),
        ] {
            let mut request = plan();
            request.domain = domain.into();
            request.route_hash = hash;
            request.files = Some(Files {
                relative_root: relative_root.map(str::to_owned),
                site_id: site_id.map(str::to_owned),
                data_dir: false,
            });
            assert!(request.validate(id).is_err());
        }
        assert!(plan().validate(id).is_ok());
    }
}
