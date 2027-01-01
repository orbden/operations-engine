//! Host implementation of the guarded phases of site deletion.

use std::{io, path::Path};

use crate::{
    error::ErrorCode,
    filesystem::ManagedRoot,
    ingress::{
        self, ConfigHash,
        transition::{self, Rename, read_optional, rollback_sibling},
    },
    process::CancellationToken,
    runtime_config,
    site::{Domain, RuntimeId, SiteId, SiteRelativePath, TrustedRoot},
    site_delete::{Backend, Phase, Plan, Witness},
    site_identity,
    site_migrate_runtime::{StepError, host::HostBackend},
    site_root::{self, RemovalTarget},
    stack_deploy, stack_service,
    transaction::RequestId,
};

fn rel(path: &str) -> SiteRelativePath {
    SiteRelativePath::parse(path).expect("fixed path or validated identifier")
}

fn unavailable() -> StepError {
    StepError::new(
        ErrorCode::Internal,
        "could not read or modify the managed site",
    )
}

fn changed() -> StepError {
    StepError::new(
        ErrorCode::Conflict,
        "the site's configuration or resources changed; inspect the site before resuming deletion",
    )
}

fn open(root: &TrustedRoot) -> Result<ManagedRoot, StepError> {
    ManagedRoot::open(root).map_err(|_| unavailable())
}

fn fingerprint(
    root: &ManagedRoot,
    path: &SiteRelativePath,
) -> Result<Option<RemovalTarget>, StepError> {
    match root.symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(RemovalTarget::new(
            path.as_path().to_path_buf(),
            metadata,
        ))),
        Ok(_) => Err(changed()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(unavailable()),
    }
}

fn digest(root: &ManagedRoot, path: &SiteRelativePath) -> Result<Option<ConfigHash>, StepError> {
    read_optional(root, path)
        .map(|bytes| bytes.map(|value| ConfigHash::of(&value)))
        .map_err(|_| unavailable())
}

fn service_dir(domain: &Domain, runtime: &RuntimeId) -> SiteRelativePath {
    rel(&format!("{runtime}/{domain}"))
}

fn identity_path(domain: &Domain, runtime: &RuntimeId) -> SiteRelativePath {
    rel(&format!("{runtime}/{domain}.identity"))
}

fn release_site(
    backend: &HostBackend<'_>,
    runtime_root: &ManagedRoot,
    domain: &Domain,
    runtime: &RuntimeId,
    expected: Option<&ConfigHash>,
    id: RequestId,
) -> Result<(), StepError> {
    let path = identity_path(domain, runtime);
    if let Some(actual) = digest(runtime_root, &path)? {
        if expected != Some(&actual) {
            return Err(changed());
        }
        let record = site_identity::read_record(runtime_root, runtime, domain)
            .map_err(|_| unavailable())?
            .ok_or_else(changed)?;
        let root = Path::new(&record.settings.root);
        let release_id = backend
            .config
            .content_roots
            .iter()
            .find_map(|parent| {
                let parent = parent.as_path();
                if root.starts_with(parent.join(domain.as_str())) {
                    return Some(Ok(None));
                }
                let release = root.strip_prefix(parent.join("sites")).ok()?;
                let component = release.components().next()?.as_os_str().to_str()?;
                Some(SiteId::parse(component).map(|site_id| Some(site_id.to_string())))
            })
            .ok_or_else(changed)?
            .map_err(|_| changed())?;
        // Transfer retained content before releasing the account so its UID
        // cannot be reused while it still owns these files.
        let root_request = site_root::ReleaseRequest::parse(
            domain.as_str(),
            release_id.as_deref(),
            &uuid::Uuid::new_v4().to_string(),
            None,
        )
        .map_err(|_| changed())?;
        match site_root::release_root(
            backend.engine_state,
            &backend.config.content_roots,
            Path::new(crate::site_list::SITES_DIR),
            0,
            &root_request,
        ) {
            Ok(_) | Err(site_root::Error::PostCommit(_)) => {}
            Err(error) => return Err(root_error(error)),
        }
        let release = site_identity::ReleaseRequest::parse(
            runtime.as_str(),
            domain.as_str(),
            true,
            &id.to_string(),
            None,
        )
        .map_err(|_| changed())?;
        site_identity::release_locked(
            &backend.identity_context(),
            &release,
            &CancellationToken::default(),
        )
        .map_err(|_| {
            StepError::new(
                ErrorCode::Internal,
                "could not release the deleted site's identity",
            )
        })?;
    }
    let stop = stack_service::StopRequest::parse(runtime.as_str(), &id.to_string(), None)
        .map_err(|_| changed())?;
    stack_service::stop_idle_runtime_locked(backend.stack, &stop, &CancellationToken::default())
        .map_err(|_| {
            StepError::new(
                ErrorCode::SubprocessFailed,
                "could not stop the idle runtime",
            )
        })?;
    Ok(())
}

fn remove_config(
    backend: &HostBackend<'_>,
    root: &ManagedRoot,
    targets: &[(SiteRelativePath, Option<&ConfigHash>)],
    reload: Option<&str>,
    id: RequestId,
) -> Result<(), StepError> {
    let mut renames = Vec::new();
    let mut cleanup = Vec::new();
    for (path, expected) in targets {
        let aside = rollback_sibling(path, &id.to_string());
        match (digest(root, path)?.as_ref(), digest(root, &aside)?.as_ref()) {
            (None, None) => {}
            (Some(current), None) if Some(current) == *expected => {
                renames.push(Rename {
                    from: path.clone(),
                    to: aside.clone(),
                });
                cleanup.push(aside);
            }
            (None, Some(staged)) if Some(staged) == *expected => cleanup.push(aside),
            _ => return Err(changed()),
        }
    }
    // Even when neither the target nor its staged file remains, confirm the
    // running service has loaded the deletion before recording this phase.
    transition::transition(root, &renames, reload, &cleanup, backend.compose).map_err(|_| {
        StepError::new(
            ErrorCode::SubprocessFailed,
            "could not apply the site configuration removal",
        )
    })
}

impl Backend for HostBackend<'_> {
    fn prepare(&self, plan: &Plan, id: RequestId) -> Result<Witness, StepError> {
        let (domain, runtime) = plan.validate(id)?;
        let ingress = open(&self.config.ingress_root)?;
        let live = digest(&ingress, &ingress::route_path(&domain))?;
        let disabled = digest(&ingress, &ingress::disabled_route_path(&domain))?;
        let route_enabled = match (live, disabled) {
            (Some(hash), None) if hash == plan.route_hash => true,
            (None, Some(hash)) if hash == plan.route_hash => false,
            _ => return Err(changed()),
        };
        let runtime_root = open(&self.config.runtime_root)?;
        if digest(&ingress, &ingress::backup_route_path(&domain))? != plan.maintenance_hash
            || digest(
                &runtime_root,
                &runtime_config::route_path(&runtime, &domain),
            )?
            .as_ref()
                != Some(&plan.runtime_hash)
        {
            return Err(changed());
        }
        let services = open(&self.config.site_services_root)?;
        let service = fingerprint(&services, &service_dir(&domain, &runtime))?;
        let file_targets = if let Some(request) = plan.file_request(id)? {
            site_root::removal_targets(
                &self.config.content_roots,
                Path::new(crate::site_list::SITES_DIR),
                &request,
            )
            .map_err(root_error)?
        } else {
            Vec::new()
        };
        Ok(Witness {
            route_enabled,
            file_targets,
            service,
            identity_hash: digest(&runtime_root, &identity_path(&domain, &runtime))?,
        })
    }

    fn apply(
        &self,
        plan: &Plan,
        witness: &Witness,
        phase: Phase,
        id: RequestId,
    ) -> Result<(), StepError> {
        let (domain, runtime) = plan.validate(id)?;
        let stack = stack_deploy::open_scope(self.engine_state).map_err(|_| unavailable())?;
        let _stack_lock = stack_deploy::acquire_stack_lock(&stack, id).map_err(|_| {
            StepError::new(ErrorCode::Conflict, "another stack operation is running")
        })?;
        let ingress = open(&self.config.ingress_root)?;
        let live = ingress::route_path(&domain);
        let disabled = ingress::disabled_route_path(&domain);
        let maintenance = ingress::backup_route_path(&domain);
        let runtime_root = open(&self.config.runtime_root)?;
        let exec = runtime_config::route_path(&runtime, &domain);
        if matches!(phase, Phase::Route | Phase::Runtime) {
            let services = open(&self.config.site_services_root)?;
            if fingerprint(&services, &service_dir(&domain, &runtime))? != witness.service
                || digest(&runtime_root, &identity_path(&domain, &runtime))?
                    != witness.identity_hash
            {
                return Err(changed());
            }
        }
        if phase != Phase::Route {
            for path in [&live, &disabled, &maintenance] {
                if read_optional(&ingress, path)
                    .map_err(|_| unavailable())?
                    .is_some()
                {
                    return Err(changed());
                }
            }
        }
        if matches!(phase, Phase::Service | Phase::Files | Phase::Finalize)
            && digest(&runtime_root, &exec)?.is_some()
        {
            return Err(changed());
        }

        match phase {
            Phase::Route => {
                if digest(&runtime_root, &exec)?.as_ref() != Some(&plan.runtime_hash) {
                    return Err(changed());
                }
                remove_config(
                    self,
                    &ingress,
                    &[
                        (live, witness.route_enabled.then_some(&plan.route_hash)),
                        (
                            disabled,
                            (!witness.route_enabled).then_some(&plan.route_hash),
                        ),
                        (maintenance, plan.maintenance_hash.as_ref()),
                    ],
                    witness.route_enabled.then_some(ingress::INGRESS_SERVICE),
                    id,
                )
            }
            Phase::Runtime => {
                let service = format!("runtime-{runtime}");
                remove_config(
                    self,
                    &runtime_root,
                    &[(exec, Some(&plan.runtime_hash))],
                    Some(&service),
                    id,
                )
            }
            Phase::Service => {
                let services = open(&self.config.site_services_root)?;
                if let Some(service) = fingerprint(&services, &service_dir(&domain, &runtime))? {
                    if witness.service.as_ref() != Some(&service) {
                        return Err(changed());
                    }
                    let request = stack_service::RemoveSiteServiceRequest::parse(
                        runtime.as_str(),
                        domain.as_str(),
                        &id.to_string(),
                        None,
                    )
                    .map_err(|_| changed())?;
                    stack_service::remove_site_service_locked(
                        self.stack,
                        &request,
                        &CancellationToken::default(),
                    )
                    .map_err(|_| {
                        StepError::new(
                            ErrorCode::SubprocessFailed,
                            "could not stop and remove the site service",
                        )
                    })?;
                }
                Ok(())
            }
            Phase::Files => {
                let services = open(&self.config.site_services_root)?;
                if fingerprint(&services, &service_dir(&domain, &runtime))?.is_some() {
                    return Err(changed());
                }
                if let Some(mut request) = plan.file_request(id)? {
                    request.expected_targets = Some(witness.file_targets.clone());
                    // This step has its own resource lock. A new child ID
                    // lets it re-check the same targets after an interruption.
                    request.request_id =
                        RequestId::parse(&uuid::Uuid::new_v4().to_string()).unwrap();
                    match site_root::remove_root(
                        self.engine_state,
                        &self.config.content_roots,
                        Path::new(crate::site_list::SITES_DIR),
                        0,
                        &request,
                    ) {
                        Ok(_) | Err(site_root::Error::PostCommit(_)) => {}
                        Err(error) => return Err(root_error(error)),
                    }
                }
                Ok(())
            }
            Phase::Finalize => {
                let services = open(&self.config.site_services_root)?;
                if fingerprint(&services, &service_dir(&domain, &runtime))?.is_some() {
                    return Err(changed());
                }
                release_site(
                    self,
                    &runtime_root,
                    &domain,
                    &runtime,
                    witness.identity_hash.as_ref(),
                    id,
                )
            }
            Phase::Complete => Ok(()),
        }
    }
}

fn root_error(error: site_root::Error) -> StepError {
    let (code, message) = error.protocol();
    StepError::new(code, message)
}
