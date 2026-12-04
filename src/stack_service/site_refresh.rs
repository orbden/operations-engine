//! Brings existing site process `Caddyfile`s to the current static cache
//! rules. Nothing else rewrites these files after a site is created, so
//! `stack.deploy` runs this once the stack is up.

use super::*;

/// What a refresh did, by domain. `failed` sites keep their earlier config
/// and are tried again by the next deploy.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteConfigRefresh {
    pub updated: Vec<String>,
    pub failed: Vec<String>,
    /// The site directories could not all be listed or read, so there may be
    /// sites that are in neither list.
    pub incomplete: bool,
}

impl SiteConfigRefresh {
    pub fn unreadable() -> Self {
        Self {
            incomplete: true,
            ..Self::default()
        }
    }
}

/// Replaces the legacy block, and only that exact text, in every site's
/// `Caddyfile`: edits around it (environment, error pages) stay, and a block
/// someone changed by hand is left alone. A running pool's site is validated,
/// swapped, restarted and probed, and put back if it does not answer; a
/// stopped pool reads the new file when it starts. The caller holds the stack
/// lock.
pub fn refresh_site_cache_headers(
    ctx: &Context<'_>,
    cancel: &CancellationToken,
) -> SiteConfigRefresh {
    let mut report = SiteConfigRefresh::default();
    let Ok(root) = ManagedRoot::open(ctx.site_services_root) else {
        return SiteConfigRefresh::unreadable();
    };
    let runtimes = match root.dir_names() {
        Ok(names) => names,
        Err(_) => return SiteConfigRefresh::unreadable(),
    };
    for runtime in runtimes {
        let Ok(runtime_id) = RuntimeId::parse(&runtime) else {
            continue;
        };
        let domains = SiteRelativePath::parse(runtime_id.as_str())
            .ok()
            .and_then(|path| root.open_managed_dir(&path).ok())
            .and_then(|pool| pool.dir_names().ok());
        let Some(domains) = domains else {
            report.incomplete = true;
            continue;
        };
        for domain in domains {
            let Ok(domain) = Domain::parse(&domain) else {
                continue;
            };
            match refresh_one(ctx, &root, &runtime_id, &domain, cancel) {
                Ok(true) => report.updated.push(domain.as_str().to_owned()),
                Ok(false) => {}
                Err(_) => report.failed.push(domain.as_str().to_owned()),
            }
        }
    }
    report
}

/// `Ok(false)`: nothing to change.
fn refresh_one(
    ctx: &Context<'_>,
    root: &ManagedRoot,
    runtime_id: &RuntimeId,
    domain: &Domain,
    cancel: &CancellationToken,
) -> Result<bool, Error> {
    let caddy_rel = service_rel(runtime_id, domain, "Caddyfile");
    let Some(prior) = read_optional(root, &caddy_rel)? else {
        return Ok(false);
    };
    let Ok(text) = std::str::from_utf8(&prior) else {
        return Ok(false);
    };
    if !text.contains(LEGACY_STATIC_CACHE) {
        return Ok(false);
    }
    let updated = text.replacen(LEGACY_STATIC_CACHE, STATIC_CACHE, 1);
    let running = !compose(
        ctx,
        Stage::Probe,
        &["ps", "-q", &runtime_service(runtime_id)],
        PROBE_TIMEOUT,
        cancel,
    )?
    .trim()
    .is_empty();
    if !running {
        root.write_atomic(&caddy_rel, updated.as_bytes())
            .map_err(Error::Io)?;
        return Ok(true);
    }
    let port = listen_port(text).ok_or(Error::ConfigMalformed(
        "the site's Caddyfile has no loopback listener",
    ))?;
    let cdir = container_dir(domain);
    let tmp_rel = service_rel(runtime_id, domain, "Caddyfile.tmp");
    root.write_atomic(&tmp_rel, updated.as_bytes())
        .map_err(Error::Io)?;
    if let Err(error) = validate_site_config_with(ctx, "frankenphp", runtime_id, &cdir, cancel) {
        let _ = root.remove_file(&tmp_rel);
        return Err(error);
    }
    root.rename(&tmp_rel, &caddy_rel).map_err(Error::Io)?;
    let outcome = restart_service(ctx, runtime_id, &cdir, cancel)
        .and_then(|()| site_probe(ctx, runtime_id, port, cancel));
    if let Err(error) = outcome {
        root.write_atomic(&caddy_rel, &prior).map_err(Error::Io)?;
        restart_service(ctx, runtime_id, &cdir, cancel)?;
        return Err(error);
    }
    Ok(true)
}

/// The port of the `http://127.0.0.1:<port> {` site block.
fn listen_port(caddyfile: &str) -> Option<u16> {
    caddyfile.lines().find_map(|line| {
        line.strip_prefix("http://127.0.0.1:")?
            .strip_suffix(" {")?
            .parse()
            .ok()
    })
}
