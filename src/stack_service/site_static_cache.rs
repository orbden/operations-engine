//! How long browsers may keep a site's static files: `static-cache.caddy` in
//! its service directory.
//!
//! The site's `Caddyfile` imports that file between the one-hour header and the
//! `immutable` one (see [`STATIC_CACHE`]), so a longer lifetime replaces the
//! hour and never touches hashed build assets. Because the choice lives beside
//! the `Caddyfile`, rewriting the `Caddyfile` keeps it; only an operation that
//! replaces the service directory has to carry the file.

use super::*;

/// The file of the owner's choice. Matches the `import` of [`STATIC_CACHE`];
/// `write_atomic`'s `.tmp` sibling does not.
pub const STATIC_CACHE_FILE: &str = "static-cache.caddy";

/// The closed set of choices. `Default` has no file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaticCacheDuration {
    Default,
    SixHours,
    OneDay,
    OneWeek,
    OneMonth,
}

impl StaticCacheDuration {
    const LONGER: [Self; 4] = [Self::SixHours, Self::OneDay, Self::OneWeek, Self::OneMonth];

    pub fn parse(value: &str) -> Result<Self, RequestError> {
        match value {
            "default" => Ok(Self::Default),
            "6h" => Ok(Self::SixHours),
            "1d" => Ok(Self::OneDay),
            "1w" => Ok(Self::OneWeek),
            "1m" => Ok(Self::OneMonth),
            _ => Err(RequestError::InvalidStaticCacheDuration),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::SixHours => "6h",
            Self::OneDay => "1d",
            Self::OneWeek => "1w",
            Self::OneMonth => "1m",
        }
    }

    const fn max_age_secs(self) -> Option<u32> {
        match self {
            Self::Default => None,
            Self::SixHours => Some(6 * 3600),
            Self::OneDay => Some(86_400),
            Self::OneWeek => Some(7 * 86_400),
            // 30 days.
            Self::OneMonth => Some(30 * 86_400),
        }
    }

    /// The file of a choice; fixed text with no caller value in it.
    pub(crate) fn file_text(self) -> Option<String> {
        self.max_age_secs().map(|secs| {
            format!(
                "# Managed by OrbDen - do not edit manually\n\
header @static Cache-Control \"public, max-age={secs}, must-revalidate\"\n"
            )
        })
    }
}

/// What the server says: one of the choices, or `unknown` when the files are
/// not the engine's, so what browsers are told cannot be derived from them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteStaticCacheState {
    pub duration: String,
}

fn state_of(caddyfile: &[u8], file: Option<&[u8]>) -> &'static str {
    let Ok(caddyfile) = std::str::from_utf8(caddyfile) else {
        return "unknown";
    };
    let imports = caddyfile.contains(STATIC_CACHE);
    if !imports && !caddyfile.contains(PRIOR_STATIC_CACHE) {
        return "unknown";
    }
    match file {
        None => StaticCacheDuration::Default.name(),
        // A file a `Caddyfile` without the import does not read.
        Some(_) if !imports => "unknown",
        Some(bytes) => StaticCacheDuration::LONGER
            .into_iter()
            .find(|choice| choice.file_text().is_some_and(|t| t.as_bytes() == bytes))
            .map_or("unknown", StaticCacheDuration::name),
    }
}

pub struct SetSiteStaticCacheRequest {
    pub runtime_id: RuntimeId,
    pub domain: Domain,
    /// The site process's loopback port, for the readiness probe.
    pub port: u16,
    pub duration: StaticCacheDuration,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

impl SetSiteStaticCacheRequest {
    pub fn parse(
        runtime_id: &str,
        domain: &str,
        port: u16,
        duration: &str,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Self, RequestError> {
        let runtime_id =
            RuntimeId::parse(runtime_id).map_err(|_| RequestError::InvalidRuntimeId)?;
        let domain = Domain::parse(domain).map_err(|_| RequestError::InvalidDomain)?;
        if port == 0 {
            return Err(RequestError::InvalidPort);
        }
        let (request_id, idempotency_key) = parse_ids(request_id, key)?;
        Ok(Self {
            runtime_id,
            domain,
            port,
            duration: StaticCacheDuration::parse(duration)?,
            request_id,
            idempotency_key,
        })
    }
}

/// Writes (or removes, for `default`) a site's `static-cache.caddy`, validates
/// the config inside the pool, restarts the site's child and probes it; any
/// failure puts the previous files back. A `Caddyfile` on the block without
/// the `import` line gets the line; one whose block is not the engine's is
/// refused and left alone. Writing what is already there restarts nothing.
pub fn set_site_static_cache(
    ctx: &Context<'_>,
    req: &SetSiteStaticCacheRequest,
    cancel: &CancellationToken,
) -> Result<SiteServiceResult, Error> {
    run_admitted(
        ctx,
        SET_SITE_STATIC_CACHE_OPERATION,
        req.request_id,
        req.idempotency_key.as_ref(),
        || apply(ctx, req, cancel),
    )
}

fn apply(
    ctx: &Context<'_>,
    req: &SetSiteStaticCacheRequest,
    cancel: &CancellationToken,
) -> Result<SiteServiceResult, Error> {
    let root = ManagedRoot::open(ctx.site_services_root).map_err(Error::Io)?;
    let caddy_rel = service_rel(&req.runtime_id, &req.domain, "Caddyfile");
    let file_rel = service_rel(&req.runtime_id, &req.domain, STATIC_CACHE_FILE);
    let tmp_rel = service_rel(&req.runtime_id, &req.domain, "Caddyfile.tmp");
    let prior_caddy = read_optional(&root, &caddy_rel)?.ok_or(Error::SiteConfigMissing)?;
    let text = std::str::from_utf8(&prior_caddy)
        .map_err(|_| Error::ConfigMalformed("the site's Caddyfile is not UTF-8"))?;
    let caddy = if text.contains(STATIC_CACHE) {
        text.to_owned()
    } else if text.contains(PRIOR_STATIC_CACHE) {
        text.replacen(PRIOR_STATIC_CACHE, STATIC_CACHE, 1)
    } else {
        return Err(Error::ConfigMalformed(
            "the site's Caddyfile does not have the managed static cache rules",
        ));
    };
    let prior = read_optional(&root, &file_rel)?;
    let new = req.duration.file_text();
    let done = || Ok(site_result(&req.runtime_id, &req.domain));
    if caddy == text && prior.as_deref() == new.as_deref().map(str::as_bytes) {
        return done();
    }
    let put = |bytes: Option<&[u8]>| -> io::Result<()> {
        match bytes {
            Some(bytes) => root.write_atomic(&file_rel, bytes),
            None => match root.remove_file(&file_rel) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        }
    };
    // The file goes in first: validation reads it through the import.
    put(new.as_deref().map(str::as_bytes)).map_err(Error::Io)?;
    let cdir = container_dir(&req.domain);
    let staged = root
        .write_atomic(&tmp_rel, caddy.as_bytes())
        .map_err(Error::Io)
        .and_then(|()| validate_site_config(ctx, &req.runtime_id, &cdir, cancel));
    if let Err(error) = staged {
        let _ = root.remove_file(&tmp_rel);
        put(prior.as_deref()).map_err(|_| Error::SiteRecoveryFailed)?;
        return Err(error);
    }
    root.rename(&tmp_rel, &caddy_rel).map_err(Error::Io)?;
    let outcome = restart_service(ctx, &req.runtime_id, &cdir, cancel)
        .and_then(|()| site_probe(ctx, &req.runtime_id, req.port, cancel));
    if outcome.is_err() {
        if put(prior.as_deref()).is_err()
            || root.write_atomic(&caddy_rel, &prior_caddy).is_err()
            || restart_service(ctx, &req.runtime_id, &cdir, cancel).is_err()
        {
            return Err(Error::SiteRecoveryFailed);
        }
        return Err(Error::SiteRolledBack);
    }
    done()
}

pub struct ReadSiteStaticCacheRequest {
    pub runtime_id: RuntimeId,
    pub domain: Domain,
}

impl ReadSiteStaticCacheRequest {
    pub fn parse(runtime_id: &str, domain: &str) -> Result<Self, RequestError> {
        Ok(Self {
            runtime_id: RuntimeId::parse(runtime_id).map_err(|_| RequestError::InvalidRuntimeId)?,
            domain: Domain::parse(domain).map_err(|_| RequestError::InvalidDomain)?,
        })
    }
}

/// Reads a site's choice. A site with no `Caddyfile` is `SiteConfigMissing`.
/// No lock: both files are replaced atomically.
pub fn read_site_static_cache(
    ctx: &Context<'_>,
    req: &ReadSiteStaticCacheRequest,
) -> Result<SiteStaticCacheState, Error> {
    let root = ManagedRoot::open(ctx.site_services_root).map_err(Error::Io)?;
    let caddyfile = read_optional(
        &root,
        &service_rel(&req.runtime_id, &req.domain, "Caddyfile"),
    )?
    .ok_or(Error::SiteConfigMissing)?;
    let file = read_optional(
        &root,
        &service_rel(&req.runtime_id, &req.domain, STATIC_CACHE_FILE),
    )?;
    Ok(SiteStaticCacheState {
        duration: state_of(&caddyfile, file.as_deref()).to_owned(),
    })
}
