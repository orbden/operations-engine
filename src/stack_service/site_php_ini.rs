//! A site's own PHP settings: `site-php.ini` in its service directory.
//!
//! FrankenPHP does not read a `.user.ini` in the document root. It reads every
//! `*.ini` of `PHP_INI_SCAN_DIR` (see `site_run_script`): the pool's `conf.d`
//! first, then the site's service directory, each directory in alphabetical
//! order. In the service directory that is `app-php.ini` (an application's
//! profile), then `open-basedir.ini`, then `site-php.ini`. The owner's
//! settings therefore come last and win over an application profile, and
//! nothing here can touch `open_basedir`: only the names of
//! [`PHP_SETTINGS`] are accepted, each with its own value grammar.

use std::collections::BTreeMap;

use super::site_ops::set_site_ini_file;
use super::*;

/// The file of the owner's PHP settings. Sorts after [`APP_INI_FILE`] and
/// `open-basedir.ini`, so it is read last and wins.
pub const SITE_INI_FILE: &str = "site-php.ini";

const HEADER: &str = "; Managed by OrbDen - do not edit manually\n";

/// How a value of one setting is written.
#[derive(Clone, Copy)]
enum Grammar {
    /// `64M`: digits (no leading zero, at most six) and an optional `K`, `M`
    /// or `G`. `allow_zero` admits a plain `0`, `allow_unlimited` `-1`.
    Size {
        allow_zero: bool,
        allow_unlimited: bool,
    },
    /// Whole seconds, `min..=max`.
    Int { min: i64, max: i64 },
}

/// The directives a site may set, in the order the tab shows them.
const PHP_SETTINGS: &[(&str, Grammar)] = &[
    (
        "memory_limit",
        Grammar::Size {
            allow_zero: false,
            allow_unlimited: true,
        },
    ),
    (
        "upload_max_filesize",
        Grammar::Size {
            allow_zero: false,
            allow_unlimited: false,
        },
    ),
    (
        "post_max_size",
        Grammar::Size {
            allow_zero: true,
            allow_unlimited: false,
        },
    ),
    (
        "max_execution_time",
        Grammar::Int {
            min: 0,
            max: 86_400,
        },
    ),
    (
        "max_input_time",
        Grammar::Int {
            min: -1,
            max: 86_400,
        },
    ),
    (
        "max_input_vars",
        Grammar::Int {
            min: 1,
            max: 1_000_000,
        },
    ),
];

/// The names a site may set.
pub fn php_setting_names() -> impl Iterator<Item = &'static str> {
    PHP_SETTINGS.iter().map(|(name, _)| *name)
}

fn grammar_of(name: &str) -> Option<Grammar> {
    PHP_SETTINGS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, grammar)| *grammar)
}

fn accepts(grammar: Grammar, value: &str) -> bool {
    match grammar {
        Grammar::Size {
            allow_zero,
            allow_unlimited,
        } => {
            if value == "-1" {
                return allow_unlimited;
            }
            if value == "0" {
                return allow_zero;
            }
            let digits = value
                .strip_suffix(['K', 'M', 'G', 'k', 'm', 'g'])
                .unwrap_or(value);
            (1..=6).contains(&digits.len())
                && !digits.starts_with('0')
                && digits.bytes().all(|b| b.is_ascii_digit())
        }
        Grammar::Int { min, max } => {
            let digits = value.strip_prefix('-').unwrap_or(value);
            (1..=7).contains(&digits.len())
                && digits.bytes().all(|b| b.is_ascii_digit())
                && (digits == "0" || !digits.starts_with('0'))
                && value != "-0"
                && value.parse::<i64>().is_ok_and(|n| (min..=max).contains(&n))
        }
    }
}

/// Whether `name = value` is a setting a site may have.
pub fn php_setting_is_valid(name: &str, value: &str) -> bool {
    grammar_of(name).is_some_and(|grammar| accepts(grammar, value))
}

/// The file text: a fixed header and one `name = value` line per setting in
/// the order of [`PHP_SETTINGS`], so the same settings always give the same
/// bytes (a repeat is then a no-op). Empty settings give no file.
pub(crate) fn site_php_ini(settings: &BTreeMap<String, String>) -> Option<String> {
    if settings.is_empty() {
        return None;
    }
    let mut text = HEADER.to_owned();
    for name in php_setting_names() {
        if let Some(value) = settings.get(name) {
            text.push_str(&format!("{name} = {value}\n"));
        }
    }
    Some(text)
}

pub struct SetSitePhpIniRequest {
    pub runtime_id: RuntimeId,
    pub domain: Domain,
    /// The site process's loopback port, for the readiness probe.
    pub port: u16,
    /// Empty takes the file out.
    pub settings: BTreeMap<String, String>,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

impl SetSitePhpIniRequest {
    /// `settings` are `name=value` pairs; a name twice, an unknown name or a
    /// value outside its grammar refuses the whole request.
    pub fn parse(
        runtime_id: &str,
        domain: &str,
        port: u16,
        settings: &[String],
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
        let mut parsed = BTreeMap::new();
        for pair in settings {
            let (name, value) = pair
                .split_once('=')
                .ok_or(RequestError::InvalidPhpSetting)?;
            if !php_setting_is_valid(name, value)
                || parsed.insert(name.to_owned(), value.to_owned()).is_some()
            {
                return Err(RequestError::InvalidPhpSetting);
            }
        }
        Ok(Self {
            runtime_id,
            domain,
            port,
            settings: parsed,
            request_id,
            idempotency_key,
        })
    }
}

/// Writes (or removes) a site's `site-php.ini`, restarts its child so the
/// settings are read and waits for it to answer; a process that never answers
/// gets the previous file (or its absence) back and is restarted on it.
pub fn set_site_php_ini(
    ctx: &Context<'_>,
    req: &SetSitePhpIniRequest,
    cancel: &CancellationToken,
) -> Result<SiteServiceResult, Error> {
    run_admitted(
        ctx,
        SET_SITE_PHP_INI_OPERATION,
        req.request_id,
        req.idempotency_key.as_ref(),
        || {
            set_site_ini_file(
                ctx,
                &req.runtime_id,
                &req.domain,
                req.port,
                SITE_INI_FILE,
                site_php_ini(&req.settings),
                cancel,
            )
        },
    )
}

pub struct ReadSitePhpIniRequest {
    pub runtime_id: RuntimeId,
    pub domain: Domain,
}

impl ReadSitePhpIniRequest {
    pub fn parse(runtime_id: &str, domain: &str) -> Result<Self, RequestError> {
        Ok(Self {
            runtime_id: RuntimeId::parse(runtime_id).map_err(|_| RequestError::InvalidRuntimeId)?,
            domain: Domain::parse(domain).map_err(|_| RequestError::InvalidDomain)?,
        })
    }
}

/// What a site's service directory sets for PHP, as the files say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SitePhpIniState {
    /// The owner's settings (`site-php.ini`), allow-listed names only.
    pub settings: BTreeMap<String, String>,
    /// Names or lines of `site-php.ini` the engine does not manage (edited by
    /// hand): they stay in effect until the next save, which drops them.
    pub unmanaged: Vec<String>,
    /// The application profile of `app-php.ini` (`nextcloud`), `unknown` for
    /// a file the engine did not write, absent when there is none. The owner's
    /// settings override it where both set a name.
    pub app_profile: Option<String>,
}

/// Parses `site-php.ini`. A line the engine would not write is `unmanaged`.
pub(crate) fn parse_site_php_ini(text: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let mut settings = BTreeMap::new();
    let mut unmanaged = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        match line.split_once('=') {
            Some((name, value))
                if php_setting_is_valid(name.trim(), value.trim())
                    && !settings.contains_key(name.trim()) =>
            {
                settings.insert(name.trim().to_owned(), value.trim().to_owned());
            }
            Some((name, _)) => unmanaged.push(name.trim().chars().take(64).collect()),
            None => unmanaged.push(line.chars().take(64).collect()),
        }
    }
    (settings, unmanaged)
}

/// Reads the owner's settings and the application profile of a site. A site
/// with no service directory is `SiteConfigMissing`: nothing can be said about
/// it. No lock: both files are replaced atomically.
pub fn read_site_php_ini(
    ctx: &Context<'_>,
    req: &ReadSitePhpIniRequest,
) -> Result<SitePhpIniState, Error> {
    let root = ManagedRoot::open(ctx.site_services_root).map_err(Error::Io)?;
    if read_optional(
        &root,
        &service_rel(&req.runtime_id, &req.domain, "Caddyfile"),
    )?
    .is_none()
    {
        return Err(Error::SiteConfigMissing);
    }
    let own = read_optional(
        &root,
        &service_rel(&req.runtime_id, &req.domain, SITE_INI_FILE),
    )?;
    let app = read_optional(
        &root,
        &service_rel(&req.runtime_id, &req.domain, APP_INI_FILE),
    )?;
    let (settings, unmanaged) = match own {
        Some(bytes) => parse_site_php_ini(&String::from_utf8_lossy(&bytes)),
        None => Default::default(),
    };
    let app_profile = app.map(|bytes| {
        if bytes == site_app_ini(AppProfile::Nextcloud).as_bytes() {
            "nextcloud".to_owned()
        } else {
            "unknown".to_owned()
        }
    });
    Ok(SitePhpIniState {
        settings,
        unmanaged,
        app_profile,
    })
}

/// The service-directory files a site keeps when it moves to another runtime
/// pool: its own PHP settings, its application profile and its static cache
/// lifetime.
pub const CARRIED_SITE_FILES: [&str; 3] = [APP_INI_FILE, SITE_INI_FILE, STATIC_CACHE_FILE];

/// Copies a site's [`CARRIED_SITE_FILES`] from its service directory in pool
/// `from` into the one in pool `to`, creating the target directory, before
/// the target's `run` script registers the service. A file that is not there
/// is skipped; an existing one in the target is replaced atomically.
pub fn carry_site_files(
    ctx: &Context<'_>,
    from: &RuntimeId,
    to: &RuntimeId,
    domain: &Domain,
) -> Result<(), Error> {
    let root = ManagedRoot::open(ctx.site_services_root).map_err(Error::Io)?;
    for file in CARRIED_SITE_FILES {
        if let Some(bytes) = read_optional(&root, &service_rel(from, domain, file))? {
            root.create_dir_all(&service_rel(to, domain, ""))
                .map_err(Error::Io)?;
            root.write_atomic(&service_rel(to, domain, file), &bytes)
                .map_err(Error::Io)?;
        }
    }
    Ok(())
}
