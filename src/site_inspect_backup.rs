//! `site.inspectBackup`: reads a backup of a WordPress, Joomla, Drupal or
//! Nextcloud site that the panel staged (`<request id>.db.sql.gz` and
//! `<request id>.files.tar.gz`, root-owned `0600`, one link) and says what it
//! is: the application, its version, the table prefix, the old address when
//! the dump holds one, and the size and SHA-256 of both files.
//!
//! Nothing a backup made by another tool says about itself is trusted, and
//! nothing is changed: both files are hashed, the dump is streamed through a
//! bounded reader, and the archive is walked by the reader the importers
//! extract with ([`tar_extract::scan`]), so what is accepted here is accepted
//! there. An archive that is not one of the known applications at its root, a
//! WordPress multisite dump, or one over the migration limits is refused with
//! a reason, before any site exists. The answer feeds the importer of that
//! application (today `wordpress.migrateImport`).
//!
//! A new application is a row in [`APPLICATIONS`]: its marker files, how its
//! version is written, and the table that proves its database.

use std::{
    fs,
    io::{self, BufReader, Read, Seek},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use flate2::read::GzDecoder;
use serde::Serialize;

use crate::{
    clock::unix_now_secs,
    error::ErrorCode,
    site::Domain,
    tar_extract::{self, ExtractError, Limits},
    transaction::RequestId,
    util::sha256_reader,
    wordpress_migrate_export::{ArtifactInfo, MAX_DUMP_BYTES, MAX_ENTRIES, MAX_FILES_BYTES},
    wordpress_migrate_import::artifact_path,
};

pub const OPERATION: &str = "site.inspectBackup";
pub const SCHEMA_VERSION: u32 = 1;

/// What the dump scan keeps between reads: the longest needle plus the longest
/// site address it accepts.
const KEEP_BYTES: usize = 4096;
const MAX_SITEURL_BYTES: usize = 2048;
const MAX_PREFIX_BYTES: usize = 64;
/// A real database has a handful of tables of the kinds kept; a hostile dump
/// could name millions.
const MAX_TABLES: usize = 1000;
const MAX_TABLE_NAME_BYTES: usize = MAX_PREFIX_BYTES + 16;
const MAX_CONFIG_PEEK_BYTES: u64 = 64 * 1024;

/// One supported application: the files that identify its tree at the archive
/// root, how its version is written, and the table every one of its databases
/// has (the shortest `<prefix><table>` names the prefix).
struct Application {
    id: &'static str,
    version_file: &'static str,
    config_file: &'static str,
    table: &'static str,
    /// Drupal installs without a prefix by default.
    prefix_may_be_empty: bool,
    version: fn(&[u8]) -> Option<String>,
}

const APPLICATIONS: [Application; 4] = [
    Application {
        id: "wordpress",
        version_file: "wp-includes/version.php",
        config_file: "wp-config.php",
        table: "options",
        prefix_may_be_empty: false,
        version: |text| quoted_value(text, b"$wp_version = '"),
    },
    Application {
        id: "joomla",
        version_file: "libraries/src/Version.php",
        config_file: "configuration.php",
        table: "extensions",
        prefix_may_be_empty: false,
        version: |text| {
            Some(format!(
                "{}.{}.{}",
                number_after(text, b"MAJOR_VERSION = ")?,
                number_after(text, b"MINOR_VERSION = ")?,
                number_after(text, b"PATCH_VERSION = ")?
            ))
        },
    },
    Application {
        id: "drupal",
        version_file: "core/lib/Drupal.php",
        config_file: "sites/default/settings.php",
        table: "key_value",
        prefix_may_be_empty: true,
        version: |text| quoted_value(text, b"const VERSION = '"),
    },
    Application {
        id: "nextcloud",
        version_file: "version.php",
        config_file: "config/config.php",
        table: "appconfig",
        prefix_may_be_empty: false,
        version: |text| quoted_value(text, b"$OC_VersionString = '"),
    },
];

/// The tables the dump scan keeps: one per application, and the WordPress
/// multisite marker.
fn wanted_table(name: &str) -> bool {
    name.ends_with("blogs") || APPLICATIONS.iter().any(|app| name.ends_with(app.table))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestError;

pub struct Request {
    pub request_id: RequestId,
}

impl Request {
    pub fn parse(request_id: &str) -> Result<Self, RequestError> {
        Ok(Self {
            request_id: RequestId::parse(request_id).map_err(|_| RequestError)?,
        })
    }
}

pub struct Context<'a> {
    pub artifact_dir: &'a Path,
    pub artifact_owner_uid: u32,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// A file is missing, not root-owned `0600` with one link, or not a
    /// regular file.
    ArtifactMismatch,
    /// Over the migration limits (20 GiB files, 10 GiB dump, 1M entries).
    OverLimit,
    /// Readable, but not a backup an importer can take.
    NotImportable(&'static str),
    Extract(ExtractError),
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        match self {
            Self::ArtifactMismatch => (
                ErrorCode::InvalidInput,
                "a backup file is missing, unsafe, or not a regular file".into(),
            ),
            Self::OverLimit => (
                ErrorCode::InvalidInput,
                "the backup exceeds the 20 GiB files / 10 GiB database / 1M entries limits".into(),
            ),
            Self::NotImportable(reason) => (
                ErrorCode::InvalidInput,
                format!("the backup cannot be imported: {reason}"),
            ),
            Self::Extract(ExtractError::Unsafe(name)) => (
                ErrorCode::InvalidInput,
                format!(
                    "the archive contains an entry that is not allowed (hardlink, device, \
                     absolute or escaping path or symlink): {name}"
                ),
            ),
            Self::Extract(ExtractError::TooManyEntries | ExtractError::TooLarge) => (
                ErrorCode::InvalidInput,
                "the archive exceeds the limits".into(),
            ),
            Self::Extract(_) => (
                ErrorCode::InvalidInput,
                "the files archive or the database dump is corrupt".into(),
            ),
            Self::Io(_) => (
                ErrorCode::Internal,
                "internal backup inspection error".into(),
            ),
        }
    }
}

/// What the backup is. `sourceDomain` is only known when the dump holds the
/// old address (WordPress); `null` is unknown, not "none".
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inspection {
    pub application: &'static str,
    pub schema_version: u32,
    pub inspection_id: String,
    pub source_domain: Option<String>,
    pub database_name: Option<String>,
    pub table_prefix: String,
    pub application_version: String,
    pub database: ArtifactInfo,
    pub database_uncompressed_bytes: u64,
    pub files: ArtifactInfo,
    pub file_entries: u64,
    pub file_content_bytes: u64,
    pub created_at_unix_secs: u64,
}

/// Opens a staged file without following a symlink and checks it is a
/// root-owned `0600` single-link regular file, then hashes what was opened.
fn open_artifact(
    path: &Path,
    owner_uid: u32,
    kind: &str,
) -> Result<(fs::File, ArtifactInfo), Error> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::ArtifactMismatch)?;
    let meta = file.metadata().map_err(Error::Io)?;
    if !meta.is_file()
        || meta.uid() != owner_uid
        || meta.nlink() != 1
        || meta.mode() & 0o777 != 0o600
    {
        return Err(Error::ArtifactMismatch);
    }
    let (bytes, sha256) = sha256_reader(&file).map_err(Error::Io)?;
    file.rewind().map_err(Error::Io)?;
    Ok((
        file,
        ArtifactInfo {
            file: kind.into(),
            bytes,
            sha256,
        },
    ))
}

#[derive(Default)]
struct DumpFacts {
    tables: Vec<String>,
    too_many_tables: bool,
    site_url: Option<String>,
    database: Option<String>,
    uncompressed: u64,
}

/// Name after `needle` up to the closing backtick.
fn quoted_after<'a>(window: &'a [u8], needle: &[u8], from: usize) -> Option<(&'a str, usize)> {
    let start = find(window, needle, from)? + needle.len();
    let end = start + window[start..].iter().position(|&b| b == b'`')?;
    let name = std::str::from_utf8(&window[start..end]).ok()?;
    Some((name, end))
}

fn find(window: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    window
        .get(from..)?
        .windows(needle.len())
        .position(|candidate| candidate == needle)
        .map(|index| index + from)
}

impl DumpFacts {
    /// Reads every needle in `window`. A needle cut by the window's end is
    /// found by the next read, which starts with the kept tail.
    fn read(&mut self, window: &[u8]) {
        let mut at = 0;
        while let Some((name, end)) = quoted_after(window, b"CREATE TABLE `", at) {
            at = end;
            if !wanted_table(name) || self.tables.iter().any(|known| known == name) {
                continue;
            }
            if name.len() > MAX_TABLE_NAME_BYTES || self.tables.len() >= MAX_TABLES {
                self.too_many_tables = true;
            } else {
                self.tables.push(name.to_owned());
            }
        }
        if self.database.is_none() {
            self.database = find(window, b"CREATE DATABASE ", 0)
                .and_then(|start| quoted_after(window, b"`", start))
                .or_else(|| quoted_after(window, b"\nUSE `", 0))
                .map(|(name, _)| name.to_owned());
        }
        // ponytail: the first `siteurl` row of the dump; a plugin table that
        // keeps such a row before `<prefix>options` would win. Read it from
        // the options INSERT only if that ever shows up.
        if self.site_url.is_none()
            && let Some(start) = find(window, b"'siteurl','", 0)
        {
            let rest = &window[start + b"'siteurl','".len()..];
            if let Some(end) = rest.iter().position(|&b| b == b'\'')
                && end <= MAX_SITEURL_BYTES
            {
                self.site_url = String::from_utf8(rest[..end].to_vec()).ok();
            }
        }
    }
}

fn scan_dump(file: fs::File) -> Result<DumpFacts, Error> {
    let mut reader = GzDecoder::new(BufReader::new(file)).take(MAX_DUMP_BYTES.saturating_add(1));
    let mut facts = DumpFacts::default();
    let mut window: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 1024 * 1024];
    loop {
        // The file was opened and hashed above, so a read error is the gzip
        // stream being damaged.
        let read = reader.read(&mut chunk).map_err(|_| {
            Error::Extract(ExtractError::Corrupt("the database dump is not valid gzip"))
        })?;
        if read == 0 {
            break;
        }
        facts.uncompressed += read as u64;
        if facts.uncompressed > MAX_DUMP_BYTES {
            return Err(Error::OverLimit);
        }
        window.extend_from_slice(&chunk[..read]);
        facts.read(&window);
        if facts.too_many_tables {
            return Err(Error::NotImportable(
                "the dump names too many or too long tables of the kinds the importers use",
            ));
        }
        if window.len() > KEEP_BYTES {
            window.drain(..window.len() - KEEP_BYTES);
        }
    }
    Ok(facts)
}

/// Host of `https://host[:port][/path]`, as a validated lowercase domain.
fn domain_of(site_url: &str) -> Option<Domain> {
    let rest = site_url.split_once("://")?.1;
    let host = rest
        .split(['/', ':', '?', '#'])
        .next()?
        .to_ascii_lowercase();
    Domain::parse(&host).ok()
}

/// The prefix of the shortest table of the application's kind, so
/// `wp_options` wins over `wp_revslider_options`.
fn prefix_of(app: &Application, tables: &[String]) -> Result<String, Error> {
    let name = tables
        .iter()
        .filter(|name| name.ends_with(app.table))
        .min_by_key(|name| name.len())
        .ok_or(Error::NotImportable(
            "the dump does not belong to this application",
        ))?;
    let prefix = &name[..name.len() - app.table.len()];
    let ok = (app.prefix_may_be_empty || !prefix.is_empty())
        && prefix.len() <= MAX_PREFIX_BYTES
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !ok {
        return Err(Error::NotImportable("the table prefix is not usable"));
    }
    if app.id == "wordpress" && tables.iter().any(|name| name == &format!("{prefix}blogs")) {
        return Err(Error::NotImportable("a multisite backup is not supported"));
    }
    Ok(prefix.to_owned())
}

/// The text between `marker` and the next quote, as a version.
fn quoted_value(text: &[u8], marker: &[u8]) -> Option<String> {
    let start = find(text, marker, 0)? + marker.len();
    let end = start + text[start..].iter().position(|&b| b == b'\'')?;
    let version = std::str::from_utf8(&text[start..end]).ok()?;
    (!version.is_empty()
        && version.len() <= 32
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    .then(|| version.to_owned())
}

/// The digits after `marker` (`MAJOR_VERSION = 5;`).
fn number_after(text: &[u8], marker: &[u8]) -> Option<u32> {
    let start = find(text, marker, 0)? + marker.len();
    let digits: Vec<u8> = text[start..]
        .iter()
        .copied()
        .take_while(u8::is_ascii_digit)
        .collect();
    std::str::from_utf8(&digits).ok()?.parse().ok()
}

pub fn inspect(ctx: &Context<'_>, req: &Request) -> Result<Inspection, Error> {
    let (db_file, database) = open_artifact(
        &artifact_path(ctx.artifact_dir, req.request_id, "db.sql.gz"),
        ctx.artifact_owner_uid,
        "db.sql.gz",
    )?;
    let (files_file, files) = open_artifact(
        &artifact_path(ctx.artifact_dir, req.request_id, "files.tar.gz"),
        ctx.artifact_owner_uid,
        "files.tar.gz",
    )?;

    let wanted: Vec<(&str, u64)> = APPLICATIONS
        .iter()
        .flat_map(|app| {
            [
                (app.version_file, MAX_CONFIG_PEEK_BYTES),
                (app.config_file, 0),
            ]
        })
        .collect();
    let (summary, found) = tar_extract::scan(
        GzDecoder::new(BufReader::new(files_file)),
        Limits {
            max_entries: MAX_ENTRIES,
            max_file_bytes: MAX_FILES_BYTES,
        },
        &wanted,
    )
    .map_err(|error| match error {
        ExtractError::TooManyEntries | ExtractError::TooLarge => Error::OverLimit,
        other => Error::Extract(other),
    })?;
    let mut present = APPLICATIONS
        .iter()
        .enumerate()
        .filter(|(index, _)| found[index * 2].is_some() && found[index * 2 + 1].is_some());
    let (index, app) = present.next().ok_or(Error::NotImportable(
        "the archive root is not a WordPress, Joomla, Drupal or Nextcloud site",
    ))?;
    if present.next().is_some() {
        return Err(Error::NotImportable(
            "the archive root holds more than one application",
        ));
    }
    let application_version =
        found[index * 2]
            .as_deref()
            .and_then(app.version)
            .ok_or(Error::NotImportable(
                "the application version cannot be read",
            ))?;

    let facts = scan_dump(db_file)?;
    let table_prefix = prefix_of(app, &facts.tables)?;
    let source_domain = if app.id == "wordpress" {
        let domain = facts
            .site_url
            .as_deref()
            .and_then(domain_of)
            .ok_or(Error::NotImportable("the dump has no usable site address"))?;
        Some(domain.as_str().to_owned())
    } else {
        None
    };

    Ok(Inspection {
        application: app.id,
        schema_version: SCHEMA_VERSION,
        inspection_id: req.request_id.to_string(),
        source_domain,
        database_name: facts.database,
        table_prefix,
        application_version,
        database,
        database_uncompressed_bytes: facts.uncompressed,
        files,
        file_entries: summary.entries,
        file_content_bytes: summary.file_bytes,
        created_at_unix_secs: unix_now_secs(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TarArchive;
    use flate2::{Compression, write::GzEncoder};
    use std::{io::Write, os::unix::fs::PermissionsExt};

    const ID: &str = "11111111-1111-4111-8111-111111111111";

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn dump(prefix: &str, url: &str) -> Vec<u8> {
        format!(
            "-- dump\nCREATE DATABASE /*!32312 IF NOT EXISTS*/ `old_db`;\nUSE `old_db`;\n\
             CREATE TABLE `{prefix}options` (id int);\n\
             INSERT INTO `{prefix}options` VALUES (1,'siteurl','{url}','yes'),(2,'home','{url}','yes');\n"
        )
        .into_bytes()
    }

    fn site_tar() -> Vec<u8> {
        TarArchive::new()
            .file("./wp-config.php", b"<?php")
            .file(
                "./wp-includes/version.php",
                b"<?php\n$wp_version = '6.7.1';\n",
            )
            .file("./index.php", b"<?php")
            .end()
    }

    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new(db: &[u8], tar: &[u8]) -> Self {
            let fixture = Self {
                dir: tempfile::tempdir().unwrap(),
            };
            fixture.put("db.sql.gz", &gzip(db));
            fixture.put("files.tar.gz", &gzip(tar));
            fixture
        }

        fn put(&self, kind: &str, bytes: &[u8]) {
            let path = artifact_path(self.dir.path(), RequestId::parse(ID).unwrap(), kind);
            let _ = fs::remove_file(&path);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        fn run(&self) -> Result<Inspection, Error> {
            let uid = fs::metadata(self.dir.path()).unwrap().uid();
            inspect(
                &Context {
                    artifact_dir: self.dir.path(),
                    artifact_owner_uid: uid,
                },
                &Request::parse(ID).unwrap(),
            )
        }
    }

    #[test]
    fn describes_a_wordpress_backup_for_the_import() {
        let fixture = Fixture::new(&dump("wp_", "https://Old.Example.com/blog"), &site_tar());
        let found = fixture.run().unwrap();
        assert_eq!(found.application, "wordpress");
        assert_eq!(found.source_domain.as_deref(), Some("old.example.com"));
        assert_eq!(found.table_prefix, "wp_");
        assert_eq!(found.database_name.as_deref(), Some("old_db"));
        assert_eq!(found.application_version, "6.7.1");
        assert_eq!(found.file_entries, 3);
        assert_eq!(found.files.file, "files.tar.gz");
        assert_eq!(found.database.file, "db.sql.gz");
        assert_eq!(found.inspection_id, ID);
        assert_eq!(found.database.sha256.len(), 64);
        assert!(found.database_uncompressed_bytes > 0);
        // The numbers an importer checks the artifacts against.
        let (bytes, sha) = crate::wordpress_migrate_export::sha256_file(&artifact_path(
            fixture.dir.path(),
            RequestId::parse(ID).unwrap(),
            "files.tar.gz",
        ))
        .unwrap();
        assert_eq!((found.files.bytes, found.files.sha256), (bytes, sha));
    }

    #[test]
    fn describes_joomla_drupal_and_nextcloud_backups_without_an_address() {
        let joomla = TarArchive::new()
            .file("configuration.php", b"<?php")
            .file(
                "libraries/src/Version.php",
                b"public const MAJOR_VERSION = 5;\npublic const MINOR_VERSION = 1;\npublic const PATCH_VERSION = 4;",
            )
            .end();
        let db = b"CREATE TABLE `abc12_extensions` (a int);\nCREATE TABLE `abc12_users` (a int);\n";
        let found = Fixture::new(db, &joomla).run().unwrap();
        assert_eq!(
            (
                found.application,
                found.application_version.as_str(),
                found.table_prefix.as_str()
            ),
            ("joomla", "5.1.4", "abc12_")
        );
        assert_eq!(found.source_domain, None);

        let drupal = TarArchive::new()
            .file("sites/default/settings.php", b"<?php")
            .file("core/lib/Drupal.php", b"  const VERSION = '10.3.1';")
            .end();
        let found = Fixture::new(b"CREATE TABLE `key_value` (a int);\n", &drupal)
            .run()
            .unwrap();
        assert_eq!(
            (
                found.application,
                found.application_version.as_str(),
                found.table_prefix.as_str()
            ),
            ("drupal", "10.3.1", "")
        );

        let nextcloud = TarArchive::new()
            .file("config/config.php", b"<?php")
            .file("version.php", b"<?php $OC_VersionString = '28.0.4';")
            .end();
        let found = Fixture::new(b"CREATE TABLE `oc_appconfig` (a int);\n", &nextcloud)
            .run()
            .unwrap();
        assert_eq!(
            (
                found.application,
                found.application_version.as_str(),
                found.table_prefix.as_str()
            ),
            ("nextcloud", "28.0.4", "oc_")
        );
    }

    #[test]
    fn a_dump_with_the_needles_across_read_boundaries_is_still_read() {
        let mut big = vec![b'x'; 3 * 1024 * 1024 - 7];
        big.extend_from_slice(&dump("wpx_", "http://late.test"));
        let found = Fixture::new(&big, &site_tar()).run().unwrap();
        assert_eq!(found.table_prefix, "wpx_");
        assert_eq!(found.source_domain.as_deref(), Some("late.test"));
    }

    #[test]
    fn the_main_prefix_is_the_shortest_table_of_the_kind() {
        let mut text = b"CREATE TABLE `wp_revslider_options` (a int);\n".to_vec();
        text.extend_from_slice(&dump("wp_", "https://a.test"));
        assert_eq!(
            Fixture::new(&text, &site_tar()).run().unwrap().table_prefix,
            "wp_"
        );
    }

    fn refused(fixture: &Fixture, needle: &str) {
        let Err(Error::NotImportable(reason)) = fixture.run() else {
            panic!("expected a refusal containing {needle:?}");
        };
        assert!(reason.contains(needle), "{reason}");
    }

    #[test]
    fn refuses_what_an_importer_could_not_take() {
        refused(
            &Fixture::new(b"CREATE TABLE `t` (a int);", &site_tar()),
            "does not belong",
        );
        refused(
            &Fixture::new(&dump("wp_", "not a url"), &site_tar()),
            "site address",
        );
        refused(
            &Fixture::new(&dump("wp_", "https://bad_host.test"), &site_tar()),
            "site address",
        );
        refused(
            &Fixture::new(&dump("", "https://a.test"), &site_tar()),
            "prefix",
        );
        let mut multisite = dump("wp_", "https://a.test");
        multisite.extend_from_slice(b"CREATE TABLE `wp_blogs` (a int);\n");
        refused(&Fixture::new(&multisite, &site_tar()), "multisite");
        // The tree is one directory down, or has no configuration file.
        let nested = TarArchive::new()
            .file("public_html/wp-config.php", b"<?php")
            .file(
                "public_html/wp-includes/version.php",
                b"$wp_version = '6.7';",
            )
            .end();
        refused(
            &Fixture::new(&dump("wp_", "https://a.test"), &nested),
            "archive root",
        );
        let no_config = TarArchive::new()
            .file("wp-includes/version.php", b"$wp_version = '6.7';")
            .end();
        refused(
            &Fixture::new(&dump("wp_", "https://a.test"), &no_config),
            "archive root",
        );
        let odd_version = TarArchive::new()
            .file("wp-config.php", b"<?php")
            .file("wp-includes/version.php", b"$wp_version = '6.7;system';")
            .end();
        refused(
            &Fixture::new(&dump("wp_", "https://a.test"), &odd_version),
            "version",
        );
        // Two applications in one root are not guessed between.
        let both = TarArchive::new()
            .file("wp-config.php", b"<?php")
            .file("wp-includes/version.php", b"$wp_version = '6.7';")
            .file("configuration.php", b"<?php")
            .file(
                "libraries/src/Version.php",
                b"MAJOR_VERSION = 5;MINOR_VERSION = 1;PATCH_VERSION = 4;",
            )
            .end();
        refused(
            &Fixture::new(&dump("wp_", "https://a.test"), &both),
            "more than one",
        );
    }

    #[test]
    fn a_dump_naming_endless_tables_is_refused_not_buffered() {
        let mut text = Vec::new();
        for index in 0..=MAX_TABLES {
            text.extend_from_slice(
                format!("CREATE TABLE `t{index}_options` (a int);\n").as_bytes(),
            );
        }
        refused(&Fixture::new(&text, &site_tar()), "too many");
        let long = format!("CREATE TABLE `{}options` (a int);\n", "x".repeat(200));
        refused(&Fixture::new(long.as_bytes(), &site_tar()), "too many");
    }

    #[test]
    fn refuses_an_archive_the_import_would_refuse() {
        let escaping = TarArchive::new()
            .file("wp-config.php", b"<?php")
            .file("wp-includes/version.php", b"$wp_version = '6';")
            .entry("link", b'2', b"", 0o777, "../../etc/passwd")
            .end();
        let fixture = Fixture::new(&dump("wp_", "https://a.test"), &escaping);
        assert!(matches!(
            fixture.run(),
            Err(Error::Extract(ExtractError::Unsafe(_)))
        ));
    }

    #[test]
    fn refuses_unsafe_or_missing_files() {
        let fixture = Fixture::new(&dump("wp_", "https://a.test"), &site_tar());
        let path = artifact_path(
            fixture.dir.path(),
            RequestId::parse(ID).unwrap(),
            "db.sql.gz",
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(fixture.run(), Err(Error::ArtifactMismatch)));
        fs::remove_file(&path).unwrap();
        assert!(matches!(fixture.run(), Err(Error::ArtifactMismatch)));
        // A symlink in place of the file.
        let target = fixture.dir.path().join("elsewhere");
        fs::write(&target, gzip(&dump("wp_", "https://a.test"))).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(matches!(fixture.run(), Err(Error::ArtifactMismatch)));
        // Another owner.
        let fixture = Fixture::new(&dump("wp_", "https://a.test"), &site_tar());
        let uid = fs::metadata(fixture.dir.path()).unwrap().uid();
        let other = Context {
            artifact_dir: fixture.dir.path(),
            artifact_owner_uid: uid + 1,
        };
        assert!(matches!(
            inspect(&other, &Request::parse(ID).unwrap()),
            Err(Error::ArtifactMismatch)
        ));
    }

    #[test]
    fn a_corrupt_dump_is_a_reason_not_an_internal_error() {
        let fixture = Fixture::new(b"", &site_tar());
        fixture.put("db.sql.gz", b"not gzip at all");
        let error = fixture.run().unwrap_err();
        assert_eq!(error.protocol().0, ErrorCode::InvalidInput);
    }

    #[test]
    fn request_ids_are_canonical_uuids() {
        assert!(Request::parse("../etc").is_err());
        assert!(Request::parse(ID).is_ok());
    }
}
