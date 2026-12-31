//! Read-only integrity check for a local database dump under the backup root.

use std::{
    fs::{File, Metadata},
    io::{self, Read, Seek},
    os::unix::fs::MetadataExt,
};

use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};

use crate::{
    backup_delete::parse_dump_path, clock::unix_now_secs, error::ErrorCode,
    filesystem::ManagedRoot, pinned_download::is_sha256_hex, site::SiteRelativePath,
    util::sha256_reader,
};

const MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    file_path: String,
    expected_sha256: Option<String>,
}

#[derive(Debug)]
pub struct Request {
    relative_path: SiteRelativePath,
    expected_sha256: Option<String>,
}

impl Request {
    pub fn parse(json: &str) -> Result<Self, &'static str> {
        let plan: Plan =
            serde_json::from_str(json).map_err(|_| "invalid backup verification plan")?;
        let relative_path = parse_dump_path(&plan.file_path)
            .ok_or("filePath must name a .sql or .sql.gz file beneath the backup root")?;
        if plan
            .expected_sha256
            .as_deref()
            .is_some_and(|value| !is_sha256_hex(value))
        {
            return Err("expectedSha256 must be 64 lowercase hex digits");
        }
        Ok(Self {
            relative_path,
            expected_sha256: plan.expected_sha256,
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    bytes: u64,
    uncompressed_bytes: u64,
    sha256: String,
    gzip_verified: bool,
    checked_at_unix_secs: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Missing,
    UnsafeFile,
    Changed,
    TooLarge,
    Empty,
    InvalidGzip,
    DigestMismatch,
    Io,
}

impl Error {
    pub fn protocol(self) -> (ErrorCode, &'static str) {
        match self {
            Self::Missing => (ErrorCode::NotFound, "backup file does not exist"),
            Self::UnsafeFile => (
                ErrorCode::InvalidInput,
                "backup file must be a regular file with one link",
            ),
            Self::Changed => (
                ErrorCode::Conflict,
                "backup file changed during verification",
            ),
            Self::TooLarge => (
                ErrorCode::InvalidInput,
                "backup exceeds the 10 GiB verification limit",
            ),
            Self::Empty => (
                ErrorCode::ArtifactVerificationFailed,
                "backup file has no dump data",
            ),
            Self::InvalidGzip => (
                ErrorCode::ArtifactVerificationFailed,
                "backup gzip stream is invalid",
            ),
            Self::DigestMismatch => (
                ErrorCode::ArtifactVerificationFailed,
                "backup SHA-256 does not match",
            ),
            Self::Io => (ErrorCode::Internal, "backup file could not be read"),
        }
    }
}

pub fn execute(root: &ManagedRoot, request: &Request) -> Result<Verification, Error> {
    let mut file = root
        .open_regular_read(&request.relative_path)
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => Error::Missing,
            io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied => Error::UnsafeFile,
            _ if error.raw_os_error() == Some(libc::ELOOP) => Error::UnsafeFile,
            _ => Error::Io,
        })?;
    let before = file.metadata().map_err(|_| Error::Io)?;
    if before.nlink() != 1 {
        return Err(Error::UnsafeFile);
    }
    let is_gzip = request
        .relative_path
        .as_path()
        .extension()
        .is_some_and(|ext| ext == "gz");
    let result = verify_file(&mut file, before.len(), is_gzip, MAX_BYTES);

    // Match the name again after reading. Keeping the original descriptor
    // open alone would also succeed against an unlinked or superseded dump.
    let current = root
        .open_regular_read(&request.relative_path)
        .map_err(|_| Error::Changed)?;
    let after = current.metadata().map_err(|_| Error::Io)?;
    if !same_version(&before, &after) {
        return Err(Error::Changed);
    }

    let result = result?;
    if request
        .expected_sha256
        .as_ref()
        .is_some_and(|expected| *expected != result.sha256)
    {
        return Err(Error::DigestMismatch);
    }
    Ok(result)
}

fn same_version(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
        && after.nlink() == 1
}

fn verify_file(
    file: &mut File,
    size: u64,
    is_gzip: bool,
    limit: u64,
) -> Result<Verification, Error> {
    if size > limit {
        return Err(Error::TooLarge);
    }
    let (bytes, sha256) = sha256_reader(file.take(size + 1)).map_err(|_| Error::Io)?;
    if bytes != size {
        return Err(Error::Changed);
    }
    let uncompressed_bytes = if is_gzip && bytes != 0 {
        file.rewind().map_err(|_| Error::Io)?;
        // Reading one byte beyond the limit distinguishes a complete stream
        // at the limit from a larger stream. No decompressed bytes are stored.
        let decoder = MultiGzDecoder::new(file.take(size + 1));
        io::copy(&mut decoder.take(limit + 1), &mut io::sink()).map_err(|error| {
            if error.raw_os_error().is_some() {
                Error::Io
            } else {
                Error::InvalidGzip
            }
        })?
    } else {
        bytes
    };
    if uncompressed_bytes > limit {
        return Err(Error::TooLarge);
    }
    if uncompressed_bytes == 0 {
        return Err(Error::Empty);
    }
    Ok(Verification {
        bytes,
        uncompressed_bytes,
        sha256,
        gzip_verified: is_gzip,
        checked_at_unix_secs: unix_now_secs(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{site::TrustedRoot, util::sha256_hex};
    use flate2::{Compression, write::GzEncoder};
    use std::{fs, io::Write, os::unix::fs::symlink};

    fn setup() -> (tempfile::TempDir, ManagedRoot) {
        let dir = tempfile::tempdir().unwrap();
        let root = ManagedRoot::open(&TrustedRoot::parse(dir.path()).unwrap()).unwrap();
        (dir, root)
    }

    fn request(name: &str, digest: Option<&str>) -> Request {
        Request::parse(
            &serde_json::json!({
                "filePath": format!("/root/db-backups/{name}"),
                "expectedSha256": digest,
            })
            .to_string(),
        )
        .unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut writer = GzEncoder::new(Vec::new(), Compression::fast());
        writer.write_all(bytes).unwrap();
        writer.finish().unwrap()
    }

    #[test]
    fn validates_path_digest_and_plan_shape() {
        assert!(Request::parse(r#"{"filePath":"/root/db-backups/imports/dump.sql.gz"}"#).is_ok());
        for plan in [
            r#"{}"#,
            r#"{"filePath":"/tmp/dump.sql"}"#,
            r#"{"filePath":"/root/db-backups-other/dump.sql"}"#,
            r#"{"filePath":"/root/db-backups/../dump.sql"}"#,
            r#"{"filePath":"/root/db-backups/dump.sql.partial"}"#,
            r#"{"filePath":"/root/db-backups/dump.sql","expectedSha256":"bad"}"#,
            r#"{"filePath":"/root/db-backups/dump.sql","other":true}"#,
        ] {
            assert!(Request::parse(plan).is_err(), "{plan}");
        }
    }

    #[test]
    fn hashes_plain_sql_and_checks_an_optional_reference() {
        let (dir, root) = setup();
        let dump = b"SELECT 1;\n";
        fs::write(dir.path().join("dump.sql"), dump).unwrap();
        let digest = sha256_hex(dump);
        let result = execute(&root, &request("dump.sql", Some(&digest))).unwrap();
        assert_eq!(result.sha256, digest);
        assert_eq!(result.uncompressed_bytes, dump.len() as u64);
        assert_eq!(result.bytes, result.uncompressed_bytes);
        assert!(!result.gzip_verified);
        assert_eq!(
            execute(&root, &request("dump.sql", Some(&"0".repeat(64)))).unwrap_err(),
            Error::DigestMismatch,
        );
    }

    #[test]
    fn checks_all_gzip_members_and_refuses_corruption() {
        let (dir, root) = setup();
        let path = dir.path().join("dump.sql.gz");
        let request = request("dump.sql.gz", None);
        let stored = [gzip(b"SELECT "), gzip(b"1;")].concat();
        fs::write(&path, &stored).unwrap();
        let result = execute(&root, &request).unwrap();
        assert_eq!(result.uncompressed_bytes, 9);
        assert_eq!(result.sha256, sha256_hex(&stored));
        assert!(result.gzip_verified);

        let mut invalid_crc = stored.clone();
        invalid_crc[stored.len() - 8] ^= 1;
        for invalid in [&stored[..stored.len() - 1], &invalid_crc, b"SELECT 1;"] {
            fs::write(&path, invalid).unwrap();
            assert_eq!(execute(&root, &request).unwrap_err(), Error::InvalidGzip);
        }
        fs::write(&path, gzip(b"")).unwrap();
        assert_eq!(execute(&root, &request).unwrap_err(), Error::Empty);
    }

    #[test]
    fn refuses_unsafe_files_and_limits_expansion() {
        let (dir, root) = setup();
        let path = dir.path().join("dump.sql");
        let other = dir.path().join("other");
        fs::write(&other, b"SELECT 1;").unwrap();
        let request = request("dump.sql", None);
        assert_eq!(execute(&root, &request).unwrap_err(), Error::Missing);

        symlink(&other, &path).unwrap();
        assert_eq!(execute(&root, &request).unwrap_err(), Error::UnsafeFile);
        fs::remove_file(&path).unwrap();
        fs::hard_link(&other, &path).unwrap();
        assert_eq!(execute(&root, &request).unwrap_err(), Error::UnsafeFile);
        fs::remove_file(&path).unwrap();

        fs::write(&path, gzip(&[b'a'; 128])).unwrap();
        let size = path.metadata().unwrap().len();
        let open = || File::open(&path).unwrap();
        assert_eq!(
            verify_file(&mut open(), size, true, size - 1).unwrap_err(),
            Error::TooLarge
        );
        assert_eq!(
            verify_file(&mut open(), size, true, 127).unwrap_err(),
            Error::TooLarge
        );
        assert_eq!(
            verify_file(&mut open(), size, true, 128)
                .unwrap()
                .uncompressed_bytes,
            128
        );
    }
}
