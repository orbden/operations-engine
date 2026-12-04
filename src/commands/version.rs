use serde::Serialize;

use crate::protocol::{PROTOCOL_VERSION, Response, ResponseBuildError};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VersionResult {
    engine_version: &'static str,
    protocol_version: u32,
    build: Build,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Build {
    target_os: &'static str,
    target_architecture: &'static str,
    git_commit: Option<&'static str>,
    /// The number of commits reachable from the built commit of `main`: a
    /// later build has a higher one. `null` when the build did not say.
    build_number: Option<u64>,
}

fn build_number(value: Option<&str>) -> Option<u64> {
    value?.parse().ok().filter(|number| *number > 0)
}

pub fn run() -> Result<Response, ResponseBuildError> {
    Response::success(
        "version",
        VersionResult {
            engine_version: env!("CARGO_PKG_VERSION"),
            protocol_version: PROTOCOL_VERSION,
            build: Build {
                target_os: std::env::consts::OS,
                target_architecture: std::env::consts::ARCH,
                git_commit: option_env!("OPS_ENGINE_GIT_COMMIT"),
                build_number: build_number(option_env!("OPS_ENGINE_BUILD_NUMBER")),
            },
        },
    )
}

#[cfg(test)]
mod tests {
    use super::build_number;

    #[test]
    fn only_a_positive_whole_number_is_a_build_number() {
        assert_eq!(build_number(Some("812")), Some(812));
        for bad in [
            None,
            Some(""),
            Some("0"),
            Some("-1"),
            Some("v2"),
            Some("1.5"),
        ] {
            assert_eq!(build_number(bad), None, "{bad:?}");
        }
    }
}
