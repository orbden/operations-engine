//! Keep this module identical in the panel and Operations Engine.
//! Only known non-secret operational records can enter Panel State.
use serde_json::Value;
use std::collections::BTreeMap;

pub const MAX_RECORD_BYTES: usize = 32 * 1024;
pub const MAX_RECORDS_BYTES: usize = 64 * 1024;

pub fn known_key(site: bool, key: &str) -> bool {
    if key.len() > 180
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    let prefixed = |prefix: &str| {
        key.strip_prefix(prefix)
            .is_some_and(|tail| !tail.is_empty())
    };
    if site {
        matches!(
            key,
            "backup-age-limit" | "performance-history" | "caddy-fingerprint" | "php-fingerprint"
        ) || prefixed("pg-pool-intent.")
    } else {
        key == "update-history"
            || prefixed("database-note.")
            || prefixed("compose-fingerprint.")
            || prefixed("mailpit-retention.")
    }
}

fn safe_text(text: &str) -> bool {
    const SECRET_WORDS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "authorization",
        "cookie",
        "credential",
        "private_key",
        "privatekey",
        "private key",
        "nonce",
        "signature",
        "database_url",
        "dsn",
    ];
    let lower = text.to_ascii_lowercase();
    text.len() <= 4096
        && !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        && !lower.contains("-----begin ")
        && !lower.split_whitespace().any(|word| {
            word.split_once("://").is_some_and(|(_, rest)| {
                rest.split('/')
                    .next()
                    .is_some_and(|host| host.contains('@'))
            })
        })
        && !SECRET_WORDS.iter().any(|word| {
            lower.match_indices(word).any(|(i, _)| {
                lower[i + word.len()..]
                    .trim_start_matches([' ', '"', '\''])
                    .starts_with(['=', ':'])
            })
        })
}

fn safe_value(value: &Value, depth: usize, nodes: &mut usize) -> bool {
    *nodes += 1;
    if depth > 8 || *nodes > 6000 {
        return false;
    }
    match value {
        Value::String(text) => safe_text(text),
        Value::Array(values) => values
            .iter()
            .all(|value| safe_value(value, depth + 1, nodes)),
        Value::Object(values) => values.iter().all(|(key, value)| {
            let lower = key.to_ascii_lowercase();
            key.len() <= 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                && ![
                    "password",
                    "passphrase",
                    "secret",
                    "token",
                    "authorization",
                    "cookie",
                    "credential",
                    "privatekey",
                    "private_key",
                    "database_url",
                    "dsn",
                    "api_key",
                    "apikey",
                ]
                .iter()
                .any(|word| lower.contains(word))
                && safe_value(value, depth + 1, nodes)
        }),
        _ => true,
    }
}

pub fn valid_record(site: bool, key: &str, value: &Value) -> bool {
    if !known_key(site, key)
        || value.to_string().len() > MAX_RECORD_BYTES
        || !safe_value(value, 0, &mut 0)
    {
        return false;
    }
    if key == "backup-age-limit" {
        return value.as_u64().is_some_and(|n| (1..=365).contains(&n));
    }
    if key.ends_with("-fingerprint") || key.starts_with("compose-fingerprint.") {
        return value
            .as_str()
            .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    if key.starts_with("database-note.") {
        return value.as_str().is_some_and(|text| text.len() <= 4000);
    }
    if key.starts_with("mailpit-retention.") {
        return value
            .as_u64()
            .is_some_and(|at| at > 0 && at <= 253_402_300_799_000);
    }
    if key.starts_with("pg-pool-intent.") {
        return value.as_object().is_some_and(|v| {
            v.len() == 2
                && v.get("direct").is_some_and(Value::is_boolean)
                && v.get("size")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| (1..=100).contains(&n))
        });
    }
    value
        .as_array()
        .is_some_and(|items| items.len() <= 20 && items.iter().all(|item| item.is_object()))
}

pub fn valid_records(site: bool, records: &BTreeMap<String, Value>) -> bool {
    records.len() <= 64
        && serde_json::to_string(records).is_ok_and(|text| text.len() <= MAX_RECORDS_BYTES)
        && records
            .iter()
            .all(|(key, value)| valid_record(site, key, value))
}
