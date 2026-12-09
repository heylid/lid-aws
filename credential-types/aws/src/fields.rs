//! The type's fields: their metadata (with the patterns the host checks) and the same checks,
//! written by hand, inside the type (contract §1.6). `harness/tests` checks that each hand-written
//! check agrees with its pattern.

use std::collections::BTreeMap;

use crate::bindings::lid::credential_type::types::{Field, FieldKind};

pub const MODES: &[&str] = &["keys", "role", "sso"];
pub const PARTITIONS: &[&str] = &["aws", "aws-us-gov"];
pub const DEFAULT_PARTITION: &str = "aws";

/// A field and its check. The check gets a value the length limit has already passed.
pub struct Spec {
    pub name: &'static str,
    pub label: &'static str,
    pub kind: FieldKind,
    pub required: bool,
    pub max_length: u32,
    pub pattern: Option<&'static str>,
    pub options: &'static [&'static str],
    pub shown_when: Option<(&'static str, &'static [&'static str])>,
    pub check: fn(&str) -> bool,
    /// What the value must be, for an error message (never the value itself).
    pub rule: &'static str,
}

pub const REGION_PATTERN: &str = r"^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$";

fn all(s: &str, f: impl Fn(u8) -> bool) -> bool {
    s.bytes().all(f)
}

fn iam_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'=' | b',' | b'.' | b'@' | b'-')
}

pub fn is_region(s: &str) -> bool {
    // [a-z]{2} (-[a-z]+)+ -[0-9]{1,2}
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() < 3 || s.len() > 32 {
        return false;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    first.len() == 2
        && all(first, |b| b.is_ascii_lowercase())
        && (1..=2).contains(&last.len())
        && all(last, |b| b.is_ascii_digit())
        && parts[1..parts.len() - 1]
            .iter()
            .all(|p| !p.is_empty() && all(p, |b| b.is_ascii_lowercase()))
}

fn is_partition(s: &str) -> bool {
    PARTITIONS.contains(&s)
}

fn is_mode(s: &str) -> bool {
    MODES.contains(&s)
}

fn is_access_key_id(s: &str) -> bool {
    s.len() == 20
        && (s.starts_with("AKIA") || s.starts_with("ASIA"))
        && all(&s[4..], |b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_secret_access_key(s: &str) -> bool {
    s.len() == 40 && all(s, |b| b.is_ascii_alphanumeric() || b == b'/' || b == b'+')
}

pub fn is_role_arn(s: &str) -> bool {
    // arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]{1,512}
    let Some(rest) = s.strip_prefix("arn:aws") else {
        return false;
    };
    let Some((partition_rest, rest)) = rest.split_once(":iam::") else {
        return false;
    };
    if !partition_rest.is_empty() {
        let Some(p) = partition_rest.strip_prefix('-') else {
            return false;
        };
        if !p
            .split('-')
            .all(|x| !x.is_empty() && all(x, |b| b.is_ascii_lowercase()))
        {
            return false;
        }
    }
    let Some((account, rest)) = rest.split_once(":role/") else {
        return false;
    };
    account.len() == 12
        && all(account, |b| b.is_ascii_digit())
        && (1..=512).contains(&rest.len())
        && all(rest, |b| iam_char(b) || b == b'/')
}

fn is_external_id(s: &str) -> bool {
    (2..=1224).contains(&s.len()) && all(s, |b| iam_char(b) || b == b':' || b == b'/')
}

fn is_session_name(s: &str) -> bool {
    (2..=64).contains(&s.len()) && all(s, iam_char)
}

fn is_start_url(s: &str) -> bool {
    // https://<name>.awsapps.com/start, optionally with a trailing slash
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let Some(name) = rest.strip_suffix(".awsapps.com/start") else {
        return false;
    };
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && all(name, |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_account_id(s: &str) -> bool {
    s.len() == 12 && all(s, |b| b.is_ascii_digit())
}

fn is_role_name(s: &str) -> bool {
    (1..=64).contains(&s.len()) && all(s, iam_char)
}

pub const SPECS: &[Spec] = &[
    Spec {
        name: "mode",
        label: "How Lid signs in to AWS",
        kind: FieldKind::Select,
        required: true,
        max_length: 4,
        pattern: Some("^(keys|role|sso)$"),
        options: MODES,
        shown_when: None,
        check: is_mode,
        rule: "keys, role or sso",
    },
    Spec {
        name: "access_key_id",
        label: "Access key ID",
        kind: FieldKind::String,
        required: false,
        max_length: 20,
        pattern: Some("^(AKIA|ASIA)[A-Z0-9]{16}$"),
        options: &[],
        shown_when: Some(("mode", &["keys", "role"])),
        check: is_access_key_id,
        rule: "20 characters starting with AKIA or ASIA",
    },
    Spec {
        name: "secret_access_key",
        label: "Secret access key",
        kind: FieldKind::Secret,
        required: false,
        max_length: 40,
        pattern: Some("^[A-Za-z0-9/+]{40}$"),
        options: &[],
        shown_when: Some(("mode", &["keys", "role"])),
        check: is_secret_access_key,
        rule: "40 characters",
    },
    Spec {
        name: "partition",
        label: "AWS partition (optional, default aws)",
        kind: FieldKind::Select,
        required: false,
        max_length: 10,
        pattern: Some("^(aws|aws-us-gov)$"),
        options: PARTITIONS,
        shown_when: Some(("mode", &["keys"])),
        check: is_partition,
        rule: "aws or aws-us-gov",
    },
    Spec {
        name: "role_arn",
        label: "Role ARN",
        kind: FieldKind::String,
        required: false,
        max_length: 600,
        pattern: Some(r"^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]{1,512}$"),
        options: &[],
        shown_when: Some(("mode", &["role"])),
        check: is_role_arn,
        rule: "an IAM role ARN (arn:aws:iam::<account>:role/<name>)",
    },
    Spec {
        name: "external_id",
        label: "External ID (optional)",
        kind: FieldKind::String,
        required: false,
        max_length: 1224,
        pattern: Some(r"^[A-Za-z0-9_+=,.@:/-]{2,1224}$"),
        options: &[],
        shown_when: Some(("mode", &["role"])),
        check: is_external_id,
        rule: "2 to 1224 characters of letters, digits and _+=,.@:/-",
    },
    Spec {
        name: "session_name",
        label: "Session name (optional, default lid)",
        kind: FieldKind::String,
        required: false,
        max_length: 64,
        pattern: Some(r"^[A-Za-z0-9_+=,.@-]{2,64}$"),
        options: &[],
        shown_when: Some(("mode", &["role"])),
        check: is_session_name,
        rule: "2 to 64 characters of letters, digits and _+=,.@-",
    },
    Spec {
        name: "start_url",
        label: "IAM Identity Center start URL",
        kind: FieldKind::String,
        required: false,
        max_length: 100,
        pattern: Some(r"^https://[a-z0-9][a-z0-9-]{0,62}\.awsapps\.com/start/?$"),
        options: &[],
        shown_when: Some(("mode", &["sso"])),
        check: is_start_url,
        rule: "https://<name>.awsapps.com/start",
    },
    Spec {
        name: "sso_region",
        label: "IAM Identity Center region",
        kind: FieldKind::String,
        required: false,
        max_length: 32,
        pattern: Some(REGION_PATTERN),
        options: &[],
        shown_when: Some(("mode", &["sso"])),
        check: is_region,
        rule: "an AWS region such as us-east-1",
    },
    Spec {
        name: "account_id",
        label: "AWS account ID",
        kind: FieldKind::String,
        required: false,
        max_length: 12,
        pattern: Some("^[0-9]{12}$"),
        options: &[],
        shown_when: Some(("mode", &["sso"])),
        check: is_account_id,
        rule: "12 digits",
    },
    Spec {
        name: "role_name",
        label: "Role (permission set) name",
        kind: FieldKind::String,
        required: false,
        max_length: 64,
        pattern: Some(r"^[A-Za-z0-9_+=,.@-]{1,64}$"),
        options: &[],
        shown_when: Some(("mode", &["sso"])),
        check: is_role_name,
        rule: "1 to 64 characters of letters, digits and _+=,.@-",
    },
];

pub fn metadata_fields() -> Vec<Field> {
    SPECS
        .iter()
        .map(|s| Field {
            name: s.name.into(),
            label: s.label.into(),
            kind: s.kind,
            required: s.required,
            max_length: s.max_length,
            pattern: s.pattern.map(Into::into),
            options: s.options.iter().map(|o| o.to_string()).collect(),
            shown_when: s
                .shown_when
                .map(|(a, b)| (a.into(), b.iter().map(|v| v.to_string()).collect())),
        })
        .collect()
}

pub fn spec(name: &str) -> Option<&'static Spec> {
    SPECS.iter().find(|s| s.name == name)
}

/// Checks one value against its field. The message names the field and the rule, never the value.
pub fn check(name: &str, value: &str) -> Result<(), String> {
    let s = spec(name).ok_or_else(|| format!("unknown field {}", printable_name(name)))?;
    if value.len() > s.max_length as usize || !(s.check)(value) {
        return Err(format!("{}: must be {}", s.name, s.rule));
    }
    Ok(())
}

/// A field name from the input, safe to put in a message.
fn printable_name(name: &str) -> String {
    let n: String = name
        .chars()
        .take(32)
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if n.is_empty() { "(unnamed)".into() } else { n }
}

/// The credential's settings, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Config {
    Keys {
        access_key_id: String,
        secret_access_key: String,
        /// `aws` or `aws-us-gov`: where `GetCallerIdentity` is asked.
        partition: String,
    },
    Role {
        access_key_id: String,
        secret_access_key: String,
        role_arn: String,
        external_id: Option<String>,
        session_name: String,
    },
    Sso(SsoConfig),
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SsoConfig {
    pub start_url: String,
    pub sso_region: String,
    pub account_id: String,
    pub role_name: String,
}

/// Names and values.
pub type Values = Vec<(String, String)>;

pub const DEFAULT_SESSION_NAME: &str = "lid";

/// Which fields each mode takes (beyond `mode`).
fn mode_fields(mode: &str) -> &'static [&'static str] {
    match mode {
        "keys" => &["access_key_id", "secret_access_key", "partition"],
        "role" => &[
            "access_key_id",
            "secret_access_key",
            "role_arn",
            "external_id",
            "session_name",
        ],
        _ => &["start_url", "sso_region", "account_id", "role_name"],
    }
}

fn optional(name: &str) -> bool {
    matches!(name, "external_id" | "session_name" | "partition")
}

impl Config {
    /// From the values a user typed: every name known, every value checked, the fields of the
    /// mode required, no field of another mode. An empty value is the same as an absent one.
    pub fn from_values(values: &[(String, String)]) -> Result<Config, String> {
        let mut map = BTreeMap::new();
        for (k, v) in values {
            spec(k).ok_or_else(|| format!("unknown field {}", printable_name(k)))?;
            if map.insert(k.as_str(), v.as_str()).is_some() {
                return Err(format!("{}: given twice", k));
            }
        }
        map.retain(|_, v| !v.is_empty());
        let mode = *map.get("mode").ok_or("mode: required")?;
        check("mode", mode)?;
        let wanted = mode_fields(mode);
        for (k, v) in &map {
            if *k == "mode" {
                continue;
            }
            if !wanted.contains(k) {
                return Err(format!("{k}: not used with mode {mode}"));
            }
            check(k, v)?;
        }
        for k in wanted {
            if !optional(k) && !map.contains_key(k) {
                return Err(format!("{k}: required with mode {mode}"));
            }
        }
        if map.get("access_key_id").is_some_and(|k| k.starts_with("ASIA")) {
            return Err("access_key_id: temporary (ASIA) keys need a session token, which this credential does not take; use long-term (AKIA) keys, or a role".into());
        }
        let get = |k: &str| map.get(k).map(|v| v.to_string()).unwrap_or_default();
        Ok(match mode {
            "keys" => Config::Keys {
                access_key_id: get("access_key_id"),
                secret_access_key: get("secret_access_key"),
                partition: map
                    .get("partition")
                    .map_or(DEFAULT_PARTITION.to_string(), |v| v.to_string()),
            },
            "role" => Config::Role {
                access_key_id: get("access_key_id"),
                secret_access_key: get("secret_access_key"),
                role_arn: get("role_arn"),
                external_id: map.get("external_id").map(|v| v.to_string()),
                session_name: map
                    .get("session_name")
                    .map_or(DEFAULT_SESSION_NAME.to_string(), |v| v.to_string()),
            },
            _ => Config::Sso(SsoConfig {
                start_url: get("start_url"),
                sso_region: get("sso_region"),
                account_id: get("account_id"),
                role_name: get("role_name"),
            }),
        })
    }

    /// From a stored credential: its non-secret fields and its secrets (the `account_id` a
    /// `keys` or `role` credential shows is the type's own output and is skipped).
    pub fn from_stored(fields: &[(String, String)], secrets: &[(String, String)]) -> Result<Config, String> {
        let mode = fields
            .iter()
            .find(|(k, _)| k == "mode")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let mut values: Vec<(String, String)> = Vec::new();
        for (k, v) in fields.iter().chain(secrets) {
            if k == "account_id" && mode != "sso" {
                continue;
            }
            values.push((k.clone(), v.clone()));
        }
        Config::from_values(&values)
    }

    pub fn mode(&self) -> &'static str {
        match self {
            Config::Keys { .. } => "keys",
            Config::Role { .. } => "role",
            Config::Sso(_) => "sso",
        }
    }

    /// The non-secret fields to store, and the secrets.
    pub fn to_stored(&self) -> (Values, Values) {
        let mut fields = vec![("mode".to_string(), self.mode().to_string())];
        let mut secrets = Vec::new();
        match self {
            Config::Keys {
                access_key_id,
                secret_access_key,
                partition,
            } => {
                fields.push(("access_key_id".into(), access_key_id.clone()));
                fields.push(("partition".into(), partition.clone()));
                secrets.push(("secret_access_key".into(), secret_access_key.clone()));
            }
            Config::Role {
                access_key_id,
                secret_access_key,
                role_arn,
                external_id,
                session_name,
            } => {
                fields.push(("access_key_id".into(), access_key_id.clone()));
                fields.push(("role_arn".into(), role_arn.clone()));
                if let Some(e) = external_id {
                    fields.push(("external_id".into(), e.clone()));
                }
                fields.push(("session_name".into(), session_name.clone()));
                secrets.push(("secret_access_key".into(), secret_access_key.clone()));
            }
            Config::Sso(s) => {
                fields.push(("start_url".into(), s.start_url.clone()));
                fields.push(("sso_region".into(), s.sso_region.clone()));
                fields.push(("account_id".into(), s.account_id.clone()));
                fields.push(("role_name".into(), s.role_name.clone()));
            }
        }
        (fields, secrets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    const AK: &str = "AKIAIOSFODNN7EXAMPLE";
    const SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    #[test]
    fn modes() {
        assert_eq!(
            Config::from_values(&v(&[
                ("mode", "keys"),
                ("access_key_id", AK),
                ("secret_access_key", SK)
            ]))
            .unwrap(),
            Config::Keys {
                access_key_id: AK.into(),
                secret_access_key: SK.into(),
                partition: "aws".into(),
            }
        );
        let gov = Config::from_values(&v(&[
            ("mode", "keys"),
            ("access_key_id", AK),
            ("secret_access_key", SK),
            ("partition", "aws-us-gov"),
        ]))
        .unwrap();
        let (fields, secrets) = gov.to_stored();
        assert_eq!(Config::from_stored(&fields, &secrets).unwrap(), gov);
        // Stored before `partition` existed: the default.
        let old = v(&[("mode", "keys"), ("access_key_id", AK)]);
        assert!(
            matches!(Config::from_stored(&old, &v(&[("secret_access_key", SK)])).unwrap(), Config::Keys { partition, .. } if partition == "aws")
        );
        for mode in ["keys", "role"] {
            let mut values = v(&[
                ("mode", mode),
                ("access_key_id", "ASIAIOSFODNN7EXAMPLE"),
                ("secret_access_key", SK),
            ]);
            if mode == "role" {
                values.push(("role_arn".into(), "arn:aws:iam::123456789012:role/lid".into()));
            }
            let e = Config::from_values(&values).unwrap_err();
            assert!(e.contains("ASIA"), "{e}");
        }
        let role = Config::from_values(&v(&[
            ("mode", "role"),
            ("access_key_id", AK),
            ("secret_access_key", SK),
            ("role_arn", "arn:aws:iam::123456789012:role/lid"),
            ("external_id", ""),
        ]))
        .unwrap();
        let Config::Role {
            session_name,
            external_id,
            ..
        } = &role
        else {
            panic!()
        };
        assert_eq!((session_name.as_str(), external_id), ("lid", &None));
        let (fields, secrets) = role.to_stored();
        assert_eq!(Config::from_stored(&fields, &secrets).unwrap(), role);
        let sso = Config::from_values(&v(&[
            ("mode", "sso"),
            ("start_url", "https://d-1234567890.awsapps.com/start"),
            ("sso_region", "eu-west-1"),
            ("account_id", "123456789012"),
            ("role_name", "PowerUser"),
        ]))
        .unwrap();
        let (fields, secrets) = sso.to_stored();
        assert_eq!(Config::from_stored(&fields, &secrets).unwrap(), sso);
    }

    #[test]
    fn refusals_never_echo_values() {
        let cases: &[&[(&str, &str)]] = &[
            &[],
            &[("mode", "nope")],
            &[("mode", "keys"), ("access_key_id", AK)],
            &[("mode", "keys"), ("access_key_id", SK), ("secret_access_key", SK)],
            &[("mode", "keys"), ("access_key_id", AK), ("secret_access_key", AK)],
            &[
                ("mode", "keys"),
                ("access_key_id", AK),
                ("secret_access_key", SK),
                ("role_arn", "arn:aws:iam::123456789012:role/x"),
            ],
            &[
                ("mode", "keys"),
                ("access_key_id", AK),
                ("secret_access_key", SK),
                ("other", SK),
            ],
            &[("mode", "keys"), ("mode", "keys")],
            &[
                ("mode", "sso"),
                ("start_url", "https://evil.example/start"),
                ("sso_region", "us-east-1"),
                ("account_id", "123456789012"),
                ("role_name", "a"),
            ],
        ];
        for c in cases {
            let e = Config::from_values(&v(c)).unwrap_err();
            assert!(!e.contains(SK) && !e.contains(AK), "{e}");
        }
    }

    #[test]
    fn checks() {
        assert!(is_region("us-east-1") && is_region("us-gov-west-1") && is_region("ap-southeast-12"));
        assert!(
            !is_region("us-east")
                && !is_region("us-east-123")
                && !is_region("US-east-1")
                && !is_region("u-east-1")
                && !is_region("us--1")
        );
        assert!(
            is_role_arn("arn:aws:iam::123456789012:role/a/b/c")
                && is_role_arn("arn:aws-us-gov:iam::123456789012:role/x")
        );
        assert!(
            !is_role_arn("arn:aws:iam::12345678901:role/x")
                && !is_role_arn("arn:aws:iam::123456789012:user/x")
                && !is_role_arn("arn:aws:iam::123456789012:role/")
        );
        assert!(!is_role_arn("arn:aws-:iam::123456789012:role/x") && !is_role_arn("arn:awsx:iam::123456789012:role/x"));
        assert!(is_start_url("https://my-org.awsapps.com/start") && is_start_url("https://d-123.awsapps.com/start/"));
        assert!(
            !is_start_url("https://my-org.awsapps.com.evil.example/start")
                && !is_start_url("http://a.awsapps.com/start")
                && !is_start_url("https://a.b.awsapps.com/start")
        );
    }
}
