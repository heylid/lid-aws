//! The `aws` credential type (lid:credential-type@0.3.0; contract §5 of
//! heylid/lid-system-docs#96 and §4.1 of #117): signs requests to AWS (Bedrock from Lid; any
//! AWS service for the agent's sandbox, through the egress proxy) with SigV4, from access keys, a
//! role assumed with STS, or an IAM Identity Center (SSO) sign-in, and mints the EKS token.
//!
//! The logic is written against [`net::Host`]; the component's exports (wasm32 only) pass the
//! WIT imports in. Nothing here trusts its input: every field is checked again (§1.6), every
//! answer from AWS is size-capped, parsed strictly and never echoed whole (§1.7).

#[allow(dead_code, clippy::all, unsafe_op_in_unsafe_fn)]
mod bindings {
    wit_bindgen::generate!({ path: "../../wit/0.3.0", world: "credential-type" });
}

pub mod fields;
pub mod net;
pub mod redact;
pub mod sigv4;
pub mod sso;
pub mod state;
pub mod sts;
pub mod util;
pub mod xml;

use serde::{Deserialize, Serialize};

pub use bindings::lid::credential_type::types::ErrorKind;
pub use bindings::lid::credential_type::types::{
    AppliesTo, CommandDef, Delivery, DeviceCode, Field, FieldKind, OnResponseResult, OpResult, OperationSpec,
    PayloadHash, Refreshed, Request, ResponseMeta, SandboxKind, Step, StepError, Stored, TypeMetadata,
};
use fields::{Config, SsoConfig};
use net::{Fail, Host};
use redact::Redactor;
use sigv4::Credentials;
use state::{Session, State};

pub const SLUG: &str = "aws";
/// The hosts the type's credentials may reach (contract amendment 3.1): `*` is one DNS label.
///
/// `**.` is one or more labels (WIT 0.3.0): `apply` signs for any AWS API host (the sandbox's
/// requests, contract §4.1); `http-request` may reach them too, though the type only calls STS,
/// OIDC and the SSO portal.
pub const HOST_PATTERNS: &[&str] = &[
    "**.amazonaws.com",
    "**.api.aws",
    // Only so the sign-in link may be shown (amendment 5.3; `*.signin.aws` is what Identity Center answers
    // today, `*.awsapps.com` what AWS's SDK docs show). The type never calls, signs or injects
    // for such a host (`net::send` and `bedrock_target` refuse it), though the host's allow-list
    // for `http-request` and the forward does match it.
    "*.awsapps.com",
    "*.signin.aws",
];
pub const HEADERS: &[&str] = &[
    "authorization",
    "x-amz-date",
    "x-amz-security-token",
    "x-amz-content-sha256",
];
/// Renew temporary keys when they have less than this left (the host's scheduler asks 5 minutes
/// ahead).
pub const RENEW_BEFORE: u64 = 600;
/// The most a continuation may hold (WIT: 16 KiB).
pub const MAX_CONTINUATION: usize = 16 * 1024;
/// The longest an `eks-token` lives (the token's own validity at EKS is 15 minutes).
pub const EKS_TOKEN_SECONDS: u64 = 14 * 60;
/// `apply`: the most headers and header bytes (WIT: 64, 16 KiB).
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: usize = 16 * 1024;

pub fn metadata() -> TypeMetadata {
    TypeMetadata {
        slug: SLUG.into(),
        name: "AWS".into(),
        description: "Signs requests from Lid and from the agent's sandbox with AWS Signature Version 4: from access keys, a role Lid assumes, or an IAM Identity Center sign-in. The credential never enters a sandbox.".into(),
        fields: fields::metadata_fields(),
        commands: vec![
            CommandDef { name: "connect".into(), label: "Connect".into(), applies_to: AppliesTo::New },
            CommandDef { name: "sign_in_again".into(), label: "Sign in again".into(), applies_to: AppliesTo::Existing },
        ],
        host_patterns: HOST_PATTERNS.iter().map(|s| s.to_string()).collect(),
        headers: HEADERS.iter().map(|s| s.to_string()).collect(),
        body_hash: true,
        delivery: Delivery::Proxy,
        on_response: false,
        operations: vec![OperationSpec {
            name: EKS_TOKEN.into(),
            fields: vec![
                Field {
                    name: "cluster".into(),
                    label: "EKS cluster name".into(),
                    kind: FieldKind::String,
                    required: true,
                    max_length: 100,
                    pattern: Some(CLUSTER_PATTERN.into()),
                    options: vec![],
                    shown_when: None,
                },
                Field {
                    name: "region".into(),
                    label: "The cluster's region".into(),
                    kind: FieldKind::String,
                    required: true,
                    max_length: 32,
                    pattern: Some(fields::REGION_PATTERN.into()),
                    options: vec![],
                    shown_when: None,
                },
            ],
            sandbox: true,
        }],
        sandbox: Some(SandboxKind::Aws),
    }
}

pub const EKS_TOKEN: &str = "eks-token";
pub const CLUSTER_PATTERN: &str = r"^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$";

fn redactor(cfg: Option<&Config>, state: Option<&State>) -> Redactor {
    let mut r = Redactor::default();
    if let Some(Config::Keys { secret_access_key, .. } | Config::Role { secret_access_key, .. }) = cfg {
        r.add(secret_access_key);
    }
    if let Some(st) = state {
        add_state(&mut r, st);
    }
    r
}

fn add_state(r: &mut Redactor, st: &State) {
    if let Some(s) = &st.session {
        r.add(&s.secret_access_key);
        r.add(&s.session_token);
    }
    if let Some(s) = &st.sso {
        r.add(&s.client_secret);
        r.add(&s.access_token);
        if let Some(t) = &s.refresh_token {
            r.add(t);
        }
    }
}

fn base_creds(cfg: &Config) -> Option<Credentials> {
    match cfg {
        Config::Keys {
            access_key_id,
            secret_access_key,
            ..
        }
        | Config::Role {
            access_key_id,
            secret_access_key,
            ..
        } => Some(Credentials {
            access_key_id: access_key_id.clone(),
            secret_access_key: secret_access_key.clone(),
            session_token: None,
        }),
        Config::Sso(_) => None,
    }
}

fn session_creds(s: &Session) -> Credentials {
    Credentials {
        access_key_id: s.access_key_id.clone(),
        secret_access_key: s.secret_access_key.clone(),
        session_token: Some(s.session_token.clone()),
    }
}

/// What a `device-code` step carries until the sign-in is done: sealed by the host (§1.8).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Continuation {
    v: u8,
    command: String,
    sso: SsoConfig,
    client_id: String,
    client_secret: String,
    client_expires_at: u64,
    device_code: String,
    expires_at: u64,
}

// ---- commands ----

/// An error step for what the user gave or AWS refusing it (`type_error`, 422).
fn refused(message: impl Into<String>) -> Step {
    Step::Error(StepError {
        kind: ErrorKind::Refused,
        message: message.into(),
    })
}

/// A failure as a step (amendment 5.2): `Auth` and `Refused` are the user's to fix; `Other` is the
/// provider's (unreachable, throttling, failing, an answer the type can't read).
fn fail_step(f: Fail) -> Step {
    let kind = match &f {
        Fail::Auth(_) | Fail::Refused(_) => ErrorKind::Refused,
        Fail::Other(_) => ErrorKind::Provider,
    };
    Step::Error(StepError {
        kind,
        message: f.message(),
    })
}

pub fn command<H: Host>(
    h: &mut H,
    name: &str,
    input: &[(String, String)],
    existing: Option<&Stored>,
    continuation: Option<&[u8]>,
) -> Step {
    match (name, continuation) {
        ("connect" | "sign_in_again", Some(c)) => poll(h, name, existing, c),
        ("connect", None) => {
            if existing.is_some() {
                return refused("connect is for a new credential");
            }
            if input.is_empty() {
                return Step::Form((fields::metadata_fields(), Vec::new()));
            }
            match Config::from_values(input) {
                Ok(cfg) => start(h, name, cfg),
                Err(e) => refused(e),
            }
        }
        ("sign_in_again", None) => {
            let Some(existing) = existing else {
                return refused("sign_in_again is for an existing credential");
            };
            if !input.is_empty() {
                return refused("sign_in_again takes no values");
            }
            match Config::from_stored(&existing.fields, &existing.secrets) {
                Ok(cfg) => start(h, name, cfg),
                Err(e) => refused(format!("the stored credential is invalid ({e}); connect it again")),
            }
        }
        _ => refused("unknown command"),
    }
}

fn start<H: Host>(h: &mut H, command: &str, cfg: Config) -> Step {
    let red = redactor(Some(&cfg), None);
    let res = match &cfg {
        Config::Keys { .. } => connect_keys(h, &red, &cfg),
        Config::Role { .. } => connect_role(h, &red, &cfg),
        Config::Sso(sso) => return start_sso(h, &red, command, sso),
    };
    res.unwrap_or_else(fail_step)
}

fn stored(cfg: &Config, account: Option<String>, state: &State, expires_at: Option<u64>) -> Result<Stored, Fail> {
    let (mut fields, secrets) = cfg.to_stored();
    if let Some(a) = account
        && !matches!(cfg, Config::Sso(_))
    {
        fields.push(("account_id".into(), a));
    }
    let state = state.encode().map_err(|e| Fail::Other(e.into()))?;
    Ok(Stored {
        secrets,
        fields,
        state,
        expires_at,
    })
}

fn connect_keys<H: Host>(h: &mut H, red: &Redactor, cfg: &Config) -> Result<Step, Fail> {
    let Config::Keys { partition, .. } = cfg else {
        unreachable!()
    };
    let creds = base_creds(cfg).expect("keys");
    let account = sts::caller_account(h, red, &creds, &sts::endpoint(partition).map_err(Fail::Refused)?)?;
    Ok(Step::Store(stored(
        cfg,
        Some(account),
        &State {
            v: 1,
            ..State::default()
        },
        None,
    )?))
}

fn assume<H: Host>(h: &mut H, red: &Redactor, cfg: &Config) -> Result<Session, Fail> {
    let Config::Role {
        role_arn,
        external_id,
        session_name,
        ..
    } = cfg
    else {
        unreachable!()
    };
    sts::assume_role(
        h,
        red,
        &base_creds(cfg).expect("role"),
        role_arn,
        external_id.as_deref(),
        session_name,
    )
}

fn connect_role<H: Host>(h: &mut H, red: &Redactor, cfg: &Config) -> Result<Step, Fail> {
    let Config::Role { role_arn, .. } = cfg else {
        unreachable!()
    };
    let session = assume(h, red, cfg)?;
    let mut red2 = redactor(Some(cfg), None);
    red2.add(&session.secret_access_key);
    red2.add(&session.session_token);
    let ep = sts::endpoint(sts::partition_of_arn(role_arn)).map_err(Fail::Refused)?;
    let account = sts::caller_account(h, &red2, &session_creds(&session), &ep)?;
    let expires_at = session.expires_at;
    let state = State {
        v: 1,
        session: Some(session),
        sso: None,
    };
    Ok(Step::Store(stored(cfg, Some(account), &state, Some(expires_at))?))
}

fn start_sso<H: Host>(h: &mut H, red: &Redactor, command: &str, sso: &SsoConfig) -> Step {
    let run = |h: &mut H| -> Result<Step, Fail> {
        let client = sso::register_client(h, red, &sso.sso_region)?;
        let mut red = Redactor::default();
        red.add(&client.secret);
        let d = sso::start_device(h, &red, &sso.sso_region, &client, &sso.start_url)?;
        let cont = Continuation {
            v: 1,
            command: command.into(),
            sso: sso.clone(),
            client_id: client.id,
            client_secret: client.secret,
            client_expires_at: client.expires_at,
            device_code: d.device_code,
            expires_at: h.now() + d.expires_in_s as u64,
        };
        let continuation =
            serde_json::to_vec(&cont).map_err(|_| Fail::Other("the sign-in can't be continued".into()))?;
        if continuation.len() > MAX_CONTINUATION {
            return Err(Fail::Other(
                "IAM Identity Center's answer is too large to continue the sign-in".into(),
            ));
        }
        Ok(Step::DeviceCode(DeviceCode {
            user_code: d.user_code,
            verification_url: d.verification_url,
            interval_s: d.interval_s,
            expires_in_s: d.expires_in_s,
            continuation,
        }))
    };
    run(h).unwrap_or_else(fail_step)
}

fn poll<H: Host>(h: &mut H, command: &str, existing: Option<&Stored>, continuation: &[u8]) -> Step {
    const INVALID: &str = "this sign-in is no longer valid; start again";
    if continuation.len() > MAX_CONTINUATION {
        return refused(INVALID);
    }
    let Ok(c) = serde_json::from_slice::<Continuation>(continuation) else {
        return refused(INVALID);
    };
    let cfg = Config::Sso(c.sso.clone());
    let revalidated = Config::from_values(&cfg.to_stored().0);
    if c.v != 1 || c.command != command || revalidated.as_ref() != Ok(&cfg) {
        return refused(INVALID);
    }
    // The continuation belongs to this call: `connect` has no credential yet; `sign_in_again`'s
    // must be the credential the sign-in started from.
    let bound = match (command, existing) {
        ("connect", None) => true,
        ("sign_in_again", Some(e)) => Config::from_stored(&e.fields, &e.secrets).as_ref() == Ok(&cfg),
        _ => false,
    };
    if !bound {
        return refused(INVALID);
    }
    let now = h.now();
    if now >= c.expires_at || now >= c.client_expires_at {
        return refused("the sign-in code expired; start again");
    }
    let client = sso::Client {
        id: c.client_id,
        secret: c.client_secret,
        expires_at: c.client_expires_at,
    };
    let mut red = Redactor::default();
    red.add(&client.secret);
    red.add(&c.device_code);
    let run = |h: &mut H| -> Result<Step, Fail> {
        let tokens = match sso::poll_device(h, &red, &c.sso.sso_region, &client, &c.device_code)? {
            sso::Poll::Pending => return Ok(Step::Pending(false)),
            sso::Poll::SlowDown => return Ok(Step::Pending(true)),
            sso::Poll::Done(t) => t,
        };
        let mut red = red;
        red.add(&tokens.access_token);
        if let Some(r) = &tokens.refresh_token {
            red.add(r);
        }
        let session = sso::role_credentials(
            h,
            &red,
            &c.sso.sso_region,
            &tokens.access_token,
            &c.sso.account_id,
            &c.sso.role_name,
        )?;
        red.add(&session.secret_access_key);
        red.add(&session.session_token);
        let ep = sts::regional(&c.sso.sso_region).map_err(Fail::Refused)?;
        let account = sts::caller_account(h, &red, &session_creds(&session), &ep)?;
        if account != c.sso.account_id {
            return Err(Fail::Refused("the role's credentials are for another account".into()));
        }
        let expires_at = session.expires_at;
        let state = State {
            v: 1,
            session: Some(session),
            sso: Some(state::Sso {
                client_id: client.id.clone(),
                client_secret: client.secret.clone(),
                client_expires_at: client.expires_at,
                access_token: tokens.access_token,
                access_token_expires_at: tokens.expires_at,
                refresh_token: tokens.refresh_token,
            }),
        };
        Ok(Step::Store(stored(&cfg, None, &state, Some(expires_at))?))
    };
    run(h).unwrap_or_else(fail_step)
}

// ---- refresh ----

pub fn refresh<H: Host>(h: &mut H, current: &Stored) -> Refreshed {
    let cfg = match Config::from_stored(&current.fields, &current.secrets) {
        Ok(c) => c,
        Err(_) => return Refreshed::NeedsReauth("the stored credential is invalid; connect it again".into()),
    };
    let st = match State::decode(&current.state) {
        Ok(s) => s,
        Err(_) => return Refreshed::NeedsReauth("the stored credential is invalid; connect it again".into()),
    };
    let now = h.now();
    if matches!(cfg, Config::Keys { .. }) || st.session.as_ref().is_some_and(|s| s.expires_at > now + RENEW_BEFORE) {
        return Refreshed::Unchanged;
    }
    let red = redactor(Some(&cfg), Some(&st));
    let res = match &cfg {
        Config::Role { .. } => assume(h, &red, &cfg).map(|s| State {
            v: 1,
            session: Some(s),
            sso: None,
        }),
        Config::Sso(sso) => refresh_sso(h, &red, sso, st),
        Config::Keys { .. } => unreachable!(),
    };
    let res = res.and_then(|st| {
        let exp = st.session.as_ref().map(|s| s.expires_at);
        stored(&cfg, None, &st, exp)
    });
    match res {
        Ok(mut s) => {
            // Keep the account id the credential shows.
            if let Some(a) = current.fields.iter().find(|(k, _)| k == "account_id")
                && !s.fields.iter().any(|(k, _)| k == "account_id")
            {
                s.fields.push(a.clone());
            }
            Refreshed::New(s)
        }
        Err(Fail::Auth(m) | Fail::Refused(m)) => {
            // The host keeps no reason with its `needs_reauth`, so log it (redacted, like the
            // `failed` arm's): if a change to the refresh request made AWS answer 4xx to every
            // SSO credential, the code in this line is what diagnoses it.
            let m = red.clean(&m, 500);
            h.log(&format!("refresh needs sign-in: {m}"));
            Refreshed::NeedsReauth(m)
        }
        Err(Fail::Other(m)) => {
            // Transient: the host keeps the stored credential and retries with backoff; `apply`
            // refuses once the keys expire.
            let m = red.clean(&m, 500);
            h.log(&format!("refresh failed: {m}"));
            Refreshed::Failed(m)
        }
    }
}

fn refresh_sso<H: Host>(h: &mut H, red: &Redactor, sso: &SsoConfig, st: State) -> Result<State, Fail> {
    const SIGN_IN: &str = "the IAM Identity Center sign-in has expired; sign in again";
    let Some(mut tokens) = st.sso else {
        return Err(Fail::Auth(SIGN_IN.into()));
    };
    let now = h.now();
    if tokens.access_token_expires_at <= now + 60 {
        let client = sso::Client {
            id: tokens.client_id.clone(),
            secret: tokens.client_secret.clone(),
            expires_at: tokens.client_expires_at,
        };
        let Some(refresh) = tokens.refresh_token.clone().filter(|_| client.expires_at > now) else {
            return Err(Fail::Auth(SIGN_IN.into()));
        };
        let t = sso::refresh_token(h, red, &sso.sso_region, &client, &refresh)?;
        tokens.access_token = t.access_token;
        tokens.access_token_expires_at = t.expires_at;
        tokens.refresh_token = t.refresh_token;
    }
    let mut red2 = Redactor::default();
    red2.add(&tokens.access_token);
    let session = sso::role_credentials(
        h,
        &red2,
        &sso.sso_region,
        &tokens.access_token,
        &sso.account_id,
        &sso.role_name,
    )?;
    Ok(State {
        v: 1,
        session: Some(session),
        sso: Some(tokens),
    })
}

// ---- apply ----

/// An AWS API host: one or more labels under `amazonaws.com` or `api.aws` (the type's `**.`
/// patterns). The sign-in hosts (`*.awsapps.com`, `*.signin.aws`) are never signed for.
pub fn is_aws_host(host: &str) -> bool {
    [".amazonaws.com", ".api.aws"]
        .iter()
        .any(|s| host.strip_suffix(s).is_some_and(|rest| !rest.is_empty()))
}

/// The signing service and region of a Bedrock host, for a request that comes without a scope
/// (Lid's own calls through the forward).
pub fn bedrock_target(host: &str) -> Option<(&'static str, String)> {
    let rest = host.strip_suffix(".amazonaws.com")?;
    let region = rest
        .strip_prefix("bedrock-runtime.")
        .or_else(|| rest.strip_prefix("bedrock."))?;
    fields::is_region(region).then(|| ("bedrock", region.to_string()))
}

/// The keys to sign with, and when they stop working (a session's expiry).
fn signing_credentials<H: Host>(h: &H, current: &Stored) -> Result<(Credentials, Option<u64>), String> {
    let cfg = Config::from_stored(&current.fields, &current.secrets)
        .map_err(|e| format!("the stored credential is invalid ({e})"))?;
    let st = State::decode(&current.state).map_err(String::from)?;
    match &cfg {
        Config::Keys { .. } => Ok((base_creds(&cfg).expect("keys"), None)),
        Config::Role { .. } | Config::Sso(_) => {
            let s = st.session.as_ref().ok_or("the credential has no AWS session yet")?;
            if s.expires_at <= h.now() {
                return Err("the credential's AWS session has expired".into());
            }
            Ok((session_creds(s), Some(s.expires_at)))
        }
    }
}

/// Signs any request on `**.amazonaws.com` and `**.api.aws` (contract §4.1): the headers given
/// (lower-case names, the outgoing values), the scope the client chose (Bedrock's, when there is
/// none), and the payload hash or unsigned literal. S3 is canonicalized as S3 (one encoding, no
/// normalization); everything else double-encoded. Returns `authorization`, `x-amz-date` and,
/// for temporary keys, `x-amz-security-token`. The caller (lid-credentials) strips the client's
/// own versions of those before; one given here is refused.
pub fn apply<H: Host>(h: &mut H, req: &Request, current: &Stored) -> Result<Vec<(String, String)>, String> {
    // The most permissive parse first, for the host (and so the scope); the strict one follows
    // for every service but S3.
    let first = sigv4::parse_url(&req.url, sigv4::PathMode::Verbatim).map_err(String::from)?;
    if !is_aws_host(&first.host) {
        return Err("this credential signs requests to AWS API hosts only".into());
    }
    let (service, region) = match &req.scope {
        Some(s) => (s.service.clone(), s.region.clone()),
        None => bedrock_target(&first.host)
            .map(|(s, r)| (s.to_string(), r))
            .ok_or("the request has no signing scope")?,
    };
    if !sigv4::scope_word_ok(&region, 32) || !sigv4::scope_word_ok(&service, 64) {
        return Err("the signing scope is malformed".into());
    }
    let url = sigv4::parse_url(&req.url, sigv4::PathMode::of_service(&service)).map_err(String::from)?;
    let payload: &str = match &req.payload {
        PayloadHash::Sha256(s) if sigv4::is_sha256_hex(s) => s,
        PayloadHash::Sha256(_) => return Err("the body hash is not lower-case hex SHA-256".into()),
        PayloadHash::Literal(l) if sigv4::PAYLOAD_LITERALS.contains(&l.as_str()) => l,
        PayloadHash::Literal(_) => return Err("the payload literal is not one that may be signed".into()),
    };
    if req.headers.len() > MAX_HEADERS
        || req.headers.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > MAX_HEADER_BYTES
    {
        return Err("too many headers to sign".into());
    }
    let mut extra: Vec<(&str, &str)> = Vec::new();
    let mut seen_content_sha = false;
    for (name, value) in &req.headers {
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err("a header value has a line break".into());
        }
        match name.as_str() {
            // The signer adds `host` itself, from the URL: the one given must agree with it.
            "host" if *value == url.host => continue,
            "host" => return Err("the host header differs from the URL's host".into()),
            "authorization" | "x-amz-date" | "x-amz-security-token" => {
                return Err("a header the signature sets is given".into());
            }
            "x-amz-content-sha256" if value != payload || seen_content_sha => {
                return Err("x-amz-content-sha256 differs from the payload hash or is repeated".into());
            }
            _ => {}
        }
        seen_content_sha |= name == "x-amz-content-sha256";
        extra.push((name, value));
    }
    let (creds, _) = signing_credentials(h, current)?;
    let signed = sigv4::sign(
        &sigv4::Request {
            method: &req.method,
            url: &url,
            path: sigv4::PathMode::of_service(&service),
            payload,
            region: &region,
            service: &service,
            time: h.now(),
            extra_headers: &extra,
        },
        &creds,
    )?;
    let mut headers = vec![
        ("authorization".to_string(), signed.authorization),
        ("x-amz-date".to_string(), signed.amz_date),
    ];
    if let Some(t) = creds.session_token {
        headers.push(("x-amz-security-token".to_string(), t));
    }
    Ok(headers)
}

// ---- operations ----

fn op_refused(message: impl Into<String>) -> StepError {
    StepError {
        kind: ErrorKind::Refused,
        message: message.into(),
    }
}

/// A named action with the real credential (#117 contract §1.3). Only `eks-token` today.
pub fn operation<H: Host>(
    h: &mut H,
    current: &Stored,
    name: &str,
    input: &[(String, String)],
) -> Result<OpResult, StepError> {
    match name {
        EKS_TOKEN => eks_token(h, current, input),
        _ => Err(op_refused("unknown operation")),
    }
}

/// The input of an operation: exactly the named fields, each once, in the order of `names`.
fn exact_input<'a>(input: &'a [(String, String)], names: &[&str]) -> Result<Vec<&'a str>, StepError> {
    let bad = || op_refused(format!("the input is exactly {}", names.join(", ")));
    if input.len() != names.len() {
        return Err(bad());
    }
    names
        .iter()
        .map(|n| {
            let mut found = input.iter().filter(|(k, _)| k == n);
            match (found.next(), found.next()) {
                (Some((_, v)), None) => Ok(v.as_str()),
                _ => Err(bad()),
            }
        })
        .collect()
}

fn is_cluster_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=100).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

/// The EKS bearer token (`aws eks get-token`'s): a query-signed
/// `GET https://sts.<region>.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15` with
/// `x-k8s-aws-id: <cluster>` signed and `X-Amz-Expires=60`, as `k8s-aws-v1.` and the URL in
/// unpadded URL-safe base64. No network. It is handed out for 14 minutes, or until the
/// credential's session ends if that is sooner (the host caps a sandbox operation at an hour).
fn eks_token<H: Host>(h: &mut H, current: &Stored, input: &[(String, String)]) -> Result<OpResult, StepError> {
    let v = exact_input(input, &["cluster", "region"])?;
    let (cluster, region) = (v[0], v[1]);
    if !is_cluster_name(cluster) {
        return Err(op_refused(
            "cluster: must be 1 to 100 letters, digits, - and _, starting with a letter or digit",
        ));
    }
    if !fields::is_region(region) {
        return Err(op_refused("region: must be an AWS region"));
    }
    let (creds, session_end) = signing_credentials(h, current).map_err(op_refused)?;
    let now = h.now();
    let host = format!("sts.{region}.amazonaws.com");
    let url = sigv4::presign_get(
        &sigv4::Presign {
            host: &host,
            query: "Action=GetCallerIdentity&Version=2011-06-15",
            header: Some(("x-k8s-aws-id", cluster)),
            region,
            service: "sts",
            time: now,
            expires: 60,
        },
        &creds,
    )
    .map_err(op_refused)?;
    let expires_at = (now + EKS_TOKEN_SECONDS).min(session_end.unwrap_or(u64::MAX));
    Ok(OpResult {
        values: vec![(
            "token".into(),
            format!("k8s-aws-v1.{}", util::base64url_nopad(url.as_bytes())),
        )],
        expires_at: Some(expires_at),
    })
}

pub fn on_response(_meta: &ResponseMeta) -> OnResponseResult {
    OnResponseResult::Allow
}

// ---- the component's exports ----

#[cfg(target_arch = "wasm32")]
mod component {
    use super::bindings::lid::credential_type::host;
    use super::*;

    struct Wasm;

    impl Host for Wasm {
        fn http(&mut self, req: net::HttpReq) -> Result<net::HttpResp, String> {
            host::http_request(&host::HttpReq {
                method: req.method,
                url: req.url,
                headers: req.headers,
                body: req.body,
            })
            .map(|r| net::HttpResp {
                status: r.status,
                headers: r.headers,
                body: r.body,
            })
        }
        fn now(&self) -> u64 {
            host::now()
        }
        fn log(&mut self, line: &str) {
            host::log(line)
        }
    }

    struct Component;

    impl bindings::Guest for Component {
        fn metadata() -> TypeMetadata {
            super::metadata()
        }
        fn command(
            name: String,
            input: Vec<(String, String)>,
            existing: Option<Stored>,
            continuation: Option<Vec<u8>>,
        ) -> Step {
            super::command(&mut Wasm, &name, &input, existing.as_ref(), continuation.as_deref())
        }
        fn refresh(current: Stored) -> Refreshed {
            super::refresh(&mut Wasm, &current)
        }
        fn apply(req: Request, current: Stored) -> Result<Vec<(String, String)>, String> {
            super::apply(&mut Wasm, &req, &current)
        }
        fn operation(current: Stored, name: String, input: Vec<(String, String)>) -> Result<OpResult, StepError> {
            super::operation(&mut Wasm, &current, &name, &input)
        }
        fn on_response(meta: ResponseMeta) -> OnResponseResult {
            super::on_response(&meta)
        }
    }

    bindings::export!(Component with_types_in bindings);
}
