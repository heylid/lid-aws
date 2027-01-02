//! The `aws` type, run as a component through the harness (typehost's linker and limits) against
//! fake STS and IAM Identity Center answers, and checked against `aws-sigv4`.
//!
//! Needs the built component: `scripts/build.sh` (or `$LID_AWS_WASM`).

use std::{
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, UNIX_EPOCH},
};

use aws::state::{Session, State};
use aws::util::{amz_datetime, base64, sha256_hex};
use lid_aws_harness::{
    AppliesTo, ErrorKind, Harness, HttpReq, HttpResp, Net, OnResponseResult, PayloadHash, Refreshed, Request,
    ResponseMeta, Step, StepError, Stored, Trace, aws_component, user_message,
};

const NOW: u64 = 1_765_000_000;
const AK: &str = "AKIAIOSFODNN7EXAMPLE";
const SK: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const TMP_AK: &str = "ASIAIOSFODNN7TEMPKEY";
const TMP_SK: &str = "tmpSecretKeyXUtnFEMI/K7MDENG+bPxRfiCYTMP";
const TMP_TOKEN: &str = "FwoGZXIvYXdzEBYaDHhBTEXAMPLESESSIONTOKEN/abc+def==";
const ROLE: &str = "arn:aws:iam::123456789012:role/lid-bedrock";
const ACCOUNT: &str = "123456789012";
const START_URL: &str = "https://d-1234567890.awsapps.com/start";
const CLIENT_SECRET: &str = "eyJraWQiOiJrZXktMTU2NDAyODA5OSIsImFsZyI6IkhTMzg0In0.CLIENTSECRET";
const DEVICE_CODE: &str = "devicecode-8acda6a2-9e1d-4bbf-SECRETDEVICE";
const ACCESS_TOKEN: &str = "aoaAAAAAGlQACCESSTOKENSECRET";
const REFRESH_TOKEN: &str = "aorAAAAAGlQREFRESHTOKENSECRET";

/// Every secret a test uses: none may appear in a step's error, a refresh's message or a log.
const SECRETS: &[&str] = &[
    SK,
    TMP_SK,
    TMP_TOKEN,
    CLIENT_SECRET,
    DEVICE_CODE,
    ACCESS_TOKEN,
    REFRESH_TOKEN,
];

fn harness() -> &'static Harness {
    static H: OnceLock<Harness> = OnceLock::new();
    H.get_or_init(|| {
        let path = aws_component();
        Harness::load(&path).unwrap_or_else(|e| panic!("{}: {e:#} (build it with scripts/build.sh)", path.display()))
    })
}

fn v(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
}

fn rfc3339(secs: u64) -> String {
    let d = amz_datetime(secs);
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &d[0..4],
        &d[4..6],
        &d[6..8],
        &d[9..11],
        &d[11..13],
        &d[13..15]
    )
}

fn ok(body: &str) -> Result<HttpResp, String> {
    Ok(HttpResp {
        status: 200,
        headers: vec![],
        body: body.as_bytes().to_vec(),
    })
}

fn status(code: u16, body: &str) -> Result<HttpResp, String> {
    Ok(HttpResp {
        status: code,
        headers: vec![("content-type".into(), "text/xml".into())],
        body: body.as_bytes().to_vec(),
    })
}

fn assume_role_xml(expires: u64) -> String {
    format!(
        "<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleResult><Credentials>\
         <AccessKeyId>{TMP_AK}</AccessKeyId><SecretAccessKey>{TMP_SK}</SecretAccessKey><SessionToken>{TMP_TOKEN}</SessionToken>\
         <Expiration>{}</Expiration></Credentials><AssumedRoleUser><Arn>{ROLE}/lid</Arn></AssumedRoleUser></AssumeRoleResult></AssumeRoleResponse>",
        rfc3339(expires)
    )
}

fn caller_xml() -> String {
    format!(
        "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::{ACCOUNT}:user/x</Arn><UserId>AIDA</UserId><Account>{ACCOUNT}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>"
    )
}

fn sts_error(code: &str, message: &str) -> String {
    format!(
        "<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error><RequestId>1</RequestId></ErrorResponse>"
    )
}

/// A fake network answering by URL; it records every request (the harness records them too).
type Route = Box<dyn FnMut(&HttpReq) -> Option<Result<HttpResp, String>> + Send>;

fn net(mut routes: Vec<Route>) -> Net {
    Net::new(move |req| {
        for r in routes.iter_mut() {
            if let Some(resp) = r(req) {
                return resp;
            }
        }
        panic!("unexpected request {} {}", req.method, req.url)
    })
}

fn route(
    prefix: &'static str,
    body_has: &'static str,
    resp: impl Fn() -> Result<HttpResp, String> + Send + 'static,
) -> Route {
    Box::new(move |req: &HttpReq| {
        (req.url.starts_with(prefix) && String::from_utf8_lossy(&req.body).contains(body_has)).then(&resp)
    })
}

fn no_net() -> Net {
    net(vec![])
}

fn assert_clean(text: &str) {
    for s in SECRETS {
        assert!(!text.contains(s), "a secret leaked: {text}");
        assert!(
            !text.contains(&base64(s.as_bytes())),
            "a secret leaked (base64): {text}"
        );
    }
}

fn assert_trace_clean(t: &Trace) {
    for l in &t.logs {
        assert_clean(l);
    }
}

fn keys_stored() -> Stored {
    Stored {
        secrets: v(&[("secret_access_key", SK)]),
        fields: v(&[("mode", "keys"), ("access_key_id", AK), ("account_id", ACCOUNT)]),
        state: vec![],
        expires_at: None,
    }
}

fn role_stored(expires: u64) -> Stored {
    let state = State {
        v: 1,
        session: Some(Session {
            access_key_id: TMP_AK.into(),
            secret_access_key: TMP_SK.into(),
            session_token: TMP_TOKEN.into(),
            expires_at: expires,
        }),
        sso: None,
    };
    Stored {
        secrets: v(&[("secret_access_key", SK)]),
        fields: v(&[
            ("mode", "role"),
            ("access_key_id", AK),
            ("role_arn", ROLE),
            ("session_name", "lid"),
            ("account_id", ACCOUNT),
        ]),
        state: state.encode().unwrap(),
        expires_at: Some(expires),
    }
}

// ---- metadata ----

#[test]
fn metadata_is_the_contracts() {
    let (m, _) = harness().metadata().unwrap();
    assert_eq!(m.slug, "aws");
    assert_eq!(
        m.host_patterns,
        vec!["**.amazonaws.com", "**.api.aws", "*.awsapps.com", "*.signin.aws"]
    );
    assert_eq!(m.sandbox, Some(lid_aws_harness::SandboxKind::Aws));
    assert_eq!(m.operations.len(), 1);
    let op = &m.operations[0];
    assert_eq!(op.name, "eks-token");
    assert!(op.sandbox);
    let names: Vec<&str> = op.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["cluster", "region"]);
    for f in &op.fields {
        regex::Regex::new(f.pattern.as_deref().unwrap()).unwrap();
    }
    assert!(!m.on_response);
    assert_eq!(
        m.headers,
        vec![
            "authorization",
            "x-amz-date",
            "x-amz-security-token",
            "x-amz-content-sha256"
        ]
    );
    assert!(m.body_hash);
    let cmds: Vec<(&str, AppliesTo)> = m.commands.iter().map(|c| (c.name.as_str(), c.applies_to)).collect();
    assert_eq!(
        cmds,
        vec![("connect", AppliesTo::New), ("sign_in_again", AppliesTo::Existing)]
    );
    let names: Vec<&str> = m.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "mode",
            "access_key_id",
            "secret_access_key",
            "partition",
            "role_arn",
            "external_id",
            "session_name",
            "start_url",
            "sso_region",
            "account_id",
            "role_name"
        ]
    );
    for f in &m.fields {
        assert!(f.name.len() <= 32 && f.name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        let p = f.pattern.as_deref().expect("every field has a pattern");
        regex::Regex::new(p).unwrap_or_else(|e| panic!("{}: {e}", f.name));
    }
    let secret: Vec<&str> = m
        .fields
        .iter()
        .filter(|f| f.kind == lid_aws_harness::FieldKind::Secret)
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(secret, ["secret_access_key"]);
}

/// The host checks a field with its pattern and length; the type checks it again by hand. The two
/// must agree.
#[test]
fn hand_written_checks_agree_with_the_patterns() {
    let (m, _) = harness().metadata().unwrap();
    let samples: Vec<String> = {
        let mut s: Vec<String> = [
            "",
            "keys",
            "role",
            "sso",
            "KEYS",
            "keys ",
            AK,
            "ASIAIOSFODNN7EXAMPLE",
            "AKIAIOSFODNN7EXAMPL",
            "AKIAiosfodnn7EXAMPLE",
            "ABIAIOSFODNN7EXAMPLE",
            SK,
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKE",
            "wJalrXUtnFEMI/K7MDENG-bPxRfiCYEXAMPLEKEY",
            ROLE,
            "arn:aws-us-gov:iam::123456789012:role/a/b",
            "arn:aws-cn:iam::123456789012:role/x",
            "arn:aws:iam::12345678901:role/x",
            "arn:aws:iam::123456789012:role/",
            "arn:aws:iam::123456789012:user/x",
            "arn:aws-:iam::123456789012:role/x",
            "arn:aws--x:iam::123456789012:role/x",
            "arn:aws:iam::123456789012:role/é",
            "ab",
            "a",
            "x:y/z@w",
            "a b",
            "lid",
            "my-session.1",
            START_URL,
            "https://d-1234567890.awsapps.com/start/",
            "https://D-1.awsapps.com/start",
            "https://-a.awsapps.com/start",
            "https://a.awsapps.com/start#/",
            "http://a.awsapps.com/start",
            "https://a.b.awsapps.com/start",
            "https://evil.example/start",
            "us-east-1",
            "us-gov-west-1",
            "ap-southeast-12",
            "us-east-123",
            "us-east",
            "u-east-1",
            "US-east-1",
            "us--1",
            "us-east-1 ",
            ACCOUNT,
            "12345678901",
            "1234567890123",
            "12345678901a",
            "PowerUser",
            "Power User",
            "a@b.c",
            "\u{0}",
            "é",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        s.push("a".repeat(64));
        s.push("a".repeat(65));
        s.push("x".repeat(1224));
        s.push("x".repeat(1225));
        s.push(format!("arn:aws:iam::123456789012:role/{}", "a".repeat(512)));
        s.push(format!("arn:aws:iam::123456789012:role/{}", "a".repeat(513)));
        s.push(format!("https://{}.awsapps.com/start", "a".repeat(63)));
        s.push(format!("https://{}.awsapps.com/start", "a".repeat(64)));
        s
    };
    for f in &m.fields {
        let re = regex::Regex::new(f.pattern.as_deref().unwrap()).unwrap();
        for sample in &samples {
            let host = re.is_match(sample)
                && sample.len() <= f.max_length as usize
                && (f.options.is_empty() || f.options.contains(sample));
            let typ = aws::fields::check(&f.name, sample).is_ok();
            assert_eq!(host, typ, "field {} on {sample:?}", f.name);
        }
    }
}

// ---- apply ----

fn reference_sign(
    method: &str,
    url: &str,
    hash: &str,
    ak: &str,
    sk: &str,
    token: Option<&str>,
    region: &str,
) -> Vec<(String, String)> {
    let mut h = reference(method, url, hash, (ak, sk, token), region, "bedrock");
    h.sort();
    h
}

const BEDROCK_REQUESTS: &[(&str, &str, &str)] = &[
    (
        "POST",
        "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-sonnet-4-20250514-v1%3A0/invoke-with-response-stream",
        r#"{"anthropic_version":"bedrock-2023-05-31","max_tokens":10,"messages":[]}"#,
    ),
    (
        "POST",
        "https://bedrock-runtime.us-east-1.amazonaws.com/model/us.anthropic.claude-sonnet-4-20250514-v1%3A0/invoke",
        "{}",
    ),
    (
        "POST",
        "https://bedrock-runtime.eu-west-1.amazonaws.com/model/eu.amazon.nova-pro-v1%3A0/converse-stream",
        r#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#,
    ),
    (
        "POST",
        "https://bedrock-runtime.ap-southeast-2.amazonaws.com/model/meta.llama3-70b-instruct-v1%3A0/converse",
        "{}",
    ),
    (
        "GET",
        "https://bedrock.us-west-2.amazonaws.com/foundation-models?byOutputModality=TEXT&byInferenceType=ON_DEMAND",
        "",
    ),
    (
        "GET",
        "https://bedrock.us-west-2.amazonaws.com/inference-profiles?type=SYSTEM_DEFINED",
        "",
    ),
    (
        "GET",
        "https://bedrock.us-west-2.amazonaws.com/inference-profiles?maxResults=1000&nextToken=abc%2Bdef%3D%3D&type=SYSTEM_DEFINED",
        "",
    ),
    // An inference-profile ARN as the model id: its `/` is sent as `%2F` and signed as `%252F`.
    (
        "POST",
        "https://bedrock-runtime.us-east-1.amazonaws.com/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.anthropic.claude-sonnet-4-20250514-v1%3A0/converse-stream",
        "{}",
    ),
];

fn sorted(mut h: Vec<(String, String)>) -> Vec<(String, String)> {
    h.sort();
    h
}

#[test]
fn apply_with_keys_matches_aws_sigv4() {
    for (method, url, body) in BEDROCK_REQUESTS {
        let hash = sha256_hex(body.as_bytes());
        let req = Request {
            method: method.to_string(),
            url: url.to_string(),
            headers: vec![],
            scope: None,
            payload: PayloadHash::Sha256(hash.clone()),
        };
        let (r, trace) = harness().apply(NOW, &req, &keys_stored()).unwrap();
        let headers = sorted(r.unwrap_or_else(|e| panic!("{url}: {e}")));
        let region = url.split('.').nth(1).unwrap();
        assert_eq!(
            headers,
            reference_sign(method, url, &hash, AK, SK, None, region),
            "{url}"
        );
        assert!(trace.requests.is_empty());
    }
}

#[test]
fn apply_with_a_session_matches_aws_sigv4() {
    for (method, url, body) in BEDROCK_REQUESTS {
        let hash = sha256_hex(body.as_bytes());
        let req = Request {
            method: method.to_string(),
            url: url.to_string(),
            headers: vec![],
            scope: None,
            payload: PayloadHash::Sha256(hash.clone()),
        };
        let (r, _) = harness().apply(NOW, &req, &role_stored(NOW + 3000)).unwrap();
        let headers = sorted(r.unwrap());
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "x-amz-security-token" && v == TMP_TOKEN)
        );
        let region = url.split('.').nth(1).unwrap();
        assert_eq!(
            headers,
            reference_sign(method, url, &hash, TMP_AK, TMP_SK, Some(TMP_TOKEN), region),
            "{url}"
        );
    }
}

#[test]
fn apply_refuses_what_it_should_not_sign() {
    let empty = sha256_hex(b"");
    let cases: &[(&str, &str, Stored, &str)] = &[
        (
            "https://evil.example/model/x/invoke",
            &empty,
            keys_stored(),
            "AWS API hosts only",
        ),
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com.evil.example/model/x/invoke",
            &empty,
            keys_stored(),
            "AWS API hosts only",
        ),
        ("https://amazonaws.com/", &empty, keys_stored(), "AWS API hosts only"),
        ("https://api.aws/", &empty, keys_stored(), "AWS API hosts only"),
        (
            "https://sts.us-east-1.amazonaws.com.api.aws.evil.example/",
            &empty,
            keys_stored(),
            "AWS API hosts only",
        ),
        // No scope from the client: only Bedrock's can be derived.
        (
            "https://bedrock-runtime.evil.amazonaws.com/model/x/invoke",
            &empty,
            keys_stored(),
            "no signing scope",
        ),
        (
            "https://sts.us-east-1.amazonaws.com/",
            &empty,
            keys_stored(),
            "no signing scope",
        ),
        (
            "http://bedrock-runtime.us-east-1.amazonaws.com/model/x/invoke",
            &empty,
            keys_stored(),
            "https",
        ),
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com:8443/model/x/invoke",
            &empty,
            keys_stored(),
            "443",
        ),
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/../invoke",
            &empty,
            keys_stored(),
            "normalized",
        ),
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/invoke",
            "ABC",
            keys_stored(),
            "hash",
        ),
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/invoke",
            &empty,
            role_stored(NOW - 1),
            "expired",
        ),
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/invoke",
            &empty,
            Stored {
                state: vec![],
                ..role_stored(NOW + 100)
            },
            "no AWS session",
        ),
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/invoke",
            &empty,
            Stored {
                state: b"{not json".to_vec(),
                ..role_stored(NOW + 100)
            },
            "unreadable",
        ),
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/invoke",
            &empty,
            Stored {
                secrets: vec![],
                ..keys_stored()
            },
            "invalid",
        ),
    ];
    for (url, hash, stored, want) in cases {
        let req = Request {
            method: "POST".into(),
            url: url.to_string(),
            headers: vec![],
            scope: None,
            payload: PayloadHash::Sha256(hash.to_string()),
        };
        let (r, _) = harness().apply(NOW, &req, stored).unwrap();
        let e = r.expect_err(url);
        assert!(e.contains(want), "{url}: {e}");
        assert_clean(&e);
    }
    let req = Request {
        method: "post".into(),
        url: BEDROCK_REQUESTS[0].1.into(),
        headers: vec![],
        scope: None,
        payload: PayloadHash::Sha256(empty.clone()),
    };
    assert!(harness().apply(NOW, &req, &keys_stored()).unwrap().0.is_err());
}

#[test]
fn on_response_allows() {
    let meta = ResponseMeta {
        host: "bedrock-runtime.us-east-1.amazonaws.com".into(),
        method: "POST".into(),
        status: 403,
        headers: vec![],
    };
    assert!(matches!(
        harness().on_response(&meta).unwrap().0,
        OnResponseResult::Allow
    ));
}

// ---- connect: keys and role ----

#[test]
fn connect_without_values_returns_the_form() {
    let (step, t) = harness().command(no_net(), NOW, "connect", &[], None, None).unwrap();
    let Step::Form((fields, _)) = step else {
        panic!("{step:?}")
    };
    assert_eq!(fields.len(), 11);
    assert!(t.requests.is_empty());
}

#[test]
fn connect_keys_checks_them_with_get_caller_identity() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let n = net(vec![Box::new(move |req: &HttpReq| {
        s2.lock()
            .unwrap()
            .push((req.method.clone(), req.url.clone(), req.headers.clone()));
        Some(ok(&caller_xml()))
    })]);
    let input = v(&[("mode", "keys"), ("access_key_id", AK), ("secret_access_key", SK)]);
    let (step, t) = harness().command(n, NOW, "connect", &input, None, None).unwrap();
    let Step::Store(s) = step else { panic!("{step:?}") };
    assert_eq!(s.secrets, v(&[("secret_access_key", SK)]));
    assert_eq!(
        s.fields,
        v(&[
            ("mode", "keys"),
            ("access_key_id", AK),
            ("partition", "aws"),
            ("account_id", ACCOUNT)
        ])
    );
    assert_eq!(s.expires_at, None);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (method, url, headers) = &seen[0];
    assert_eq!(
        (method.as_str(), url.as_str()),
        (
            "GET",
            "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
        )
    );
    // Signed as aws-sigv4 signs it, for STS in us-east-1.
    let get = |k: &str| headers.iter().find(|(h, _)| h == k).map(|(_, v)| v.clone()).unwrap();
    let want = reference("GET", url, &sha256_hex(b""), (AK, SK, None), "us-east-1", "sts");
    assert_eq!(
        get("authorization"),
        want.iter().find(|(k, _)| k == "authorization").unwrap().1
    );
    assert_trace_clean(&t);
}

/// What `aws-sigv4` (the AWS SDK's signer) sets on the request.
fn reference(
    method: &str,
    url: &str,
    hash: &str,
    (ak, sk, token): (&str, &str, Option<&str>),
    region: &str,
    service: &str,
) -> Vec<(String, String)> {
    use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
    use aws_sigv4::sign::v4;
    let identity = aws_credential_types::Credentials::new(ak, sk, token.map(str::to_string), None, "test").into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service)
        .time(UNIX_EPOCH + Duration::from_secs(NOW))
        .settings(SigningSettings::default())
        .build()
        .unwrap()
        .into();
    let req = SignableRequest::new(
        method,
        url,
        std::iter::empty(),
        SignableBody::Precomputed(hash.to_string()),
    )
    .unwrap();
    let (instructions, _) = sign(req, &params).unwrap().into_parts();
    instructions
        .headers()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect()
}

#[test]
fn connect_keys_refused_by_aws_is_an_error_without_secrets() {
    // AWS's message echoes the secret (and its base64 form): the type redacts both.
    let msg = format!(
        "The security token included in the request is invalid: {SK} {}",
        base64(SK.as_bytes())
    );
    let n = net(vec![route("https://sts.us-east-1.amazonaws.com/", "", move || {
        status(403, &sts_error("InvalidClientTokenId", &msg))
    })]);
    let input = v(&[("mode", "keys"), ("access_key_id", AK), ("secret_access_key", SK)]);
    let (step, t) = harness().command(n, NOW, "connect", &input, None, None).unwrap();
    let Step::Error(StepError { message: e, kind }) = step else {
        panic!("{step:?}")
    };
    assert_eq!(kind, ErrorKind::Refused, "AWS refusing the keys is the user's to fix");
    assert!(
        e.contains("403 InvalidClientTokenId") && e.contains("[redacted]"),
        "{e}"
    );
    assert_clean(&e);
    assert_clean(&user_message(&e, &[SK]));
    assert_trace_clean(&t);
}

#[test]
fn connect_role_assumes_it_then_checks_it() {
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let b2 = bodies.clone();
    let n = net(vec![
        Box::new(move |req: &HttpReq| {
            let body = String::from_utf8_lossy(&req.body).to_string();
            if body.contains("Action=AssumeRole") {
                b2.lock().unwrap().push((req.url.clone(), body, req.headers.clone()));
                return Some(ok(&assume_role_xml(NOW + 3600)));
            }
            None
        }),
        route(
            "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity",
            "",
            || ok(&caller_xml()),
        ),
    ]);
    let input = v(&[
        ("mode", "role"),
        ("access_key_id", AK),
        ("secret_access_key", SK),
        ("role_arn", ROLE),
        ("external_id", "ext-123"),
    ]);
    let (step, t) = harness().command(n, NOW, "connect", &input, None, None).unwrap();
    let Step::Store(s) = step else { panic!("{step:?}") };
    assert_eq!(s.expires_at, Some(NOW + 3600));
    assert_eq!(
        s.fields,
        v(&[
            ("mode", "role"),
            ("access_key_id", AK),
            ("role_arn", ROLE),
            ("external_id", "ext-123"),
            ("session_name", "lid"),
            ("account_id", ACCOUNT)
        ])
    );
    let st = State::decode(&s.state).unwrap();
    assert_eq!(st.session.unwrap().session_token, TMP_TOKEN);
    let bodies = bodies.lock().unwrap();
    let (url, body, headers) = &bodies[0];
    assert_eq!(url, "https://sts.us-east-1.amazonaws.com/");
    assert_eq!(
        body,
        "Action=AssumeRole&Version=2011-06-15&RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Flid-bedrock&RoleSessionName=lid&DurationSeconds=3600&ExternalId=ext-123"
    );
    let auth = headers.iter().find(|(k, _)| k == "authorization").unwrap().1.clone();
    let want = reference(
        "POST",
        url,
        &sha256_hex(body.as_bytes()),
        (AK, SK, None),
        "us-east-1",
        "sts",
    );
    assert_eq!(auth, want.iter().find(|(k, _)| k == "authorization").unwrap().1);
    // The GetCallerIdentity call is made with the role's session.
    assert!(
        t.requests[1]
            .0
            .headers
            .iter()
            .any(|(k, v)| k == "x-amz-security-token" && v == TMP_TOKEN)
    );
    assert_trace_clean(&t);
}

#[test]
fn connect_refuses_bad_values_before_any_request() {
    let long = "A".repeat(10_000);
    let cases: Vec<Vec<(String, String)>> = vec![
        v(&[("mode", "keys"), ("access_key_id", AK), ("secret_access_key", &long)]),
        v(&[("mode", "keys"), ("access_key_id", SK), ("secret_access_key", SK)]),
        v(&[("mode", "keys"), ("access_key_id", AK)]),
        v(&[
            ("mode", "keys"),
            ("access_key_id", AK),
            ("secret_access_key", SK),
            ("token", SK),
        ]),
        v(&[
            ("mode", "role"),
            ("access_key_id", AK),
            ("secret_access_key", SK),
            ("role_arn", "arn:aws:iam::123456789012:user/x"),
        ]),
        v(&[
            ("mode", "role"),
            ("access_key_id", AK),
            ("secret_access_key", SK),
            ("role_arn", ROLE),
            ("external_id", "a\nb"),
        ]),
        v(&[
            ("mode", "sso"),
            ("start_url", "https://169.254.169.254/start"),
            ("sso_region", "us-east-1"),
            ("account_id", ACCOUNT),
            ("role_name", "x"),
        ]),
        v(&[
            ("mode", "sso"),
            ("start_url", START_URL),
            ("sso_region", "localhost"),
            ("account_id", ACCOUNT),
            ("role_name", "x"),
        ]),
        v(&[
            ("mode", "sso"),
            ("start_url", START_URL),
            ("sso_region", "us-east-1.evil"),
            ("account_id", ACCOUNT),
            ("role_name", "x"),
        ]),
        v(&[("mode", "nope")]),
    ];
    for input in cases {
        let (step, t) = harness().command(no_net(), NOW, "connect", &input, None, None).unwrap();
        let Step::Error(StepError { message: e, .. }) = step else {
            panic!("{step:?}")
        };
        assert!(t.requests.is_empty());
        assert_clean(&e);
        assert!(!e.contains(&long));
    }
    // Over the host's cap on values: refused by the host before the call.
    let huge = v(&[
        ("mode", "keys"),
        ("access_key_id", AK),
        ("secret_access_key", &"A".repeat(300 * 1024)),
    ]);
    assert!(harness().command(no_net(), NOW, "connect", &huge, None, None).is_err());
    let (step, _) = harness()
        .command(no_net(), NOW, "drop_tables", &[], None, None)
        .unwrap();
    assert!(matches!(step, Step::Error(_)));
}

// ---- hostile answers ----

fn role_input() -> Vec<(String, String)> {
    v(&[
        ("mode", "role"),
        ("access_key_id", AK),
        ("secret_access_key", SK),
        ("role_arn", ROLE),
    ])
}

#[test]
fn hostile_sts_answers_fail_cleanly() {
    let huge = "x".repeat(2 << 20);
    let big = format!("<a>{}</a>", "x".repeat(100 << 10));
    let long_token = assume_role_xml(NOW + 3600).replace(TMP_TOKEN, &"T".repeat(9000));
    let past = assume_role_xml(NOW - 10);
    let cases: Vec<(&str, Result<HttpResp, String>, &str)> = vec![
        ("over the host's 1 MiB", ok(&huge), "the request failed"),
        ("over the type's 64 KiB", ok(&big), "too large"),
        (
            "malformed",
            ok("<AssumeRoleResponse><Credentials><AccessKeyId>"),
            "unreadable",
        ),
        (
            "not utf-8",
            Ok(HttpResp {
                status: 200,
                headers: vec![],
                body: vec![0xff, 0xfe, 0x00],
            }),
            "unreadable",
        ),
        ("a token too long", ok(&long_token), "unreadable"),
        ("already expired", ok(&past), "unreadable"),
        (
            "markup in a value",
            ok(&assume_role_xml(NOW + 3600).replace(TMP_SK, "<b>x</b>")),
            "unreadable",
        ),
        (
            "a redirect",
            Ok(HttpResp {
                status: 302,
                headers: vec![("location".into(), "http://169.254.169.254/".into())],
                body: vec![],
            }),
            "redirect",
        ),
        (
            "a server error",
            status(503, &sts_error("ServiceUnavailable", "try later")),
            "503",
        ),
        ("the network", Err("timeout".into()), "timeout"),
    ];
    for (what, resp, want) in cases {
        let resp = Mutex::new(Some(resp));
        let n = Net::new(move |_req| {
            resp.lock()
                .unwrap()
                .take()
                .expect("one request only: redirects are not followed")
        });
        let (step, t) = harness().command(n, NOW, "connect", &role_input(), None, None).unwrap();
        let Step::Error(StepError { message: e, kind }) = step else {
            panic!("{what}: {step:?}")
        };
        assert_eq!(
            kind,
            ErrorKind::Provider,
            "{what}: AWS failing or unreadable is the provider's"
        );
        assert!(e.contains(want), "{what}: {e}");
        assert!(e.chars().count() < 400, "{what}: {e}");
        assert_eq!(t.requests.len(), 1, "{what}");
        assert_trace_clean(&t);
    }
}

#[test]
fn an_upstream_message_is_cut_to_200_characters_and_printable() {
    let msg = format!("{}\u{1b}[31m{}", "m".repeat(150), "n".repeat(300));
    let n = net(vec![route("https://sts.us-east-1.amazonaws.com/", "", move || {
        status(403, &sts_error("AccessDenied", &msg))
    })]);
    let (step, _) = harness().command(n, NOW, "connect", &role_input(), None, None).unwrap();
    let Step::Error(StepError { message: e, .. }) = step else {
        panic!()
    };
    let tail = e.split(": ").last().unwrap();
    assert!(tail.chars().count() <= 201, "{}", tail.chars().count());
    assert!(!e.chars().any(char::is_control));
}

// ---- refresh: role ----

#[test]
fn refresh_keys_and_fresh_sessions_do_nothing() {
    let (r, t) = harness().refresh(no_net(), NOW, &keys_stored()).unwrap();
    assert!(matches!(r, Refreshed::Unchanged));
    assert!(t.requests.is_empty());
    let (r, t) = harness().refresh(no_net(), NOW, &role_stored(NOW + 3000)).unwrap();
    assert!(matches!(r, Refreshed::Unchanged));
    assert!(t.requests.is_empty());
}

#[test]
fn refresh_role_assumes_again() {
    let n = net(vec![route(
        "https://sts.us-east-1.amazonaws.com/",
        "Action=AssumeRole",
        || ok(&assume_role_xml(NOW + 3600)),
    )]);
    let (r, t) = harness().refresh(n, NOW, &role_stored(NOW + 200)).unwrap();
    let Refreshed::New(s) = r else { panic!("{r:?}") };
    assert_eq!(s.expires_at, Some(NOW + 3600));
    assert_eq!(s.secrets, v(&[("secret_access_key", SK)]));
    assert!(s.fields.contains(&("account_id".into(), ACCOUNT.into())));
    assert_eq!(t.requests.len(), 1);
}

#[test]
fn refresh_role_refused_needs_reauth_and_says_why_without_secrets() {
    let msg = format!("User is not authorized; token {TMP_TOKEN} key {SK}");
    let n = net(vec![route("https://sts.us-east-1.amazonaws.com/", "", move || {
        status(403, &sts_error("AccessDenied", &msg))
    })]);
    let (r, t) = harness().refresh(n, NOW, &role_stored(NOW + 100)).unwrap();
    let Refreshed::NeedsReauth(m) = r else { panic!("{r:?}") };
    assert!(m.contains("AccessDenied"), "{m}");
    assert_clean(&m);
    assert_trace_clean(&t);
}

#[test]
fn refresh_role_transient_failures_are_failed() {
    for resp in [
        status(500, ""),
        status(400, &sts_error("Throttling", "Rate exceeded")),
        status(403, &sts_error("RequestExpired", "Request has expired.")),
        status(400, &sts_error("RequestTimeTooSkewed", "too skewed")),
        status(400, &sts_error("IDPCommunicationError", "no answer")),
        status(
            403,
            &sts_error(
                "SignatureDoesNotMatch",
                "Signature expired: 20251206T000000Z is now earlier than ...",
            ),
        ),
        Err("timeout".to_string()),
        ok("garbage"),
        Ok(HttpResp {
            status: 302,
            headers: vec![],
            body: vec![],
        }),
    ] {
        let resp = Mutex::new(Some(resp));
        let n = Net::new(move |_| resp.lock().unwrap().take().unwrap());
        let (r, t) = harness().refresh(n, NOW, &role_stored(NOW + 100)).unwrap();
        assert!(matches!(&r, Refreshed::Failed(m) if !m.is_empty()), "{r:?}");
        if let Refreshed::Failed(m) = &r {
            assert_clean(m);
        }
        assert!(t.logs.iter().any(|l| l.contains("refresh failed")));
        assert_trace_clean(&t);
    }
}

#[test]
fn refresh_of_a_tampered_credential_needs_reauth() {
    let mut s = role_stored(NOW + 100);
    s.fields.retain(|(k, _)| k != "role_arn");
    let (r, t) = harness().refresh(no_net(), NOW, &s).unwrap();
    assert!(matches!(r, Refreshed::NeedsReauth(_)));
    assert!(t.requests.is_empty());
}

// ---- SSO ----

fn sso_input() -> Vec<(String, String)> {
    v(&[
        ("mode", "sso"),
        ("start_url", START_URL),
        ("sso_region", "eu-west-1"),
        ("account_id", ACCOUNT),
        ("role_name", "PowerUser"),
    ])
}

fn register_route() -> Route {
    route("https://oidc.eu-west-1.amazonaws.com/client/register", "", || {
        ok(&format!(
            r#"{{"clientId":"client-123","clientSecret":"{CLIENT_SECRET}","clientIdIssuedAt":{NOW},"clientSecretExpiresAt":{}}}"#,
            NOW + 90 * 86_400
        ))
    })
}

fn device_route(complete: &'static str) -> Route {
    route(
        "https://oidc.eu-west-1.amazonaws.com/device_authorization",
        START_URL,
        move || {
            ok(&format!(
                r#"{{"deviceCode":"{DEVICE_CODE}","userCode":"ABCD-EFGH","verificationUri":"https://device.sso.eu-west-1.amazonaws.com/","verificationUriComplete":"{complete}","expiresIn":600,"interval":1}}"#
            ))
        },
    )
}

fn role_credentials_route(expires: u64) -> Route {
    route(
        "https://portal.sso.eu-west-1.amazonaws.com/federation/credentials?account_id=123456789012&role_name=PowerUser",
        "",
        move || {
            ok(&format!(
                r#"{{"roleCredentials":{{"accessKeyId":"{TMP_AK}","secretAccessKey":"{TMP_SK}","sessionToken":"{TMP_TOKEN}","expiration":{}}}}}"#,
                expires * 1000
            ))
        },
    )
}

fn start_sso() -> (Vec<u8>, Trace) {
    let n = net(vec![
        register_route(),
        device_route("https://device.sso.eu-west-1.amazonaws.com/?user_code=ABCD-EFGH"),
    ]);
    let (step, t) = harness().command(n, NOW, "connect", &sso_input(), None, None).unwrap();
    let Step::DeviceCode(d) = step else { panic!("{step:?}") };
    assert_eq!(d.user_code, "ABCD-EFGH");
    assert_eq!(
        d.verification_url,
        "https://device.sso.eu-west-1.amazonaws.com/?user_code=ABCD-EFGH"
    );
    assert_eq!(d.interval_s, 5, "AWS's 1 s is raised to the 5 s floor");
    assert_eq!(d.expires_in_s, 600);
    assert!(d.continuation.len() <= 16 * 1024);
    (d.continuation, t)
}

fn token_answer(status_code: u16, error: &str) -> Result<HttpResp, String> {
    Ok(HttpResp {
        status: status_code,
        headers: vec![],
        body: format!(r#"{{"error":"{error}","error_description":"x"}}"#).into_bytes(),
    })
}

#[test]
fn sso_sign_in_by_device_code() {
    let (cont, t) = start_sso();
    let bodies: Vec<String> = t
        .requests
        .iter()
        .map(|(r, _)| String::from_utf8_lossy(&r.body).to_string())
        .collect();
    assert_eq!(
        bodies[0],
        r#"{"clientName":"lid","clientType":"public","scopes":["sso:account:access"]}"#
    );
    assert!(bodies[1].contains(START_URL));
    assert_trace_clean(&t);

    // Pending, then slow down.
    for (err, slow) in [("authorization_pending", false), ("slow_down", true)] {
        let n = net(vec![route(
            "https://oidc.eu-west-1.amazonaws.com/token",
            DEVICE_CODE,
            move || token_answer(400, err),
        )]);
        let (step, _) = harness()
            .command(n, NOW + 5, "connect", &[], None, Some(&cont))
            .unwrap();
        assert!(matches!(step, Step::Pending(s) if s == slow), "{step:?}");
    }

    // Done: the token, the role's credentials, then GetCallerIdentity with them.
    let n = net(vec![
        route(
            "https://oidc.eu-west-1.amazonaws.com/token",
            "urn:ietf:params:oauth:grant-type:device_code",
            || {
                ok(&format!(
                    r#"{{"accessToken":"{ACCESS_TOKEN}","tokenType":"Bearer","expiresIn":28800,"refreshToken":"{REFRESH_TOKEN}"}}"#
                ))
            },
        ),
        role_credentials_route(NOW + 3600),
        route(
            "https://sts.eu-west-1.amazonaws.com/?Action=GetCallerIdentity",
            "",
            || ok(&caller_xml()),
        ),
    ]);
    let (step, t) = harness()
        .command(n, NOW + 10, "connect", &[], None, Some(&cont))
        .unwrap();
    let Step::Store(s) = step else { panic!("{step:?}") };
    assert!(s.secrets.is_empty(), "tokens live in state only");
    assert_eq!(
        s.fields,
        sso_input()
            .into_iter()
            .take(1)
            .chain(sso_input().into_iter().skip(1))
            .collect::<Vec<_>>()
    );
    assert_eq!(s.expires_at, Some(NOW + 3600));
    let st = State::decode(&s.state).unwrap();
    let sso = st.sso.unwrap();
    assert_eq!(
        (sso.access_token.as_str(), sso.refresh_token.as_deref()),
        (ACCESS_TOKEN, Some(REFRESH_TOKEN))
    );
    assert_eq!(sso.access_token_expires_at, NOW + 10 + 28800);
    let portal = &t.requests[1].0;
    assert!(
        portal
            .headers
            .contains(&("x-amz-sso_bearer_token".into(), ACCESS_TOKEN.into()))
    );
    assert_trace_clean(&t);

    // The credential then signs Bedrock requests with the role's session.
    let (r, _) = harness()
        .apply(
            NOW + 20,
            &Request {
                method: "GET".into(),
                url: BEDROCK_REQUESTS[4].1.into(),
                headers: vec![],
                scope: None,
                payload: PayloadHash::Sha256(sha256_hex(b"")),
            },
            &s,
        )
        .unwrap();
    assert!(
        r.unwrap()
            .iter()
            .any(|(k, v)| k == "x-amz-security-token" && v == TMP_TOKEN)
    );
}

#[test]
fn sso_sign_in_refusals() {
    let (cont, _) = start_sso();
    for (err, want) in [("access_denied", "access_denied"), ("expired_token", "expired_token")] {
        let n = net(vec![route(
            "https://oidc.eu-west-1.amazonaws.com/token",
            "",
            move || token_answer(400, err),
        )]);
        let (step, _) = harness()
            .command(n, NOW + 5, "connect", &[], None, Some(&cont))
            .unwrap();
        let Step::Error(StepError { message: e, .. }) = step else {
            panic!("{step:?}")
        };
        assert!(e.contains(want), "{e}");
        assert_clean(&e);
    }
    // Expired, tampered, for another command, garbage, oversized.
    let (step, t) = harness()
        .command(no_net(), NOW + 601, "connect", &[], None, Some(&cont))
        .unwrap();
    assert!(
        matches!(&step, Step::Error(StepError { message: e, .. }) if e.contains("expired")) && t.requests.is_empty(),
        "{step:?}"
    );
    let tampered = String::from_utf8(cont.clone())
        .unwrap()
        .replace("eu-west-1", "us-east-1")
        .replace(START_URL, "https://169.254.169.254/start");
    let (step, t) = harness()
        .command(no_net(), NOW + 5, "connect", &[], None, Some(tampered.as_bytes()))
        .unwrap();
    assert!(matches!(step, Step::Error(_)) && t.requests.is_empty());
    let (step, _) = harness()
        .command(no_net(), NOW + 5, "sign_in_again", &[], None, Some(&cont))
        .unwrap();
    assert!(matches!(step, Step::Error(_)));
    let (step, _) = harness()
        .command(no_net(), NOW + 5, "connect", &[], None, Some(b"garbage"))
        .unwrap();
    assert!(matches!(step, Step::Error(_)));
    assert!(
        harness()
            .command(no_net(), NOW + 5, "connect", &[], None, Some(&vec![b'x'; 17 * 1024]))
            .is_err()
    );
    // A different account in the role's credentials than the one asked for.
    let n = net(vec![
        route("https://oidc.eu-west-1.amazonaws.com/token", "", || {
            ok(&format!(r#"{{"accessToken":"{ACCESS_TOKEN}","expiresIn":3600}}"#))
        }),
        role_credentials_route(NOW + 3600),
        route("https://sts.eu-west-1.amazonaws.com/", "", || {
            ok(&caller_xml().replace(ACCOUNT, "999999999999"))
        }),
    ]);
    let (step, _) = harness()
        .command(n, NOW + 5, "connect", &[], None, Some(&cont))
        .unwrap();
    assert!(
        matches!(&step, Step::Error(StepError { message: e, kind: ErrorKind::Refused }) if e.contains("another account")),
        "{step:?}"
    );
}

#[test]
fn sso_verification_url_must_be_aws() {
    // A hostile complete URL falls back to the plain one, which is AWS's.
    let n = net(vec![
        register_route(),
        device_route("https://evil.example/?user_code=ABCD-EFGH"),
    ]);
    let (step, _) = harness().command(n, NOW, "connect", &sso_input(), None, None).unwrap();
    let Step::DeviceCode(d) = step else { panic!("{step:?}") };
    assert_eq!(d.verification_url, "https://device.sso.eu-west-1.amazonaws.com/");
    // Both hostile: refused.
    let n = net(vec![
        register_route(),
        route("https://oidc.eu-west-1.amazonaws.com/device_authorization", "", || {
            ok(
                r#"{"deviceCode":"d-1234","userCode":"ABCD","verificationUri":"https://amazonaws.com.evil.example/","expiresIn":600,"interval":5}"#,
            )
        }),
    ]);
    let (step, _) = harness().command(n, NOW, "connect", &sso_input(), None, None).unwrap();
    assert!(matches!(step, Step::Error(_)), "{step:?}");
    // Only device.sso.<sso_region>.amazonaws.com (amendment 2.3): a customer-controlled AWS
    // name, another region, the start URL's host or a fragment are refused.
    for bad in [
        "https://my-bucket.s3.amazonaws.com/device",
        "https://abc123.execute-api.eu-west-1.amazonaws.com/",
        "https://device.sso.us-east-1.amazonaws.com/",
        "https://device.sso.eu-west-1.amazonaws.com.evil.example/",
        "https://device.sso.eu-west-1.amazonaws.com:8443/",
        "https://device.sso.eu-west-1.amazonaws.com/#/x#y",
        "http://device.sso.eu-west-1.amazonaws.com/",
        "http://d-1234567890.awsapps.com/start/#/device",
        // another awsapps.com host than the start URL's
        "https://d-9999999999.awsapps.com/start/#/device",
        "https://awsapps.com/start/#/device",
        // signin.aws: only the credential's own region
        "https://us-east-1.signin.aws/platform/authorize?request_uri=x",
        "https://signin.aws/platform/authorize",
        "https://evil.signin.aws.evil.example/platform/authorize",
        "https://eu-west-1.signin.aws:8443/platform/authorize",
        "https://a.eu-west-1.signin.aws/platform/authorize",
        "http://eu-west-1.signin.aws/platform/authorize",
        "https://d-1234567890.awsapps.com.evil.example/start/#/device",
        "https://d-1234567890.awsapps.com:8443/start/#/device",
        "https://user@d-1234567890.awsapps.com/start/#/device",
        "https://d-1234567890.awsapps.com@evil.example/start/#/device",
        "https://evil.example/https://d-1234567890.awsapps.com/start",
        "https://d-1234567890.awsapps.com/start/#/device?x=<script>",
    ] {
        let body = format!(
            r#"{{"deviceCode":"d-1234","userCode":"ABCD","verificationUri":"{bad}","expiresIn":600,"interval":5}}"#
        );
        let n = net(vec![
            register_route(),
            route(
                "https://oidc.eu-west-1.amazonaws.com/device_authorization",
                "",
                move || ok(&body),
            ),
        ]);
        let (step, _) = harness().command(n, NOW, "connect", &sso_input(), None, None).unwrap();
        let Step::Error(e) = &step else {
            panic!("{bad}: {step:?}")
        };
        assert_eq!(e.kind, ErrorKind::Provider, "{bad}");
        assert!(e.message.contains("sign-in link"), "{bad}: {}", e.message);
        assert!(
            !e.message.contains("evil") && !e.message.contains("1234567890"),
            "{bad}: {}",
            e.message
        );
    }
}

/// The human's failing path (amendment 5.3): IAM Identity Center answers with links on the start
/// URL's own host, with a fragment (the shape of AWS's SDK documentation for
/// `StartDeviceAuthorization`: `https://<alias>.awsapps.com/start/#/device?user_code=...`), a
/// device code that is a long token and a user code that is not `ABCD-EFGH`.
#[test]
fn sso_start_accepts_the_real_identity_center_answer() {
    const LONG_DEVICE: &str =
        "yJraWQiOiJrZXktMTU2Njk2ODA4OCIsImFsZyI6IkhTMzIn0.EXAMPLE_DEVICE-CODE~with+chars/and=more";
    const USER: &str = "makdfsk83yJraWQiOiJrZXktMTU2Njk2sImFsZyI6IkhTMzIn0EXAMPLEUSERCODE";
    // What IAM Identity Center answers today (planner's probe, amendment 5 item 7): both links
    // equal, on `<sso_region>.signin.aws`, percent-encoded query, no fragment, user code
    // AAAA-AAAA, a device code of 86 characters of [A-Za-z0-9_-].
    let request_uri = "A".repeat(330);
    let device86 = "d".repeat(43) + &"_-".repeat(21) + "x";
    assert_eq!(device86.len(), 86);
    let link = format!(
        "https://eu-west-1.signin.aws/platform/authorize?request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3A{request_uri}&identitystore_id=d-1234567890"
    );
    let answers = [
        format!(
            r#"{{"deviceCode":"{device86}","userCode":"ABCD-EFGH","verificationUri":"{link}","verificationUriComplete":"{link}","expiresIn":600,"interval":1}}"#
        ),
        // verificationUriComplete on the start URL's host, with a fragment.
        format!(
            r#"{{"deviceCode":"{LONG_DEVICE}","userCode":"{USER}","verificationUri":"https://d-1234567890.awsapps.com/start/#/device","verificationUriComplete":"https://d-1234567890.awsapps.com/start/#/device?user_code={USER}","expiresIn":600,"interval":1}}"#
        ),
        // only verificationUri, on the start URL's host
        format!(
            r#"{{"deviceCode":"{LONG_DEVICE}","userCode":"QCFK-N451","verificationUri":"https://d-1234567890.awsapps.com/start/#/device","expiresIn":600,"interval":1}}"#
        ),
        // the regional device host, as the CLI prints it
        format!(
            r#"{{"deviceCode":"{LONG_DEVICE}","userCode":"QCFK-N451","verificationUri":"https://device.sso.eu-west-1.amazonaws.com/","verificationUriComplete":"https://device.sso.eu-west-1.amazonaws.com/?user_code=QCFK-N451","expiresIn":600,"interval":1}}"#
        ),
    ];
    for body in answers {
        let n = net(vec![
            register_route(),
            route(
                "https://oidc.eu-west-1.amazonaws.com/device_authorization",
                START_URL,
                move || ok(&body),
            ),
        ]);
        let (step, t) = harness().command(n, NOW, "connect", &sso_input(), None, None).unwrap();
        let Step::DeviceCode(d) = step else { panic!("{step:?}") };
        assert!(d.verification_url.starts_with("https://"), "{}", d.verification_url);
        assert!(!d.user_code.is_empty());
        assert!(d.continuation.len() <= 16 * 1024);
        assert_trace_clean(&t);
    }
}

/// The type never signs or injects anything for an `awsapps.com` host (amendment 5.3), though it
/// lists `*.awsapps.com` so that the sign-in link may be shown: `apply` refuses it, and the only
/// requests `command` makes go to `oidc.` and `portal.sso.` hosts.
#[test]
fn awsapps_hosts_are_never_signed_or_injected() {
    let (meta, _) = harness().metadata().unwrap();
    assert!(meta.host_patterns.iter().any(|p| p == "*.awsapps.com"));
    assert!(meta.host_patterns.iter().any(|p| p == "*.signin.aws"));
    for url in [
        "https://d-1234567890.awsapps.com/start/",
        "https://d-1234567890.awsapps.com/model/anthropic.claude-3/invoke",
        "https://bedrock-runtime.awsapps.com/model/x/invoke",
        "https://eu-west-1.signin.aws/platform/authorize?request_uri=x",
        "https://bedrock-runtime.eu-west-1.signin.aws/model/x/invoke",
    ] {
        let req = Request {
            method: "POST".into(),
            url: url.into(),
            headers: vec![],
            scope: None,
            payload: PayloadHash::Sha256(sha256_hex(b"{}")),
        };
        let (r, trace) = harness().apply(NOW, &req, &sso_stored(NOW + 3600, NOW + 3600)).unwrap();
        assert!(r.is_err(), "{url}: nothing may be signed or injected for it: {r:?}");
        assert!(trace.requests.is_empty());
    }
    // The whole SSO start talks to oidc.<region> only.
    let (_, t) = start_sso();
    assert!(
        t.requests
            .iter()
            .all(|(r, _)| r.url.starts_with("https://oidc.eu-west-1.amazonaws.com/")),
        "{:?}",
        t.requests.iter().map(|(r, _)| &r.url).collect::<Vec<_>>()
    );
}

#[test]
fn a_sign_in_again_continuation_is_bound_to_its_credential() {
    let existing = sso_stored(NOW - 10, NOW - 10);
    let n = net(vec![
        register_route(),
        device_route("https://device.sso.eu-west-1.amazonaws.com/?user_code=ABCD-EFGH"),
    ]);
    let (step, _) = harness()
        .command(n, NOW, "sign_in_again", &[], Some(&existing), None)
        .unwrap();
    let Step::DeviceCode(d) = step else { panic!("{step:?}") };
    let cont = d.continuation;
    // The same credential: polled.
    let n = net(vec![route("https://oidc.eu-west-1.amazonaws.com/token", "", || {
        token_answer(400, "authorization_pending")
    })]);
    let (step, _) = harness()
        .command(n, NOW + 5, "sign_in_again", &[], Some(&existing), Some(&cont))
        .unwrap();
    assert!(matches!(step, Step::Pending(false)), "{step:?}");
    // Another credential (another account), none, or `connect` with a credential: refused, no request.
    let mut other = existing.clone();
    for (k, v) in other.fields.iter_mut() {
        if k == "account_id" {
            *v = "999999999999".into();
        }
    }
    for (name, e) in [
        ("sign_in_again", Some(&other)),
        ("sign_in_again", None),
        ("connect", Some(&existing)),
    ] {
        let (step, t) = harness().command(no_net(), NOW + 5, name, &[], e, Some(&cont)).unwrap();
        assert!(
            matches!(step, Step::Error(_)) && t.requests.is_empty(),
            "{name}: {step:?}"
        );
    }
}

#[test]
fn keys_partition_and_temporary_keys() {
    let n = net(vec![route(
        "https://sts.us-gov-west-1.amazonaws.com/?Action=GetCallerIdentity",
        "",
        || ok(&caller_xml()),
    )]);
    let input = v(&[
        ("mode", "keys"),
        ("access_key_id", AK),
        ("secret_access_key", SK),
        ("partition", "aws-us-gov"),
    ]);
    let (step, t) = harness().command(n, NOW, "connect", &input, None, None).unwrap();
    let Step::Store(s) = step else { panic!("{step:?}") };
    assert!(s.fields.contains(&("partition".into(), "aws-us-gov".into())));
    assert!(
        t.requests[0]
            .0
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v.contains("/us-gov-west-1/sts/aws4_request"))
    );
    let input = v(&[
        ("mode", "keys"),
        ("access_key_id", "ASIAIOSFODNN7EXAMPLE"),
        ("secret_access_key", SK),
    ]);
    let (step, t) = harness().command(no_net(), NOW, "connect", &input, None, None).unwrap();
    assert!(
        matches!(&step, Step::Error(StepError { message: e, .. }) if e.contains("ASIA")) && t.requests.is_empty(),
        "{step:?}"
    );
    let input = v(&[
        ("mode", "keys"),
        ("access_key_id", AK),
        ("secret_access_key", SK),
        ("partition", "aws-cn"),
    ]);
    let (step, _) = harness().command(no_net(), NOW, "connect", &input, None, None).unwrap();
    assert!(matches!(step, Step::Error(_)));
}

#[test]
fn key_fields_are_shown_for_keys_and_role() {
    let (m, _) = harness().metadata().unwrap();
    let shown = |n: &str| m.fields.iter().find(|f| f.name == n).unwrap().shown_when.clone();
    let list = |v: &[&str]| Some(("mode".to_string(), v.iter().map(|s| s.to_string()).collect::<Vec<_>>()));
    assert_eq!(shown("access_key_id"), list(&["keys", "role"]));
    assert_eq!(shown("secret_access_key"), list(&["keys", "role"]));
    assert_eq!(shown("partition"), list(&["keys"]));
    assert_eq!(shown("role_arn"), list(&["role"]));
    assert_eq!(shown("start_url"), list(&["sso"]));
    assert_eq!(shown("mode"), None);
}

fn sso_stored(session_expires: u64, access_expires: u64) -> Stored {
    let state = State {
        v: 1,
        session: Some(Session {
            access_key_id: TMP_AK.into(),
            secret_access_key: TMP_SK.into(),
            session_token: TMP_TOKEN.into(),
            expires_at: session_expires,
        }),
        sso: Some(aws::state::Sso {
            client_id: "client-123".into(),
            client_secret: CLIENT_SECRET.into(),
            client_expires_at: NOW + 86_400,
            access_token: ACCESS_TOKEN.into(),
            access_token_expires_at: access_expires,
            refresh_token: Some(REFRESH_TOKEN.into()),
        }),
    };
    let (fields, _) = (sso_input(), ());
    Stored {
        secrets: vec![],
        fields,
        state: state.encode().unwrap(),
        expires_at: Some(session_expires),
    }
}

#[test]
fn refresh_sso_with_a_live_access_token_gets_role_credentials() {
    let n = net(vec![role_credentials_route(NOW + 3600)]);
    let (r, t) = harness().refresh(n, NOW, &sso_stored(NOW + 100, NOW + 3000)).unwrap();
    let Refreshed::New(s) = r else { panic!("{r:?}") };
    assert_eq!(s.expires_at, Some(NOW + 3600));
    assert_eq!(t.requests.len(), 1);
}

#[test]
fn refresh_sso_renews_the_access_token_first() {
    let n = net(vec![
        route(
            "https://oidc.eu-west-1.amazonaws.com/token",
            "\"grantType\":\"refresh_token\"",
            || ok(r#"{"accessToken":"newAccessTokenSECRET","expiresIn":3600}"#),
        ),
        role_credentials_route(NOW + 3600),
    ]);
    let (r, t) = harness().refresh(n, NOW, &sso_stored(NOW + 100, NOW + 30)).unwrap();
    let Refreshed::New(s) = r else { panic!("{r:?}") };
    let sso = State::decode(&s.state).unwrap().sso.unwrap();
    assert_eq!(sso.access_token, "newAccessTokenSECRET");
    assert_eq!(
        sso.refresh_token.as_deref(),
        Some(REFRESH_TOKEN),
        "kept when AWS sends none"
    );
    assert_eq!(t.requests.len(), 2);
    assert!(
        t.requests[1]
            .0
            .headers
            .contains(&("x-amz-sso_bearer_token".into(), "newAccessTokenSECRET".into()))
    );
}

#[test]
fn refresh_sso_refused_needs_reauth() {
    let n = net(vec![route("https://oidc.eu-west-1.amazonaws.com/token", "", || {
        token_answer(400, "invalid_grant")
    })]);
    let (r, _) = harness().refresh(n, NOW, &sso_stored(NOW + 100, NOW + 30)).unwrap();
    assert!(
        matches!(&r, Refreshed::NeedsReauth(m) if m.contains("invalid_grant")),
        "{r:?}"
    );
    let n = net(vec![route("https://portal.sso.eu-west-1.amazonaws.com/", "", || {
        Ok(HttpResp {
            status: 401,
            headers: vec![],
            body: br#"{"message":"Session token not found or invalid"}"#.to_vec(),
        })
    })]);
    let (r, _) = harness().refresh(n, NOW, &sso_stored(NOW + 100, NOW + 3000)).unwrap();
    assert!(matches!(&r, Refreshed::NeedsReauth(m) if m.contains("401")), "{r:?}");
    // No refresh token and the access token expired: sign in again, no request.
    let mut s = sso_stored(NOW + 100, NOW + 30);
    let mut st = State::decode(&s.state).unwrap();
    st.sso.as_mut().unwrap().refresh_token = None;
    s.state = st.encode().unwrap();
    let (r, t) = harness().refresh(no_net(), NOW, &s).unwrap();
    assert!(matches!(r, Refreshed::NeedsReauth(_)) && t.requests.is_empty());
}

/// The answer to the refresh-token grant, with a raw body.
fn refresh_answer(status: u16, body: &str) -> Net {
    refresh_reply(status, vec![], body)
}

/// The answer to the refresh-token grant, with a raw body and headers.
fn refresh_reply(status: u16, headers: Vec<(String, String)>, body: &str) -> Net {
    let body = body.to_string();
    net(vec![route(
        "https://oidc.eu-west-1.amazonaws.com/token",
        "\"grantType\":\"refresh_token\"",
        move || {
            Ok(HttpResp {
                status,
                headers: headers.clone(),
                body: body.clone().into_bytes(),
            })
        },
    )])
}

#[test]
fn refresh_sso_token_4xx_needs_reauth() {
    // What AWS answered in production once the sign-in had ended (heylid/lid-credentials#41).
    let n = refresh_answer(
        400,
        r#"{"error":"invalid_request","error_description":"Invalid request"}"#,
    );
    let (r, t) = harness().refresh(n, NOW, &sso_stored(NOW + 100, NOW + 30)).unwrap();
    let Refreshed::NeedsReauth(m) = &r else { panic!("{r:?}") };
    assert!(m.contains("invalid_request") && m.contains("400"), "{m}");
    assert!(m.contains("Invalid request"), "AWS's description is kept: {m}");
    assert_eq!(t.requests.len(), 1, "no role credentials without a token");
    // The host keeps no reason with its `needs_reauth`, so the type logs it (redacted): this
    // line is what diagnoses a refresh that starts answering 4xx to everyone.
    assert!(
        t.logs
            .iter()
            .any(|l| l.contains("refresh needs sign-in") && l.contains("invalid_request")),
        "{:?}",
        t.logs
    );
    assert_trace_clean(&t);
    // No body, an unknown code, an unparsable body, other 4xx: sign in again too.
    for (status, body) in [
        (400, ""),
        (400, r#"{"error":"something_new","error_description":"x"}"#),
        (400, "<html>bad request</html>"),
        (404, ""),
        (409, r#"{"message":"conflict"}"#),
    ] {
        let n = refresh_answer(status, body);
        let (r, t) = harness().refresh(n, NOW, &sso_stored(NOW + 100, NOW + 30)).unwrap();
        assert!(
            matches!(&r, Refreshed::NeedsReauth(m) if m.contains(&status.to_string())),
            "{status} {body}: {r:?}"
        );
        assert!(
            t.logs.iter().any(|l| l.contains("refresh needs sign-in")),
            "{status} {body}: {:?}",
            t.logs
        );
        assert_trace_clean(&t);
    }
    // The redaction is unchanged: AWS echoing what was sent never reaches the message.
    let echo = format!(
        r#"{{"error":"invalid_request","error_description":"bad {REFRESH_TOKEN} {CLIENT_SECRET} {ACCESS_TOKEN}"}}"#
    );
    let (r, t) = harness()
        .refresh(refresh_answer(400, &echo), NOW, &sso_stored(NOW + 100, NOW + 30))
        .unwrap();
    let Refreshed::NeedsReauth(m) = &r else { panic!("{r:?}") };
    assert!(m.contains("[redacted]"), "{m}");
    assert_clean(m);
    let line = t
        .logs
        .iter()
        .find(|l| l.contains("refresh needs sign-in"))
        .expect("the needs-sign-in line is logged");
    assert!(
        line.contains("[redacted]") && line.contains("invalid_request"),
        "{line}"
    );
    assert_clean(line);
    assert_trace_clean(&t);
}

#[test]
fn refresh_sso_token_throttled_or_5xx_stays_transient() {
    // AWS documents throttling and timeouts on this grant as 4xx (`slow_down` and
    // `ThrottlingException` at 400, `RequestTimeoutException` at 408): retrying may pass, so
    // they stay `Failed` however the name arrives — body `error`, `x-amzn-errortype` header, or
    // body `__type`, plain, namespaced, or with a `:` suffix.
    let err = |v: &str| vec![("x-amzn-errortype".to_string(), v.to_string())];
    for (status, headers, body) in [
        (
            429,
            vec![],
            r#"{"error":"slow_down","error_description":"Rate exceeded"}"#,
        ),
        (429, vec![], ""),
        (
            400,
            vec![],
            r#"{"error":"slow_down","error_description":"Rate exceeded"}"#,
        ),
        (400, err("ThrottlingException"), r#"{"message":"Rate exceeded"}"#),
        (400, err("SlowDownException"), r#"{"message":"Rate exceeded"}"#),
        (400, err("TooManyRequestsException:http://internal.example/"), ""),
        (
            400,
            vec![],
            r#"{"__type":"ThrottlingException","message":"Rate exceeded"}"#,
        ),
        (
            400,
            vec![],
            r#"{"__type":"com.amazonaws.sso#TooManyRequestsException","message":"Rate exceeded"}"#,
        ),
        (
            400,
            vec![],
            r#"{"__type":"RequestTimeoutException","message":"timed out"}"#,
        ),
        (408, vec![], ""),
        (408, err("RequestTimeoutException"), ""),
        // Even where the generic classification would call these `Auth` — 408 by its
        // `invalid_grant` code, 403 by its status — throttling/timeout keeps them `Failed`
        // (the downgrade arm in `refresh_token`).
        (408, vec![], r#"{"error":"invalid_grant","error_description":"x"}"#),
        (403, err("ThrottlingException"), r#"{"message":"Rate exceeded"}"#),
        // The STS/botocore spellings count too.
        (400, err("Throttling"), r#"{"message":"Rate exceeded"}"#),
        (
            400,
            vec![],
            r#"{"__type":"RequestLimitExceeded","message":"Rate exceeded"}"#,
        ),
        (400, vec![], r#"{"__type":"SlowDown","message":"Rate exceeded"}"#),
        (500, vec![], r#"{"error":"invalid_request","error_description":"x"}"#),
        (503, vec![], ""),
        (503, vec![], r#"{"error":"invalid_grant","error_description":"x"}"#),
    ] {
        let n = refresh_reply(status, headers, body);
        let (r, t) = harness().refresh(n, NOW, &sso_stored(NOW + 100, NOW + 30)).unwrap();
        assert!(
            matches!(&r, Refreshed::Failed(m) if m.contains(&status.to_string())),
            "{status} {body}: {r:?}"
        );
        assert!(t.logs.iter().any(|l| l.contains("refresh failed")), "{status} {body}");
        assert!(
            !t.logs.iter().any(|l| l.contains("refresh needs sign-in")),
            "{status} {body}"
        );
        assert_trace_clean(&t);
    }
    // A header-only `ThrottlingException` names itself (via `oauth_error`'s header map) in the
    // message and the log line, not a bare `(400)`.
    let n = refresh_reply(400, err("ThrottlingException"), r#"{"message":"Rate exceeded"}"#);
    let (r, t) = harness().refresh(n, NOW, &sso_stored(NOW + 100, NOW + 30)).unwrap();
    assert!(
        matches!(&r, Refreshed::Failed(m) if m.contains("throttling") && m.contains("Rate exceeded")),
        "{r:?}"
    );
    assert!(
        t.logs
            .iter()
            .any(|l| l.contains("refresh failed") && l.contains("throttling")),
        "{:?}",
        t.logs
    );
    assert_trace_clean(&t);
}

#[test]
fn sign_in_again_restarts_from_the_stored_settings() {
    let n = net(vec![
        register_route(),
        device_route("https://device.sso.eu-west-1.amazonaws.com/?user_code=ABCD-EFGH"),
    ]);
    let (step, _) = harness()
        .command(
            n,
            NOW,
            "sign_in_again",
            &[],
            Some(&sso_stored(NOW - 10, NOW - 10)),
            None,
        )
        .unwrap();
    assert!(matches!(step, Step::DeviceCode(_)), "{step:?}");
    let n = net(vec![
        route("https://sts.us-east-1.amazonaws.com/", "Action=AssumeRole", || {
            ok(&assume_role_xml(NOW + 3600))
        }),
        route(
            "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity",
            "",
            || ok(&caller_xml()),
        ),
    ]);
    let (step, _) = harness()
        .command(n, NOW, "sign_in_again", &[], Some(&role_stored(NOW - 10)), None)
        .unwrap();
    assert!(matches!(step, Step::Store(_)), "{step:?}");
    let (step, _) = harness()
        .command(no_net(), NOW, "sign_in_again", &[], None, None)
        .unwrap();
    assert!(matches!(step, Step::Error(_)));
    let (step, _) = harness()
        .command(no_net(), NOW, "connect", &sso_input(), Some(&keys_stored()), None)
        .unwrap();
    assert!(matches!(step, Step::Error(_)));
}

#[test]
fn the_component_imports_only_the_host_interface() {
    let engine = lid_aws_harness::engine().unwrap();
    let c = wasmtime::component::Component::from_file(&engine, aws_component()).unwrap();
    let imports: Vec<String> = c
        .component_type()
        .imports(&engine)
        .map(|(n, _)| n.to_string())
        .collect();
    assert_eq!(
        imports,
        ["lid:credential-type/host@0.3.0", "lid:credential-type/types@0.3.0"]
    );
    let n = harness().needs();
    assert!(n.instances <= 8 && n.memories == 1, "{n:?}");
}

/// AWS refusing the start URL and IAM Identity Center region pair, or the account and role,
/// says which input, never its value.
#[test]
fn sso_invalid_input_names_the_input_without_echoing_it() {
    let n = net(vec![
        register_route(),
        route("https://oidc.eu-west-1.amazonaws.com/device_authorization", "", || {
            token_answer(400, "invalid_request")
        }),
    ]);
    let (step, _) = harness().command(n, NOW, "connect", &sso_input(), None, None).unwrap();
    let Step::Error(e) = step else { panic!("{step:?}") };
    assert_eq!(e.kind, ErrorKind::Refused);
    assert!(
        e.message
            .contains("did not accept the start URL and IAM Identity Center region"),
        "{}",
        e.message
    );
    assert!(e.message.contains("the start URL"), "{}", e.message);
    assert!(e.message.contains("IAM Identity Center region"), "{}", e.message);
    assert!(!e.message.contains("1234567890"), "{}", e.message);
}

// ---- apply: any AWS service, S3's canonicalization, headers, scopes, payload literals ----

/// What `aws-sigv4` sets on a request with these headers, with S3's settings (the path as sent,
/// encoded once, nothing normalized) or the default ones, and this payload.
fn reference_headers(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    payload: &PayloadHash,
    creds: (&str, &str, Option<&str>),
    (region, service): (&str, &str),
) -> Vec<(String, String)> {
    use aws_sigv4::http_request::{
        PercentEncodingMode, SignableBody, SignableRequest, SigningSettings, UriPathNormalizationMode, sign,
    };
    use aws_sigv4::sign::v4;
    let (ak, sk, token) = creds;
    let identity = aws_credential_types::Credentials::new(ak, sk, token.map(str::to_string), None, "test").into();
    let mut settings = SigningSettings::default();
    if service == "s3" {
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
    }
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service)
        .time(UNIX_EPOCH + Duration::from_secs(NOW))
        .settings(settings)
        .build()
        .unwrap()
        .into();
    let body = match payload {
        PayloadHash::Sha256(h) => SignableBody::Precomputed(h.clone()),
        PayloadHash::Literal(l) if l == "UNSIGNED-PAYLOAD" => SignableBody::UnsignedPayload,
        PayloadHash::Literal(_) => SignableBody::StreamingUnsignedPayloadTrailer,
    };
    let req = SignableRequest::new(method, url, headers.iter().copied(), body).unwrap();
    let (instructions, _) = sign(req, &params).unwrap().into_parts();
    let mut out: Vec<(String, String)> = instructions
        .headers()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect();
    out.sort();
    out
}

fn scoped(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    payload: PayloadHash,
    region: &str,
    service: &str,
) -> Request {
    Request {
        method: method.into(),
        url: url.into(),
        headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        scope: Some(lid_aws_harness::SigningScope {
            region: region.into(),
            service: service.into(),
        }),
        payload,
    }
}

fn sign_ok(req: &Request, stored: &Stored) -> Vec<(String, String)> {
    let (r, trace) = harness().apply(NOW, req, stored).unwrap();
    assert!(trace.requests.is_empty());
    sorted(r.unwrap_or_else(|e| panic!("{}: {e}", req.url)))
}

/// S3: the path as sent (one encoding, no normalization: `//`, dot segments, spaces, unicode and
/// reserved characters kept as the client encoded them), unsigned payload literals, the
/// `x-amz-content-sha256` and other headers: the same signature as the SDK's own signer.
#[test]
fn s3_apply_matches_aws_sigv4() {
    let unsigned = PayloadHash::Literal("UNSIGNED-PAYLOAD".into());
    let trailer = PayloadHash::Literal("STREAMING-UNSIGNED-PAYLOAD-TRAILER".into());
    let body_hash = PayloadHash::Sha256(sha256_hex(b"hello"));
    let empty = PayloadHash::Sha256(sha256_hex(b""));
    let cases: Vec<(&str, String, PayloadHash)> = vec![
        ("GET", "https://bkt.s3.us-east-1.amazonaws.com/".into(), empty.clone()),
        (
            "GET",
            "https://bkt.s3.us-east-1.amazonaws.com/a//b".into(),
            empty.clone(),
        ),
        ("GET", "https://bkt.s3.us-east-1.amazonaws.com//".into(), empty.clone()),
        (
            "GET",
            "https://bkt.s3.us-east-1.amazonaws.com/a/./b/../c".into(),
            empty.clone(),
        ),
        (
            "GET",
            "https://bkt.s3.us-east-1.amazonaws.com/a/b/..".into(),
            empty.clone(),
        ),
        (
            "PUT",
            "https://bkt.s3.us-east-1.amazonaws.com/my%20file%20(1).txt".into(),
            unsigned.clone(),
        ),
        (
            "PUT",
            "https://bkt.s3.us-east-1.amazonaws.com/%E1%88%B4%E2%82%AC/caf%C3%A9.txt".into(),
            trailer.clone(),
        ),
        (
            "PUT",
            "https://bkt.s3.us-east-1.amazonaws.com/a%2Bb%3Dc%26d%25e".into(),
            body_hash.clone(),
        ),
        (
            "PUT",
            "https://bkt.s3.us-east-1.amazonaws.com/dir/".into(),
            unsigned.clone(),
        ),
        (
            "GET",
            "https://bkt.s3.us-east-1.amazonaws.com/?list-type=2&prefix=a%2F%20b&delimiter=%2F&max-keys=1000".into(),
            empty.clone(),
        ),
        // Hive-style keys: botocore sends `=` and `:` encoded (`%3D`, `%3A`), Go leaves them raw.
        // Each client signs the path as it sent it, so the type does the same; both forms match
        // `aws-sigv4` (the path as given, encoded once).
        (
            "PUT",
            "https://bkt.s3.us-east-1.amazonaws.com/year=2020/month=01/part:0.parquet".into(),
            unsigned.clone(),
        ),
        (
            "PUT",
            "https://bkt.s3.us-east-1.amazonaws.com/year%3D2020/month%3D01/part%3A0.parquet".into(),
            unsigned.clone(),
        ),
        // Path style, another region, a bucket name with dots.
        (
            "GET",
            "https://s3.eu-west-1.amazonaws.com/bkt//k%20k".into(),
            empty.clone(),
        ),
        (
            "HEAD",
            "https://my.dotted.bucket.s3.eu-west-1.amazonaws.com/x//y".into(),
            empty.clone(),
        ),
        (
            "DELETE",
            "https://bkt.s3.us-east-1.amazonaws.com/k?versionId=abc%3D".into(),
            empty.clone(),
        ),
    ];
    for (method, url, payload) in cases {
        let region = if url.contains("eu-west-1") {
            "eu-west-1"
        } else {
            "us-east-1"
        };
        let hash = match &payload {
            PayloadHash::Sha256(h) | PayloadHash::Literal(h) => h.clone(),
        };
        let headers = [
            ("content-type", "text/plain"),
            ("x-amz-content-sha256", hash.as_str()),
            ("x-amz-meta-note", "  a   b  "),
        ];
        let req = scoped(method, &url, &headers, payload.clone(), region, "s3");
        let want = reference_headers(method, &url, &headers, &payload, (AK, SK, None), (region, "s3"));
        assert_eq!(sign_ok(&req, &keys_stored()), want, "{method} {url}");
        // With a session.
        let want = reference_headers(
            method,
            &url,
            &headers,
            &payload,
            (TMP_AK, TMP_SK, Some(TMP_TOKEN)),
            (region, "s3"),
        );
        assert_eq!(
            sign_ok(&req, &role_stored(NOW + 3000)),
            want,
            "{method} {url} (session)"
        );
    }
}

/// A header given more than once is signed with its values joined by `,` in order; names are
/// lower-case RFC 7230 tokens (`_` and `.` included).
#[test]
fn repeated_headers_and_token_names() {
    let empty = PayloadHash::Sha256(sha256_hex(b""));
    let url = "https://dynamodb.us-east-1.amazonaws.com/";
    let headers = [
        ("x-amz-meta-a", "one"),
        ("x_under.score", "u"),
        ("x-amz-meta-a", "  two  words "),
        ("content-type", "application/json"),
        ("x-amz-meta-a", "three"),
    ];
    let req = scoped("POST", url, &headers, empty.clone(), "us-east-1", "dynamodb");
    let want = reference_headers("POST", url, &headers, &empty, (AK, SK, None), ("us-east-1", "dynamodb"));
    assert_eq!(sign_ok(&req, &keys_stored()), want);
    // The same as the values joined by hand.
    let joined = [
        ("x-amz-meta-a", "one,two words,three"),
        ("x_under.score", "u"),
        ("content-type", "application/json"),
    ];
    let want = reference_headers("POST", url, &joined, &empty, (AK, SK, None), ("us-east-1", "dynamodb"));
    assert_eq!(sign_ok(&req, &keys_stored()), want);
    // The signature's own headers can't be repeated or given.
    for name in ["x-amz-date", "authorization", "x-amz-security-token"] {
        let req = scoped(
            "POST",
            url,
            &[(name, "a"), (name, "b")],
            empty.clone(),
            "us-east-1",
            "dynamodb",
        );
        assert!(harness().apply(NOW, &req, &keys_stored()).unwrap().0.is_err(), "{name}");
    }
    let req = scoped(
        "PUT",
        "https://bkt.s3.us-east-1.amazonaws.com/k",
        &[
            ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
        ],
        PayloadHash::Literal("UNSIGNED-PAYLOAD".into()),
        "us-east-1",
        "s3",
    );
    assert!(harness().apply(NOW, &req, &keys_stored()).unwrap().0.is_err());
    // 64 entries are the most, counted per entry (a repeated name counts each time).
    let ok: Vec<(String, String)> = (0..64).map(|i| ("x-r".to_string(), i.to_string())).collect();
    let too_many: Vec<(String, String)> = (0..65).map(|i| ("x-r".to_string(), i.to_string())).collect();
    for (headers, good) in [(ok, true), (too_many, false)] {
        let req = Request {
            headers,
            ..scoped("GET", url, &[], empty.clone(), "us-east-1", "dynamodb")
        };
        assert_eq!(harness().apply(NOW, &req, &keys_stored()).unwrap().0.is_ok(), good);
    }
    // Not tokens: upper case, a space, a colon, empty.
    for name in ["X-A", "x a", "x:a", "", "x\"a", "x(a)"] {
        let req = scoped("GET", url, &[(name, "1")], empty.clone(), "us-east-1", "dynamodb");
        let r = harness().apply(NOW, &req, &keys_stored()).unwrap().0;
        assert!(r.is_err_and(|e| e.contains("lower-case HTTP token")), "{name:?}");
    }
}

/// The same URLs are not signed for another service: the path must already be normalized.
#[test]
fn non_s3_services_refuse_a_path_they_would_have_to_normalize() {
    let empty = PayloadHash::Sha256(sha256_hex(b""));
    for url in [
        "https://bkt.dynamodb.us-east-1.amazonaws.com/a//b",
        "https://x.execute-api.us-east-1.amazonaws.com/a/./b",
        "https://x.execute-api.us-east-1.amazonaws.com/a/../b",
    ] {
        let req = scoped("GET", url, &[], empty.clone(), "us-east-1", "execute-api");
        let (r, _) = harness().apply(NOW, &req, &keys_stored()).unwrap();
        assert!(r.is_err_and(|e| e.contains("normalized")), "{url}");
    }
}

#[test]
fn other_services_and_hosts_match_aws_sigv4() {
    let json = PayloadHash::Sha256(sha256_hex(br#"{"TableName":"t"}"#));
    let empty = PayloadHash::Sha256(sha256_hex(b""));
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, &str, Vec<(&str, &str)>, PayloadHash, &str, &str)> = vec![
        (
            "POST",
            "https://dynamodb.us-east-1.amazonaws.com/",
            vec![
                ("content-type", "application/x-amz-json-1.0"),
                ("x-amz-target", "DynamoDB_20120810.DescribeTable"),
            ],
            json.clone(),
            "us-east-1",
            "dynamodb",
        ),
        (
            "GET",
            "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
            vec![("accept", "application/xml")],
            empty.clone(),
            "us-east-1",
            "sts",
        ),
        (
            "GET",
            "https://abc123.execute-api.eu-central-1.amazonaws.com/prod/items/a%20b",
            vec![("x-api-key", "k")],
            empty.clone(),
            "eu-central-1",
            "execute-api",
        ),
        // `.api.aws` hosts (the managed AWS MCP Server) and a service named by the client.
        (
            "POST",
            "https://aws-mcp.us-east-1.api.aws/mcp",
            vec![
                ("content-type", "application/json"),
                ("accept", "application/json, text/event-stream"),
            ],
            json.clone(),
            "us-east-1",
            "aws-mcp",
        ),
        // Bedrock with the client's scope, as the sandbox's SDKs send it.
        (
            "POST",
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/amazon.nova-pro-v1%3A0/converse",
            vec![("content-type", "application/json")],
            json.clone(),
            "us-east-1",
            "bedrock",
        ),
        (
            "GET",
            "https://ec2.us-west-2.amazonaws.com/?Action=DescribeRegions&Version=2016-11-15",
            vec![],
            empty.clone(),
            "us-west-2",
            "ec2",
        ),
    ];
    for (method, url, headers, payload, region, service) in cases {
        let req = scoped(method, url, &headers, payload.clone(), region, service);
        let want = reference_headers(method, url, &headers, &payload, (AK, SK, None), (region, service));
        assert_eq!(sign_ok(&req, &keys_stored()), want, "{url}");
        let want = reference_headers(
            method,
            url,
            &headers,
            &payload,
            (TMP_AK, TMP_SK, Some(TMP_TOKEN)),
            (region, service),
        );
        assert_eq!(sign_ok(&req, &role_stored(NOW + 3000)), want, "{url} (session)");
    }
}

/// `host`, if given, may only be the URL's own; the signature's own headers are refused; and what
/// would be signed unchecked is refused: a payload that disagrees with `x-amz-content-sha256`, a
/// literal that is not an unsigned one, upper-case or repeated header names, a malformed scope.
#[test]
fn apply_checks_headers_scope_and_payload() {
    let empty = PayloadHash::Sha256(sha256_hex(b""));
    let url = "https://bkt.s3.us-east-1.amazonaws.com/k";
    let host = "bkt.s3.us-east-1.amazonaws.com";
    // `host` equal to the URL's is accepted and signs the same as without it.
    let plain = scoped("GET", url, &[], empty.clone(), "us-east-1", "s3");
    let with_host = scoped("GET", url, &[("host", host)], empty.clone(), "us-east-1", "s3");
    assert_eq!(sign_ok(&plain, &keys_stored()), sign_ok(&with_host, &keys_stored()));

    let many: Vec<(String, String)> = (0..65).map(|i| (format!("x-h{i}"), "v".into())).collect();
    let big = vec![("x-big".to_string(), "v".repeat(16 * 1024))];
    let cases: Vec<(Request, &str)> = vec![
        (
            scoped(
                "GET",
                url,
                &[("host", "evil.example")],
                empty.clone(),
                "us-east-1",
                "s3",
            ),
            "host header",
        ),
        (
            scoped("GET", url, &[("authorization", "x")], empty.clone(), "us-east-1", "s3"),
            "signature sets",
        ),
        (
            scoped("GET", url, &[("x-amz-date", "x")], empty.clone(), "us-east-1", "s3"),
            "signature sets",
        ),
        (
            scoped(
                "GET",
                url,
                &[("x-amz-security-token", "x")],
                empty.clone(),
                "us-east-1",
                "s3",
            ),
            "signature sets",
        ),
        (
            scoped(
                "PUT",
                url,
                &[("x-amz-content-sha256", "UNSIGNED-PAYLOAD")],
                empty.clone(),
                "us-east-1",
                "s3",
            ),
            "differs",
        ),
        (
            scoped(
                "PUT",
                url,
                &[],
                PayloadHash::Literal("STREAMING-AWS4-HMAC-SHA256-PAYLOAD".into()),
                "us-east-1",
                "s3",
            ),
            "literal",
        ),
        (
            scoped(
                "PUT",
                url,
                &[],
                PayloadHash::Literal("anything".into()),
                "us-east-1",
                "s3",
            ),
            "literal",
        ),
        (
            scoped("PUT", url, &[], PayloadHash::Sha256("ABC".into()), "us-east-1", "s3"),
            "hash",
        ),
        (
            scoped("GET", url, &[("Content-Type", "x")], empty.clone(), "us-east-1", "s3"),
            "lower-case HTTP token",
        ),
        (
            scoped("GET", url, &[("x-a", "1\r\nx-b: 2")], empty.clone(), "us-east-1", "s3"),
            "line break",
        ),
        (scoped("GET", url, &[], empty.clone(), "US-EAST-1", "s3"), "scope"),
        (scoped("GET", url, &[], empty.clone(), "us-east-1", "s3/x"), "scope"),
        (scoped("GET", url, &[], empty.clone(), "", "s3"), "scope"),
        (scoped("GET", url, &[], empty.clone(), "us-east-1", ""), "scope"),
        (
            scoped(
                "GET",
                "https://bkt.s3.us-east-1.amazonaws.com/k%zz",
                &[],
                empty.clone(),
                "us-east-1",
                "s3",
            ),
            "escape",
        ),
        (
            scoped(
                "GET",
                "https://bkt.s3.us-east-1.amazonaws.com/k#frag",
                &[],
                empty.clone(),
                "us-east-1",
                "s3",
            ),
            "fragment",
        ),
        (
            scoped(
                "GET",
                "https://bkt.s3.us-east-1.amazonaws.com/a b",
                &[],
                empty.clone(),
                "us-east-1",
                "s3",
            ),
            "percent-encoded",
        ),
        (
            scoped(
                "GET",
                "https://bkt.s3.us-east-1.amazonaws.com/k?a=b+c",
                &[],
                empty.clone(),
                "us-east-1",
                "s3",
            ),
            "percent-encoded",
        ),
        (
            scoped(
                "GET",
                "https://u@bkt.s3.us-east-1.amazonaws.com/k",
                &[],
                empty.clone(),
                "us-east-1",
                "s3",
            ),
            "user info",
        ),
        (
            scoped(
                "GET",
                "https://bkt.s3.us-east-1.amazonaws.com:444/k",
                &[],
                empty.clone(),
                "us-east-1",
                "s3",
            ),
            "443",
        ),
        (
            Request {
                headers: many,
                ..scoped("GET", url, &[], empty.clone(), "us-east-1", "s3")
            },
            "too many",
        ),
        (
            Request {
                headers: big,
                ..scoped("GET", url, &[], empty.clone(), "us-east-1", "s3")
            },
            "too many",
        ),
    ];
    for (req, want) in cases {
        let (r, _) = harness().apply(NOW, &req, &keys_stored()).unwrap();
        let e = r.expect_err(&format!("{} {:?}", req.url, req.headers.first()));
        assert!(e.contains(want), "{}: {e}", req.url);
        assert_clean(&e);
    }
    // The sign-in hosts and look-alikes are not AWS API hosts.
    for url in [
        "https://d-1234567890.awsapps.com/start",
        "https://us-east-1.signin.aws/x",
        "https://s3.amazonaws.com.evil.example/",
        "https://amazonaws.com/",
        "https://xamazonaws.com/",
        "https://s3.us-east-1.amazonaws.com.cn/",
    ] {
        let req = scoped("GET", url, &[], empty.clone(), "us-east-1", "s3");
        let (r, _) = harness().apply(NOW, &req, &keys_stored()).unwrap();
        assert!(r.is_err_and(|e| e.contains("AWS API hosts")), "{url}");
    }
    // An expired session signs nothing, whatever the service.
    let req = scoped("GET", url, &[], empty, "us-east-1", "s3");
    let (r, _) = harness().apply(NOW, &req, &role_stored(NOW - 1)).unwrap();
    assert!(r.is_err_and(|e| e.contains("expired")));
}

// ---- operations: eks-token ----

fn b64url_decode(s: &str) -> String {
    assert!(
        !s.contains('=') && !s.contains('+') && !s.contains('/'),
        "not URL-safe unpadded: {s}"
    );
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("bad base64url"),
        } as u32;
        bits = bits << 6 | v;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn op(now: u64, stored: &Stored, name: &str, input: &[(&str, &str)]) -> Result<lid_aws_harness::OpResult, StepError> {
    let (r, trace) = harness().operation(no_net(), now, stored, name, &v(input)).unwrap();
    assert!(trace.requests.is_empty(), "eks-token needs no network");
    assert_trace_clean(&trace);
    r
}

fn stored_with(access_key_id: &str, secret_access_key: &str) -> Stored {
    Stored {
        secrets: v(&[("secret_access_key", secret_access_key)]),
        fields: v(&[("mode", "keys"), ("access_key_id", access_key_id), ("partition", "aws")]),
        state: br#"{"v":1}"#.to_vec(),
        expires_at: None,
    }
}

/// Tokens made by the AWS CLI itself (`aws eks get-token`, v2, 2026-12-09, with these example
/// keys and the clock at the time in the token) are reproduced byte for byte.
#[test]
fn eks_token_matches_the_aws_clis() {
    let cli_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    // `aws eks get-token --cluster-name my-cluster_1 --region eu-west-1`
    let want = "k8s-aws-v1.aHR0cHM6Ly9zdHMuZXUtd2VzdC0xLmFtYXpvbmF3cy5jb20vP0FjdGlvbj1HZXRDYWxsZXJJZGVudGl0eSZWZXJzaW9uPTIwMTEtMDYtMTUmWC1BbXotQWxnb3JpdGhtPUFXUzQtSE1BQy1TSEEyNTYmWC1BbXotQ3JlZGVudGlhbD1BS0lBSU9TRk9ETk43RVhBTVBMRSUyRjIwMjYxMjA5JTJGZXUtd2VzdC0xJTJGc3RzJTJGYXdzNF9yZXF1ZXN0JlgtQW16LURhdGU9MjAyNjEyMDlUMTcwMTQ0WiZYLUFtei1FeHBpcmVzPTYwJlgtQW16LVNpZ25lZEhlYWRlcnM9aG9zdCUzQngtazhzLWF3cy1pZCZYLUFtei1TaWduYXR1cmU9OWY0YjE1YTQ1MzhjMTk3ZWQ1MWJhOGUxZWNhYTMzOGMyMjdiODY4YTI5NjQ3ZjJkZDY4M2FjYzVhZGJmMWQ4Mg";
    let t0 = 1796835704;
    let r = op(
        t0,
        &stored_with("AKIAIOSFODNN7EXAMPLE", cli_key),
        "eks-token",
        &[("cluster", "my-cluster_1"), ("region", "eu-west-1")],
    )
    .unwrap();
    assert_eq!(r.values, v(&[("token", want)]));
    assert_eq!(r.expires_at, Some(t0 + 14 * 60));
    // The URL inside is what the CLI signed.
    let url = b64url_decode(want.strip_prefix("k8s-aws-v1.").unwrap());
    assert!(url.starts_with("https://sts.eu-west-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&"));
    assert!(url.contains("X-Amz-Expires=60&X-Amz-SignedHeaders=host%3Bx-k8s-aws-id&X-Amz-Signature="));

    // `AWS_SESSION_TOKEN=IQoJb3JpZ2luX2VjEXAMPLE/abc+def==` (temporary keys), cluster prod, us-east-1.
    let want = "k8s-aws-v1.aHR0cHM6Ly9zdHMudXMtZWFzdC0xLmFtYXpvbmF3cy5jb20vP0FjdGlvbj1HZXRDYWxsZXJJZGVudGl0eSZWZXJzaW9uPTIwMTEtMDYtMTUmWC1BbXotQWxnb3JpdGhtPUFXUzQtSE1BQy1TSEEyNTYmWC1BbXotQ3JlZGVudGlhbD1BU0lBRVhBTVBMRSUyRjIwMjYxMjA5JTJGdXMtZWFzdC0xJTJGc3RzJTJGYXdzNF9yZXF1ZXN0JlgtQW16LURhdGU9MjAyNjEyMDlUMTY0OTU5WiZYLUFtei1FeHBpcmVzPTYwJlgtQW16LVNpZ25lZEhlYWRlcnM9aG9zdCUzQngtazhzLWF3cy1pZCZYLUFtei1TZWN1cml0eS1Ub2tlbj1JUW9KYjNKcFoybHVYMlZqRVhBTVBMRSUyRmFiYyUyQmRlZiUzRCUzRCZYLUFtei1TaWduYXR1cmU9YThhMDkzZTcxZTgwNjc1NTM1MmFjM2FmOTc2YjRmYmIxMmQ3ZTc5ZWI1NDhiNTEzMGVlZjExZGM3NTA0ZWIxOA";
    let t1 = 1_796_834_999;
    let mut session = role_stored(t1 + 3000);
    // A role credential's session is what signs: set the example session in its state.
    session.state = State {
        v: 1,
        session: Some(Session {
            access_key_id: "ASIAEXAMPLE".into(),
            secret_access_key: cli_key.into(),
            session_token: "IQoJb3JpZ2luX2VjEXAMPLE/abc+def==".into(),
            expires_at: t1 + 3000,
        }),
        sso: None,
    }
    .encode()
    .unwrap();
    let r = op(
        t1,
        &session,
        "eks-token",
        &[("cluster", "prod"), ("region", "us-east-1")],
    )
    .unwrap();
    assert_eq!(r.values, v(&[("token", want)]));
    assert_eq!(r.expires_at, Some(t1 + 14 * 60));
}

#[test]
fn eks_token_is_capped_by_the_session_and_needs_a_live_one() {
    let input = [("cluster", "c1"), ("region", "us-east-1")];
    let r = op(NOW, &role_stored(NOW + 100), "eks-token", &input).unwrap();
    assert_eq!(r.expires_at, Some(NOW + 100));
    let r = op(NOW, &role_stored(NOW + 5000), "eks-token", &input).unwrap();
    assert_eq!(r.expires_at, Some(NOW + 840));
    let e = op(NOW, &role_stored(NOW - 1), "eks-token", &input).unwrap_err();
    assert!(e.message.contains("expired"), "{}", e.message);
    assert_eq!(e.kind, ErrorKind::Refused);
    assert_clean(&e.message);
}

#[test]
fn eks_token_refuses_what_it_should_not_sign() {
    let keys = keys_stored();
    let long = "a".repeat(101);
    let bad: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("eks-token", vec![]),
        ("eks-token", vec![("cluster", "c")]),
        (
            "eks-token",
            vec![("cluster", "c"), ("region", "us-east-1"), ("role_arn", "x")],
        ),
        (
            "eks-token",
            vec![("cluster", "c"), ("cluster", "d"), ("region", "us-east-1")],
        ),
        ("eks-token", vec![("cluster", ""), ("region", "us-east-1")]),
        ("eks-token", vec![("cluster", "-c"), ("region", "us-east-1")]),
        ("eks-token", vec![("cluster", "c/d"), ("region", "us-east-1")]),
        ("eks-token", vec![("cluster", "c d"), ("region", "us-east-1")]),
        ("eks-token", vec![("cluster", "c\nd"), ("region", "us-east-1")]),
        ("eks-token", vec![("cluster", "c.d"), ("region", "us-east-1")]),
        ("eks-token", vec![("cluster", &long), ("region", "us-east-1")]),
        ("eks-token", vec![("cluster", "c"), ("region", "evil.example")]),
        (
            "eks-token",
            vec![("cluster", "c"), ("region", "us-east-1.evil.example/")],
        ),
        ("eks-token", vec![("cluster", "c"), ("region", "US-EAST-1")]),
        ("eks-token", vec![("cluster", "c"), ("region", "")]),
        ("eks-token", vec![("region", "us-east-1"), ("cluster", "c"), ("x", "y")]),
    ];
    for (name, input) in bad {
        let r = op(NOW, &keys, name, &input);
        assert!(r.is_err(), "{input:?}");
        assert_clean(&r.unwrap_err().message);
    }
    // Only the metadata's names reach the type: the host refuses any other.
    for name in ["", "EKS-TOKEN", "eks-token ", "get-caller-identity", "assume-role"] {
        let input = v(&[("cluster", "c"), ("region", "us-east-1")]);
        assert!(
            harness().operation(no_net(), NOW, &keys, name, &input).is_err(),
            "{name}"
        );
    }
    // The token holds nothing secret: the secret key is not in it.
    let r = op(NOW, &keys, "eks-token", &[("cluster", "c"), ("region", "us-east-1")]).unwrap();
    let token = &r.values[0].1;
    let url = b64url_decode(token.strip_prefix("k8s-aws-v1.").unwrap());
    assert!(!token.contains(SK) && !url.contains(SK));
    assert!(url.contains(&format!("X-Amz-Credential={AK}%2F")));
    // Longer than the host allows a sandbox result to live: it never exceeds an hour.
    assert!(r.expires_at.unwrap() <= NOW + 3600);
}

#[test]
fn eks_token_signs_for_an_sso_session_too() {
    let r = op(
        NOW,
        &sso_stored(NOW + 3000, NOW + 3000),
        "eks-token",
        &[("cluster", "c"), ("region", "eu-west-1")],
    )
    .unwrap();
    let url = b64url_decode(r.values[0].1.strip_prefix("k8s-aws-v1.").unwrap());
    assert!(url.contains("X-Amz-Security-Token="), "{url}");
    assert_eq!(r.expires_at, Some(NOW + 840));
}

/// The managed AWS MCP Server (epic 117 amendment AI21, AI24): the forward sends the scope
/// `{region: us-east-1, service: aws-mcp}` for `POST https://aws-mcp.us-east-1.api.aws/mcp` with
/// the body's SHA-256 and no other headers (Lid signs `host` and `x-amz-date`, as for Bedrock).
/// The type signs it exactly as botocore's SigV4 would for service `aws-mcp`.
#[test]
fn apply_signs_the_aws_mcp_server_as_service_aws_mcp() {
    let url = "https://aws-mcp.us-east-1.api.aws/mcp";
    // `_meta` is in the body, so it is inside the hash.
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"AWS_REGION":"eu-west-1"}}}"#;
    let payload = PayloadHash::Sha256(sha256_hex(body));
    let req = scoped("POST", url, &[], payload.clone(), "us-east-1", "aws-mcp");
    for (stored, creds) in [
        (keys_stored(), (AK, SK, None)),
        (role_stored(NOW + 3000), (TMP_AK, TMP_SK, Some(TMP_TOKEN))),
    ] {
        let got = sign_ok(&req, &stored);
        assert_eq!(
            got,
            reference_headers("POST", url, &[], &payload, creds, ("us-east-1", "aws-mcp"))
        );
        let auth = &got.iter().find(|(k, _)| k == "authorization").expect("authorization").1;
        assert!(auth.contains("/us-east-1/aws-mcp/aws4_request"), "{auth}");
        assert!(auth.contains("SignedHeaders=host;x-amz-date"), "{auth}");
        assert_eq!(creds.2.is_some(), got.iter().any(|(k, _)| k == "x-amz-security-token"));
    }
    // A scope for another service gives another signature: the service is the scope's, not the host's.
    let other = scoped("POST", url, &[], payload, "us-east-1", "bedrock");
    assert_ne!(sign_ok(&other, &keys_stored()), sign_ok(&req, &keys_stored()));
}
