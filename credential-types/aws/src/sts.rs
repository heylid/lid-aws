//! STS: `AssumeRole` and `GetCallerIdentity` (query API, XML answers), signed with SigV4.

use crate::fields::is_region;
use crate::net::{Fail, Host, HttpReq, HttpResp, send, transient};
use crate::redact::{Redactor, UPSTREAM_MAX};
use crate::sigv4::{self, Credentials};
use crate::state::Session;
use crate::util::{form_encode, parse_rfc3339_utc, sha256_hex};
use crate::xml::leaf;

pub const SESSION_SECONDS: u64 = 3600;
const MAX_TOKEN: usize = 8192;

/// STS's endpoint and signing region for a partition: `sts.us-east-1.amazonaws.com` for `aws` (a
/// regional endpoint: its session tokens are valid in every region, opt-in ones included, unlike
/// the global endpoint's; always active), `sts.us-gov-west-1.amazonaws.com` for `aws-us-gov`.
/// Others (`aws-cn` is not under `.amazonaws.com`) are refused (contract amendment 2.1).
pub fn endpoint(partition: &str) -> Result<(String, String), String> {
    match partition {
        "aws" => Ok(("sts.us-east-1.amazonaws.com".into(), "us-east-1".into())),
        "aws-us-gov" => Ok(("sts.us-gov-west-1.amazonaws.com".into(), "us-gov-west-1".into())),
        p => Err(format!(
            "the AWS partition {} is not supported",
            if p.len() <= 16 { p } else { "given" }
        )),
    }
}

/// The regional endpoint (`sts.<region>.amazonaws.com`).
pub fn regional(region: &str) -> Result<(String, String), String> {
    if !is_region(region) {
        return Err("not a region".into());
    }
    Ok((format!("sts.{region}.amazonaws.com"), region.to_string()))
}

pub fn partition_of_arn(arn: &str) -> &str {
    arn.split(':').nth(1).unwrap_or("")
}

fn signed_request(
    h: &impl Host,
    creds: &Credentials,
    (host, region): &(String, String),
    method: &str,
    query: &str,
    body: Vec<u8>,
) -> Result<HttpReq, Fail> {
    let url_s = if query.is_empty() {
        format!("https://{host}/")
    } else {
        format!("https://{host}/?{query}")
    };
    let url = sigv4::parse_url(&url_s, sigv4::PathMode::Strict).map_err(|e| Fail::Other(format!("STS: {e}")))?;
    let mut headers = Vec::new();
    if !body.is_empty() {
        headers.push((
            "content-type".to_string(),
            "application/x-www-form-urlencoded; charset=utf-8".to_string(),
        ));
    }
    let signed = sigv4::sign(
        &sigv4::Request {
            method,
            url: &url,
            path: sigv4::PathMode::Strict,
            payload: &sha256_hex(&body),
            region,
            service: "sts",
            time: h.now(),
            extra_headers: &[],
        },
        creds,
    )
    .map_err(|e| Fail::Other(format!("STS: {e}")))?;
    headers.push(("authorization".into(), signed.authorization));
    headers.push(("x-amz-date".into(), signed.amz_date));
    if let Some(t) = &creds.session_token {
        headers.push(("x-amz-security-token".into(), t.clone()));
    }
    Ok(HttpReq {
        method: method.into(),
        url: url_s,
        headers,
        body,
    })
}

fn error(red: &Redactor, what: &str, r: &HttpResp) -> Fail {
    let body = String::from_utf8_lossy(&r.body);
    let code = leaf(&body, "Code").map(|c| red.clean(&c, 64)).unwrap_or_default();
    let message = leaf(&body, "Message")
        .map(|m| red.clean(&m, UPSTREAM_MAX))
        .unwrap_or_default();
    let mut text = format!("{what}: AWS refused the request ({}", r.status);
    if !code.is_empty() {
        text.push(' ');
        text.push_str(&code);
    }
    text.push(')');
    if !message.is_empty() {
        text.push_str(": ");
        text.push_str(&message);
    }
    // Retrying may help: throttling, a clock off (the host's or AWS's), the identity provider
    // unreachable. Everything else in 4xx is AWS refusing the credential.
    let retryable = matches!(
        code.as_str(),
        "Throttling"
            | "ThrottlingException"
            | "RequestLimitExceeded"
            | "RequestExpired"
            | "RequestTimeTooSkewed"
            | "IDPCommunicationError"
    ) || (code == "SignatureDoesNotMatch" && message.to_ascii_lowercase().contains("expired"));
    if transient(r.status) || retryable || !(400..500).contains(&r.status) {
        Fail::Other(text)
    } else {
        Fail::Auth(text)
    }
}

fn unreadable(what: &str) -> Fail {
    Fail::Other(format!("{what}: AWS's answer is unreadable"))
}

pub fn assume_role<H: Host>(
    h: &mut H,
    red: &Redactor,
    base: &Credentials,
    role_arn: &str,
    external_id: Option<&str>,
    session_name: &str,
) -> Result<Session, Fail> {
    const WHAT: &str = "Assuming the role";
    let ep = endpoint(partition_of_arn(role_arn)).map_err(Fail::Refused)?;
    let duration = SESSION_SECONDS.to_string();
    let mut pairs = vec![
        ("Action", "AssumeRole"),
        ("Version", "2011-06-15"),
        ("RoleArn", role_arn),
        ("RoleSessionName", session_name),
        ("DurationSeconds", duration.as_str()),
    ];
    if let Some(e) = external_id {
        pairs.push(("ExternalId", e));
    }
    let req = signed_request(h, base, &ep, "POST", "", form_encode(&pairs).into_bytes())?;
    let r = send(h, red, WHAT, req)?;
    if r.status != 200 {
        return Err(error(red, WHAT, &r));
    }
    let body = std::str::from_utf8(&r.body).map_err(|_| unreadable(WHAT))?;
    session_from(h.now(), body, WHAT)
}

/// The keys in an `AssumeRole` answer, checked.
fn session_from(now: u64, body: &str, what: &str) -> Result<Session, Fail> {
    let get = |t: &str| leaf(body, t).ok_or_else(|| unreadable(what));
    let s = Session {
        access_key_id: get("AccessKeyId")?,
        secret_access_key: get("SecretAccessKey")?,
        session_token: get("SessionToken")?,
        expires_at: parse_rfc3339_utc(&get("Expiration")?).ok_or_else(|| unreadable(what))?,
    };
    if !session_ok(now, &s) {
        return Err(unreadable(what));
    }
    Ok(s)
}

/// Temporary keys look like temporary keys and are not already expired.
pub fn session_ok(now: u64, s: &Session) -> bool {
    let token_ok = |t: &str| !t.is_empty() && t.len() <= MAX_TOKEN && t.bytes().all(|b| b.is_ascii_graphic());
    let key_ok = s.access_key_id.len() >= 16
        && s.access_key_id.len() <= 128
        && s.access_key_id.bytes().all(|b| b.is_ascii_alphanumeric());
    let secret_ok =
        (16..=128).contains(&s.secret_access_key.len()) && s.secret_access_key.bytes().all(|b| b.is_ascii_graphic());
    key_ok && secret_ok && token_ok(&s.session_token) && s.expires_at > now
}

/// `GetCallerIdentity`: the account id (12 digits) of whoever the credentials are.
pub fn caller_account<H: Host>(
    h: &mut H,
    red: &Redactor,
    creds: &Credentials,
    ep: &(String, String),
) -> Result<String, Fail> {
    const WHAT: &str = "Checking the credential";
    let req = signed_request(
        h,
        creds,
        ep,
        "GET",
        "Action=GetCallerIdentity&Version=2011-06-15",
        Vec::new(),
    )?;
    let r = send(h, red, WHAT, req)?;
    if r.status != 200 {
        return Err(error(red, WHAT, &r));
    }
    let body = std::str::from_utf8(&r.body).map_err(|_| unreadable(WHAT))?;
    let account = leaf(body, "Account").ok_or_else(|| unreadable(WHAT))?;
    if account.len() != 12 || !account.bytes().all(|b| b.is_ascii_digit()) {
        return Err(unreadable(WHAT));
    }
    Ok(account)
}
