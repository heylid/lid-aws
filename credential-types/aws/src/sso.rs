//! IAM Identity Center: the OIDC device flow (`oidc.<region>.amazonaws.com`) and role
//! credentials (`portal.sso.<region>.amazonaws.com`). JSON answers.

use serde::Deserialize;
use serde_json::json;

use crate::net::{Fail, Host, HttpReq, HttpResp, send, transient};
use crate::redact::{Redactor, UPSTREAM_MAX};
use crate::state::Session;
use crate::sts::session_ok;
use crate::util::uri_encode;

const MAX_TOKEN: usize = 8192;
/// The poll interval's floor (contract §1.9).
pub const MIN_INTERVAL: u32 = 5;

#[derive(Clone, Debug)]
pub struct Client {
    pub id: String,
    pub secret: String,
    pub expires_at: u64,
}

pub struct Device {
    pub device_code: String,
    pub user_code: String,
    pub verification_url: String,
    pub interval_s: u32,
    pub expires_in_s: u32,
}

pub struct Tokens {
    pub access_token: String,
    pub expires_at: u64,
    pub refresh_token: Option<String>,
}

pub enum Poll {
    Pending,
    SlowDown,
    Done(Tokens),
}

fn token_ok(t: &str) -> bool {
    !t.is_empty() && t.len() <= MAX_TOKEN && t.bytes().all(|b| b.is_ascii_graphic())
}

fn post_json<H: Host>(
    h: &mut H,
    red: &Redactor,
    what: &str,
    region: &str,
    path: &str,
    body: serde_json::Value,
) -> Result<HttpResp, Fail> {
    let req = HttpReq {
        method: "POST".into(),
        url: format!("https://oidc.{region}.amazonaws.com{path}"),
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
    };
    send(h, red, what, req)
}

/// The OAuth error of an OIDC answer: the body's `error`, or the `x-amzn-errortype` header.
fn oauth_error(r: &HttpResp) -> (String, String) {
    #[derive(Deserialize)]
    struct E {
        error: Option<String>,
        error_description: Option<String>,
        message: Option<String>,
    }
    let e: Option<E> = serde_json::from_slice(&r.body).ok();
    let from_header = r.header("x-amzn-errortype").map(|t| {
        match t.split(':').next().unwrap_or("") {
            "AuthorizationPendingException" => "authorization_pending",
            "SlowDownException" | "SlowDown" => "slow_down",
            "ThrottlingException" | "TooManyRequestsException" | "Throttling" | "RequestLimitExceeded" => "throttling",
            "RequestTimeoutException" | "RequestTimeout" => "request_timeout",
            "ExpiredTokenException" => "expired_token",
            "AccessDeniedException" => "access_denied",
            "InvalidGrantException" => "invalid_grant",
            "InvalidClientException" => "invalid_client",
            "UnauthorizedClientException" => "unauthorized_client",
            _ => "",
        }
        .to_string()
    });
    let code = e
        .as_ref()
        .and_then(|e| e.error.clone())
        .or(from_header)
        .unwrap_or_default();
    let desc = e.and_then(|e| e.error_description.or(e.message)).unwrap_or_default();
    (code, desc)
}

/// The exception name in an AWS error type, without what may prefix or follow it: a namespace
/// (`com.amazonaws.sso#ThrottlingException`) or a `:…` suffix (the `x-amzn-errortype` header's).
fn errortype_name(v: &str) -> &str {
    let v = v.split(':').next().unwrap_or("");
    let v = v.rsplit('#').next().unwrap_or(v);
    v.rsplit('.').next().unwrap_or(v)
}

/// Whether an answer is throttling or a timeout, which retrying may pass even on the refresh
/// grant: AWS documents `slow_down` and `ThrottlingException` at 400 and
/// `RequestTimeoutException` at 408 there, and 429 anywhere. The name may be the body's `error`,
/// the `x-amzn-errortype` header (the ones `oauth_error` doesn't map show no code in the
/// message), or a body's `__type`.
fn throttled(r: &HttpResp) -> bool {
    const NAMES: [&str; 8] = [
        "ThrottlingException",
        "SlowDownException",
        "TooManyRequestsException",
        "RequestTimeoutException",
        // The spellings `sts.rs` treats as throttling, and botocore's timeout/slow-down names:
        // this endpoint is restJson and documents only the four above, but defence in depth.
        "Throttling",
        "RequestLimitExceeded",
        "RequestTimeout",
        "SlowDown",
    ];
    if matches!(r.status, 408 | 429) {
        return true;
    }
    let code = oauth_error(r).0;
    if code == "slow_down" || NAMES.contains(&errortype_name(&code)) {
        return true;
    }
    if let Some(h) = r.header("x-amzn-errortype")
        && NAMES.contains(&errortype_name(h))
    {
        return true;
    }
    #[derive(Deserialize)]
    struct T {
        #[serde(rename = "__type")]
        ty: Option<String>,
    }
    serde_json::from_slice::<T>(&r.body)
        .ok()
        .and_then(|t| t.ty)
        .is_some_and(|v| NAMES.contains(&errortype_name(&v)))
}

/// `input` names what the user gave that this call sends (the start URL and IAM Identity
/// Center region; the account and role), if any: AWS's `invalid_request` or 404 on such a
/// call is a refusal of it (a choice: it could also be the type's own request, but the user
/// can only change their input). This call sends the start URL to the endpoint of the
/// region the user gave, so `invalid_request` refuses the pair, not the start URL alone.
fn failure(red: &Redactor, what: &str, r: &HttpResp, input: Option<&str>) -> Fail {
    let (code, desc) = oauth_error(r);
    let code = red.clean(&code, 64);
    let desc = red.clean(&desc, UPSTREAM_MAX);
    let mut text = format!("{what}: AWS refused the request ({}", r.status);
    if !code.is_empty() {
        text.push(' ');
        text.push_str(&code);
    }
    text.push(')');
    if !desc.is_empty() {
        text.push_str(": ");
        text.push_str(&desc);
    }
    let auth = matches!(
        code.as_str(),
        "invalid_grant" | "expired_token" | "invalid_client" | "unauthorized_client" | "access_denied"
    ) || matches!(r.status, 401 | 403);
    let invalid_input = input.is_some() && (code == "invalid_request" || r.status == 404);
    if invalid_input && !transient(r.status) {
        // Says which input, never its value; AWS's own text follows only if it gave one.
        let subject = input.unwrap_or("the start URL, account or role");
        let mut m = format!("{what}: AWS did not accept {subject} ({}", r.status);
        if !code.is_empty() {
            m.push(' ');
            m.push_str(&code);
        }
        m.push(')');
        if !desc.is_empty() {
            m.push_str(": ");
            m.push_str(&desc);
        }
        return Fail::Refused(m);
    }
    if auth && !transient(r.status) {
        Fail::Auth(text)
    } else {
        Fail::Other(text)
    }
}

fn unreadable(what: &str) -> Fail {
    Fail::Other(format!("{what}: AWS's answer is unreadable"))
}

fn unreadable_part(what: &str, part: &str) -> Fail {
    Fail::Other(format!(
        "{what}: AWS's answer is unreadable ({part} is not in the expected form)"
    ))
}

fn parse<T: for<'a> Deserialize<'a>>(what: &str, r: &HttpResp) -> Result<T, Fail> {
    serde_json::from_slice(&r.body).map_err(|_| unreadable(what))
}

pub fn register_client<H: Host>(h: &mut H, red: &Redactor, region: &str) -> Result<Client, Fail> {
    const WHAT: &str = "Registering with IAM Identity Center";
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct R {
        client_id: String,
        client_secret: String,
        client_secret_expires_at: u64,
    }
    let body = json!({"clientName": "lid", "clientType": "public", "scopes": ["sso:account:access"]});
    let r = post_json(h, red, WHAT, region, "/client/register", body)?;
    if r.status != 200 {
        return Err(failure(red, WHAT, &r, None));
    }
    let c: R = parse(WHAT, &r)?;
    if !token_ok(&c.client_id) || !token_ok(&c.client_secret) || c.client_secret_expires_at <= h.now() {
        return Err(unreadable(WHAT));
    }
    Ok(Client {
        id: c.client_id,
        secret: c.client_secret,
        expires_at: c.client_secret_expires_at,
    })
}

/// A verification URL the user may be sent to (it is shown, never fetched; amendment 5.3): https
/// on `<region>.signin.aws` (what IAM Identity Center answers today:
/// `https://<region>.signin.aws/platform/authorize?request_uri=urn%3A...&identitystore_id=d-...`),
/// `device.sso.<region>.amazonaws.com` or the start URL's own host (AWS's SDK docs show
/// `https://<name>.awsapps.com/start/#/device?user_code=...`), then nothing, a path, a
/// query or a fragment; no port or user info; printable ASCII, none of the characters a link
/// could break out with.
pub fn verification_url_ok(u: &str, region: &str, start_url: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, tail) = rest.split_at(host_end);
    let start_host = start_url
        .strip_prefix("https://")
        .and_then(|r| r.split('/').next())
        .unwrap_or("");
    let host_ok = (!start_host.is_empty() && start_host.ends_with(".awsapps.com") && host == start_host)
        || (crate::fields::is_region(region)
            && (host == format!("device.sso.{region}.amazonaws.com") || host == format!("{region}.signin.aws")));
    host_ok
        && u.len() <= 2048
        && (tail.is_empty() || tail.starts_with(['/', '?', '#']))
        && u.bytes().all(|b| {
            b.is_ascii_graphic() && !matches!(b, b'"' | b'<' | b'>' | b'\\' | b'`' | b'{' | b'}' | b'|' | b'^')
        })
        && u.bytes().filter(|&b| b == b'#').count() <= 1
}

/// The user code is shown to the user to type or compare. AWS's own example is a long mixed-case
/// alphanumeric string, real ones look like `QCFK-N451`: letters, digits and `-`, up to 128.
fn user_code_ok(c: &str) -> bool {
    !c.is_empty() && c.len() <= 128 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn start_device<H: Host>(
    h: &mut H,
    red: &Redactor,
    region: &str,
    client: &Client,
    start_url: &str,
) -> Result<Device, Fail> {
    const WHAT: &str = "Starting the IAM Identity Center sign-in";
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct R {
        device_code: String,
        user_code: String,
        verification_uri: String,
        verification_uri_complete: Option<String>,
        expires_in: u32,
        interval: Option<u32>,
    }
    let body = json!({"clientId": client.id, "clientSecret": client.secret, "startUrl": start_url});
    let r = post_json(h, red, WHAT, region, "/device_authorization", body)?;
    if r.status != 200 {
        return Err(failure(
            red,
            WHAT,
            &r,
            Some("the start URL and IAM Identity Center region"),
        ));
    }
    let d: R = parse(WHAT, &r)?;
    let url = match d.verification_uri_complete {
        Some(u) if verification_url_ok(&u, region, start_url) => u,
        _ => d.verification_uri,
    };
    // Each check names what failed, never the value (it may be a secret or the user's).
    if !token_ok(&d.device_code) {
        return Err(unreadable_part(WHAT, "the device code"));
    }
    if !user_code_ok(&d.user_code) {
        return Err(unreadable_part(WHAT, "the user code"));
    }
    if !verification_url_ok(&url, region, start_url) {
        return Err(unreadable_part(WHAT, "the sign-in link"));
    }
    if d.expires_in == 0 {
        return Err(unreadable_part(WHAT, "the expiry"));
    }
    Ok(Device {
        device_code: d.device_code,
        user_code: d.user_code,
        verification_url: url,
        interval_s: d.interval.unwrap_or(MIN_INTERVAL).clamp(MIN_INTERVAL, 60),
        expires_in_s: d.expires_in.min(1800),
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenR {
    access_token: String,
    expires_in: u64,
    refresh_token: Option<String>,
}

fn tokens(now: u64, what: &str, r: &HttpResp, old_refresh: Option<&str>) -> Result<Tokens, Fail> {
    let t: TokenR = parse(what, r)?;
    let refresh = t.refresh_token.or(old_refresh.map(str::to_string));
    if !token_ok(&t.access_token) || t.expires_in == 0 || refresh.as_deref().is_some_and(|r| !token_ok(r)) {
        return Err(unreadable(what));
    }
    Ok(Tokens {
        access_token: t.access_token,
        expires_at: now + t.expires_in.min(86_400 * 30),
        refresh_token: refresh,
    })
}

pub fn poll_device<H: Host>(
    h: &mut H,
    red: &Redactor,
    region: &str,
    client: &Client,
    device_code: &str,
) -> Result<Poll, Fail> {
    const WHAT: &str = "Signing in to IAM Identity Center";
    let body = json!({
        "clientId": client.id,
        "clientSecret": client.secret,
        "grantType": "urn:ietf:params:oauth:grant-type:device_code",
        "deviceCode": device_code,
    });
    let r = post_json(h, red, WHAT, region, "/token", body)?;
    if r.status == 200 {
        return Ok(Poll::Done(tokens(h.now(), WHAT, &r, None)?));
    }
    match oauth_error(&r).0.as_str() {
        "authorization_pending" if r.status == 400 => Ok(Poll::Pending),
        "slow_down" if r.status == 400 => Ok(Poll::SlowDown),
        _ => Err(failure(red, WHAT, &r, None)),
    }
}

pub fn refresh_token<H: Host>(
    h: &mut H,
    red: &Redactor,
    region: &str,
    client: &Client,
    refresh: &str,
) -> Result<Tokens, Fail> {
    const WHAT: &str = "Renewing the IAM Identity Center sign-in";
    let body = json!({
        "clientId": client.id,
        "clientSecret": client.secret,
        "grantType": "refresh_token",
        "refreshToken": refresh,
    });
    let r = post_json(h, red, WHAT, region, "/token", body)?;
    if r.status != 200 {
        // The request carries only what was stored at sign-in (the client and the refresh token),
        // so a non-transient 4xx can't be fixed by retrying, whatever its code (AWS answers
        // `400 invalid_request` once the sign-in has ended): sign in again. Throttling and
        // timeouts stay transient (`throttled`): AWS answers them at 400/408 on this grant, they
        // may pass, they are per Identity Center instance, and `needs-reauth` is sticky. 429 and
        // 5xx stay transient too. Same message, same redaction.
        let fail = failure(red, WHAT, &r, None);
        let fail = if throttled(&r) {
            match fail {
                Fail::Auth(m) | Fail::Refused(m) => Fail::Other(m),
                f => f,
            }
        } else {
            match fail {
                Fail::Other(m) if (400..500).contains(&r.status) && !transient(r.status) => Fail::Auth(m),
                f => f,
            }
        };
        return Err(fail);
    }
    tokens(h.now(), WHAT, &r, Some(refresh))
}

pub fn role_credentials<H: Host>(
    h: &mut H,
    red: &Redactor,
    region: &str,
    access_token: &str,
    account: &str,
    role: &str,
) -> Result<Session, Fail> {
    const WHAT: &str = "Getting the role's credentials";
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Rc {
        access_key_id: String,
        secret_access_key: String,
        session_token: String,
        /// Milliseconds since the epoch.
        expiration: u64,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct R {
        role_credentials: Rc,
    }
    let req = HttpReq {
        method: "GET".into(),
        url: format!(
            "https://portal.sso.{region}.amazonaws.com/federation/credentials?account_id={}&role_name={}",
            uri_encode(account.as_bytes(), false),
            uri_encode(role.as_bytes(), false)
        ),
        headers: vec![("x-amz-sso_bearer_token".into(), access_token.into())],
        body: Vec::new(),
    };
    let r = send(h, red, WHAT, req)?;
    if r.status != 200 {
        return Err(failure(red, WHAT, &r, Some("the account or role")));
    }
    let c: R = parse(WHAT, &r)?;
    let s = Session {
        access_key_id: c.role_credentials.access_key_id,
        secret_access_key: c.role_credentials.secret_access_key,
        session_token: c.role_credentials.session_token,
        expires_at: c.role_credentials.expiration / 1000,
    };
    if !session_ok(h.now(), &s) {
        return Err(unreadable(WHAT));
    }
    Ok(s)
}
