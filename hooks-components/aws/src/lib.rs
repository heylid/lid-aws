//! The `aws` hooks component (`lid:hooks-component@0.1.0`, epic
//! heylid/lid-system-docs#230, IN8/IN9, Decision 20): EventBridge provisioning
//! for the `aws.cloudwatch_alarm` direct type.
//!
//! One registration is one AWS region. `register` creates, in order, an
//! EventBridge **connection** (API-key auth: the `X-Lid-Secret` header whose
//! value is the `{{lid:generated-secret}}` marker — the host substitutes the
//! Lid-generated registration secret host-side, so this guest never sees it),
//! ensures the shared Lid **invocation role** EventBridge assumes to call API
//! destinations (see `ensure_invocation_role`; never deleted here), an **API
//! destination** at the registration's Lid endpoint, a **rule**
//! matching every CloudWatch alarm state change, and a **target** binding
//! rule to destination (carrying that role's ARN: real EventBridge refuses
//! an API-destination target without one). The structured handle returned is
//! `{connection, destination, rule}` (resource *names*: the describe/delete
//! APIs below take names, not ARNs). `unregister` deletes in reverse order
//! and tolerates 404s; `status` describes destination and rule (EventBridge
//! has no describe-connection call); `list_targets` returns operable regions
//! — for every credential mode (SSO included) the account's enabled regions
//! (`ec2:DescribeRegions`). An SSO credential's configured region is only
//! the hint that picks the `DescribeRegions` endpoint's partition, never
//! the offered set (this supersedes Decision 20's SSO singleton).
//!
//! The bound `aws` credential slot is applied host-side by lid-extensions
//! (SigV4), so every request here is a plain unsigned EventBridge/EC2 call
//! and no credential — and no registration secret beyond the marker — ever
//! reaches this guest. Errors are returned as JSON objects with a mapped
//! category (`permission_denied`, `not_found`, `validation_failed`,
//! `rate_limited`, `provider_unavailable`; IN9) rather than guest traps, so
//! lid-profiles can record per-target failures. Provider messages are
//! truncated and marker literals redacted; upstream bodies are never echoed
//! whole.
//!
//! Input contract (lid-profiles builds the JSON; see `docs/hooks.md` for the
//! canonical fields — common aliases are accepted): `target`/`region` (the
//! region), `endpoint_url`, `registration_id`/`instance_id`, `handle`
//! (`{connection, destination, rule}`), and the slot credential's non-secret
//! facts under `credential` (`mode`, `sso_region`, `partition`, …).

#[allow(dead_code, clippy::all, unsafe_op_in_unsafe_fn)]
mod bindings {
    wit_bindgen::generate!({ path: "../../wit/hooks", world: "hooks-component" });
}

use serde_json::{Value, json};

pub const SLUG: &str = "aws";
/// The header the connection sends the registration secret in. Must match
/// `signature.header` in `hooks/aws.yaml`.
pub const SECRET_HEADER: &str = "X-Lid-Secret";
/// Marker the host replaces with the Lid-generated registration secret
/// (lid-extensions EX8). The guest only ever emits the marker text.
pub const SECRET_MARKER: &str = "{{lid:generated-secret}}";
/// The PutTargets target id. Deterministic so `unregister` can remove the
/// target from the handle's names alone.
pub const TARGET_ID: &str = "lid-1";
/// The shared invocation role EventBridge assumes to invoke Lid's API
/// destinations (`events:InvokeApiDestination`). One per account (not per
/// registration or region), ensured on every register and never deleted by
/// unregister/cleanup: other registrations may still use it.
pub const INVOCATION_ROLE_NAME: &str = "lid-eventbridge-api-destination-invocation";
/// The inline policy ensured on [`INVOCATION_ROLE_NAME`] on every register.
pub const INVOCATION_ROLE_POLICY_NAME: &str = "lid-invoke-api-destination";
/// The EventBridge event pattern matching every CloudWatch alarm state
/// change (OK, ALARM and INSUFFICIENT_DATA transitions alike).
pub const EVENT_PATTERN: &str = r#"{"source":["aws.cloudwatch"],"detail-type":["CloudWatch Alarm State Change"]}"#;
pub const OPS: &[&str] = &["register", "unregister", "status", "list_targets"];
/// The largest answer read from AWS (EventBridge/EC2 answers are a few KiB).
const MAX_RESPONSE: usize = 64 * 1024;
const MAX_MESSAGE: usize = 200;

// ---- the host, as a trait (the component uses the WIT imports; tests fake it) ----

#[derive(Clone, Debug)]
pub struct HttpReq {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct HttpResp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub trait HooksHost {
    fn http(&mut self, req: HttpReq) -> Result<HttpResp, String>;
    fn log(&mut self, line: &str);
}

// ---- errors: mapped categories (IN9), never a secret, never a whole body ----

#[derive(Clone, Debug)]
struct OpError {
    category: &'static str,
    code: String,
    message: String,
    http_status: u16,
}

impl OpError {
    fn validation(message: impl Into<String>) -> Self {
        OpError {
            category: "validation_failed",
            code: "invalid_input".into(),
            message: message.into(),
            http_status: 400,
        }
    }
    fn provider(category: &'static str, code: impl Into<String>, message: impl Into<String>, status: u16) -> Self {
        OpError {
            category,
            code: code.into(),
            message: message.into(),
            http_status: status,
        }
    }
}

/// Truncates, strips control characters and redacts marker literals. The
/// marker's *value* is never known here (the host substitutes it), so a
/// provider error that echoed it back is caught host-side by lid-extensions'
/// output redactor as a second line of defence.
fn clean(text: &str, max: usize) -> String {
    let text = text
        .replace(SECRET_MARKER, "[redacted]")
        .replace("{{lid:verify-token}}", "[redacted]");
    let mut out: String = text.chars().filter(|c| !c.is_control()).collect();
    if out.chars().count() > max {
        out = out.chars().take(max).collect();
        out.push('…');
    }
    out
}

fn clean_code(text: &str) -> String {
    let tail = text.rsplit(['#', '/']).next().unwrap_or(text);
    let tail = tail.rsplit('.').next().unwrap_or(tail);
    let kept: String = tail
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if kept.is_empty() { "unknown".into() } else { kept }
}

fn category_for(code: &str, status: u16) -> &'static str {
    let c = code.to_ascii_lowercase();
    if c.contains("throttl")
        || c.contains("toomanyrequests")
        || c.contains("rateexceeded")
        || c.contains("limitexceeded")
        || c.contains("provisionedthroughput")
    {
        return "rate_limited";
    }
    if c.contains("accessdenied")
        || c.contains("unauthorized")
        || c.contains("notauthorized")
        || c.contains("invalidclienttokenid")
        || c.contains("signaturedoesnotmatch")
        || c.contains("authfailure")
        || c.contains("invalidaccesskeyid")
    {
        return "permission_denied";
    }
    if c.contains("notfound") || c.contains("nosuch") {
        return "not_found";
    }
    if c.contains("internal")
        || c.contains("serviceunavailable")
        || c.contains("requesttimeout")
        || c.contains("serviceunavailableexception")
    {
        return "provider_unavailable";
    }
    if c.contains("validation")
        || c.contains("illegalargument")
        || c.contains("invalidparameter")
        || c.contains("alreadyexists")
        || c.contains("malformed")
    {
        return "validation_failed";
    }
    match status {
        429 => "rate_limited",
        403 => "permission_denied",
        404 => "not_found",
        400 => "validation_failed",
        s if s >= 500 => "provider_unavailable",
        _ => "validation_failed",
    }
}

fn error_json(target: Option<&str>, e: &OpError) -> String {
    let mut out = json!({
        "status": "failed",
        "error_category": e.category,
        "error": {
            "category": e.category,
            "code": e.code,
            "message": e.message,
            "http_status": e.http_status,
        },
    });
    if let Some(t) = target {
        out["target"] = json!(t);
    }
    out.to_string()
}

// ---- input reading: canonical fields first, common aliases accepted ----

const NESTED: &[&str] = &["credential", "credential_slot", "registration", "instance", "endpoint"];

fn lookup_str(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = v.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
            return Some(s.to_string());
        }
    }
    // One level of nesting (credential: {mode, sso_region}, endpoint: {url}, …).
    for nest in NESTED {
        if let Some(obj) = v.get(*nest) {
            for k in keys {
                if let Some(s) = obj.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    return Some(s.to_string());
                }
            }
            // A target/endpoint given as an object carries its value in id/url.
            for k in ["id", "url"] {
                if keys.contains(&k)
                    && let Some(s) = obj.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
                {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

fn region_of(v: &Value) -> Option<String> {
    // `target` as an object ({"id": "us-east-1"}) is handled by lookup_str's
    // nested pass only when nested itself; check it directly too.
    if let Some(obj) = v.get("target").filter(|t| t.is_object())
        && let Some(s) = obj.get("id").and_then(Value::as_str)
    {
        return Some(s.to_string());
    }
    lookup_str(v, &["target", "region", "target_region"])
}

fn endpoint_of(v: &Value) -> Option<String> {
    if let Some(obj) = v.get("endpoint").filter(|t| t.is_object())
        && let Some(s) = obj.get("url").and_then(Value::as_str)
    {
        return Some(s.to_string());
    }
    lookup_str(v, &["endpoint_url", "webhook_url", "delivery_url", "endpoint", "url"])
}

/// The local part of an ARN (`arn:aws:events:…:api-destination/lid-x` → `lid-x`):
/// delete/describe take names, and a stored handle may carry either.
fn name_of(value: &str) -> String {
    if let Some(rest) = value.strip_prefix("arn:")
        && let Some((_, name)) = rest.rsplit_once('/')
        && !name.is_empty()
    {
        return name.to_string();
    }
    value.to_string()
}

#[derive(Clone, Debug, Default)]
struct Names {
    connection: String,
    destination: String,
    rule: String,
}

impl Names {
    fn handle_json(&self) -> Value {
        json!({
            "connection": self.connection,
            "destination": self.destination,
            "rule": self.rule,
        })
    }
}

fn handle_of(v: &Value) -> Option<Names> {
    let obj = match v.get("handle") {
        Some(h) if h.is_object() => h.clone(),
        Some(h) if h.is_string() => serde_json::from_str(h.as_str().unwrap_or("")).ok()?,
        _ => v.clone(),
    };
    if !obj.is_object() {
        return None;
    }
    let pick = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str))
            .filter(|s| !s.is_empty())
            .map(name_of)
    };
    let connection = pick(&["connection", "connection_name", "connection_arn"])?;
    let destination = pick(&[
        "destination",
        "destination_name",
        "api_destination",
        "api_destination_name",
        "destination_arn",
        "api_destination_arn",
    ])?;
    let rule = pick(&["rule", "rule_name", "rule_arn"])?;
    Some(Names {
        connection,
        destination,
        rule,
    })
}

fn is_region(s: &str) -> bool {
    // The aws credential type's REGION_PATTERN, checked by hand (fields::is_region).
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() < 3 || s.len() > 32 {
        return false;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    let lower = |p: &str| p.bytes().all(|b| b.is_ascii_lowercase());
    first.len() == 2
        && lower(first)
        && (1..=2).contains(&last.len())
        && last.bytes().all(|b| b.is_ascii_digit())
        && parts[1..parts.len() - 1].iter().all(|p| !p.is_empty() && lower(p))
}

fn sanitize_id(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '-' {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_matches('-')
        .chars()
        .take(48)
        .collect::<String>()
        .trim_end_matches('-')
        .to_string()
}

/// Deterministic resource names from the registration (falling back to the
/// instance/registration ids in the endpoint URL), so a retry reuses the same
/// names and `unregister` can derive them when no handle was stored.
fn names_for(v: &Value) -> Result<Names, OpError> {
    let endpoint = endpoint_of(v);
    let from_url = endpoint.as_deref().and_then(|url| {
        let path: Vec<&str> = url.split('/').collect();
        let at = path.iter().position(|seg| *seg == "source-deliveries")?;
        // /v1/source-deliveries/{instance_id}/{registration_id}
        let registration = path.get(at + 2).filter(|s| !s.is_empty());
        let instance = path.get(at + 1).filter(|s| !s.is_empty());
        registration.or(instance).map(|s| s.to_string())
    });
    let raw = lookup_str(v, &["registration_id", "registrationId"])
        .or(from_url)
        .or_else(|| lookup_str(v, &["instance_id", "instanceId"]));
    let Some(raw) = raw else {
        return Err(OpError::validation(
            "registration_id: required to name the EventBridge resources (or an endpoint_url carrying one)",
        ));
    };
    let base = sanitize_id(&raw);
    if base.is_empty() {
        return Err(OpError::validation(
            "registration_id: must name the EventBridge resources",
        ));
    }
    let name = |suffix: &str| {
        let room = 64usize.saturating_sub("lid--".len() + suffix.len());
        let head: String = base.chars().take(room).collect();
        format!("lid-{head}-{suffix}")
    };
    Ok(Names {
        connection: name("conn"),
        destination: name("dest"),
        rule: name("rule"),
    })
}

fn valid_endpoint(url: &str) -> bool {
    url.len() <= 2048
        && url.starts_with("https://")
        && !url.contains('#')
        && !url.contains("{{")
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
        && {
            let authority = url["https://".len()..].split(['/', '?']).next().unwrap_or("");
            !authority.is_empty()
                && !authority.contains('@')
                && !authority.ends_with('.')
                && authority
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
                && authority.contains('.')
        }
}

// ---- AWS calls (unsigned here: the host applies the slot credential) ----

fn send<H: HooksHost>(h: &mut H, what: &str, req: HttpReq) -> Result<HttpResp, OpError> {
    match h.http(req) {
        Err(reason) => Err(OpError::provider(
            "provider_unavailable",
            "http_failed",
            format!("{what}: the request failed ({})", clean(&reason, 120)),
            0,
        )),
        Ok(r) if (300..400).contains(&r.status) => Err(OpError::provider(
            "provider_unavailable",
            "redirect",
            format!(
                "{what}: AWS answered with a redirect ({}), which Lid does not follow",
                r.status
            ),
            r.status,
        )),
        Ok(r) if r.body.len() > MAX_RESPONSE => Err(OpError::provider(
            "provider_unavailable",
            "response_too_large",
            format!("{what}: the answer is too large"),
            r.status,
        )),
        Ok(r) => {
            h.log(&format!("{what}: status {}", r.status));
            Ok(r)
        }
    }
}

fn parse_error(what: &str, r: &HttpResp) -> OpError {
    let text = String::from_utf8_lossy(&r.body);
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let code = r
        .header("x-amzn-errortype")
        .map(|s| s.to_string())
        .or_else(|| v.get("__type").and_then(Value::as_str).map(str::to_string))
        .or_else(|| v.get("errorType").and_then(Value::as_str).map(str::to_string))
        .or_else(|| v.get("code").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_default();
    let code = clean_code(&code);
    let message = ["message", "Message", "errorMessage"]
        .iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .map(|m| clean(m, MAX_MESSAGE))
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| format!("{what}: AWS answered {}", r.status));
    OpError::provider(category_for(&code, r.status), code, message, r.status)
}

/// The DNS suffix for a region: China (`cn-*`, partition `aws-cn`) is
/// `amazonaws.com.cn`; every other partition (including `aws-us-gov`) is
/// `amazonaws.com`.
fn dns_suffix(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else {
        "amazonaws.com"
    }
}

/// One EventBridge JSON-1.1 call: `POST https://events.{region}.<suffix>/`
/// with `X-Amz-Target: AWSEvents.<op>` (EventBridge's JSON-1.1 protocol
/// namespace, as in the AWS CLI's `events` service model — the long-form
/// `<service-name>.*` spelling is not a real target and AWS answers
/// `UnknownOperationException`).
fn events<H: HooksHost>(h: &mut H, region: &str, op: &str, body: Value) -> Result<Value, OpError> {
    let what = format!("AWSEvents.{op}");
    let req = HttpReq {
        method: "POST".into(),
        url: format!("https://events.{region}.{}/", dns_suffix(region)),
        headers: vec![
            ("content-type".into(), "application/x-amz-json-1.1".into()),
            ("x-amz-target".into(), what.clone()),
        ],
        body: serde_json::to_vec(&body).unwrap_or_default(),
    };
    let r = send(h, &what, req)?;
    if (200..300).contains(&r.status) {
        let text = String::from_utf8_lossy(&r.body);
        return Ok(serde_json::from_str(&text).unwrap_or(Value::Null));
    }
    Err(parse_error(&what, &r))
}

fn field<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
}

// ---- register ----

fn cleanup<H: HooksHost>(h: &mut H, region: &str, names: &Names, rule: bool, destination: bool, connection: bool) {
    // Reverse creation order; Force removes a rule with any target attached.
    let steps: Vec<(&str, Value)> = [
        rule.then_some(("DeleteRule", json!({ "Name": names.rule, "Force": true }))),
        destination.then_some(("DeleteApiDestination", json!({ "Name": names.destination }))),
        connection.then_some(("DeleteConnection", json!({ "Name": names.connection }))),
    ]
    .into_iter()
    .flatten()
    .collect();
    for (op, body) in steps {
        if let Err(e) = events(h, region, op, body) {
            h.log(&format!("cleanup {op}: {}", e.category));
        }
    }
}

fn is_already_exists(e: &OpError) -> bool {
    e.code.to_ascii_lowercase().contains("alreadyexists")
}

fn arn_field(v: &Value, keys: &[&str], what: &str) -> Result<String, OpError> {
    field(v, keys).map(str::to_string).ok_or_else(|| {
        OpError::provider(
            "provider_unavailable",
            "missing_arn",
            format!("{what}: the answer has no ARN"),
            200,
        )
    })
}

/// Percent-encode a query value: only the RFC 3986 unreserved set passes
/// through, everything else is `%XX` (uppercase hex).
fn percent_encode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 15) as usize] as char);
        }
    }
    out
}

/// Percent-decode a query-encoded value (`%XX`; a raw `+` reads as a space,
/// as in form encoding). `None` on a malformed escape.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hi = (*b.get(i + 1)? as char).to_digit(16)?;
                let lo = (*b.get(i + 2)? as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// `(partition, account)` from a connection ARN
/// (`arn:<partition>:events:<region>:<account12>:connection/<name>`),
/// validated strictly: the partition picks the IAM endpoint, and a shape
/// we cannot verify is refused rather than guessed at.
fn parse_connection_arn(arn: &str) -> Result<(String, String), OpError> {
    let bad = || {
        OpError::validation(
            "CreateConnection: the answer is not an EventBridge connection ARN, so the invocation role cannot be ensured",
        )
    };
    let parts: Vec<&str> = arn.split(':').collect();
    if parts.len() != 6 || parts[0] != "arn" || parts[2] != "events" {
        return Err(bad());
    }
    let partition = parts[1];
    if !matches!(partition, "aws" | "aws-us-gov" | "aws-cn") || !is_region(parts[3]) {
        return Err(bad());
    }
    let account = parts[4];
    if account.len() != 12 || !account.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    match parts[5].strip_prefix("connection/") {
        Some(name) if !name.is_empty() => Ok((partition.to_string(), account.to_string())),
        _ => Err(bad()),
    }
}

/// The global IAM endpoint host for a partition (botocore `endpoints.json`:
/// the standard partition's IAM is global at `iam.amazonaws.com`, signed in
/// `us-east-1` host-side; GovCloud and China have their own global hosts).
fn iam_host(partition: &str) -> Option<&'static str> {
    match partition {
        "aws" => Some("iam.amazonaws.com"),
        "aws-us-gov" => Some("iam.us-gov.amazonaws.com"),
        "aws-cn" => Some("iam.cn-north-1.amazonaws.com.cn"),
        _ => None,
    }
}

/// The trust policy the invocation role is created with: EventBridge (and
/// only EventBridge) may assume it, to invoke API destinations.
fn invocation_trust_document() -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": { "Service": "events.amazonaws.com" },
            "Action": "sts:AssumeRole",
        }],
    })
    .to_string()
}

/// The inline policy ensured on the invocation role on every register:
/// invoke this account's API destinations in any region of the partition.
fn invocation_policy_document(partition: &str, account: &str) -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "events:InvokeApiDestination",
            "Resource": format!("arn:{partition}:events:*:{account}:api-destination/*"),
        }],
    })
    .to_string()
}

/// Whether a trust document (decoded JSON) lets `events.amazonaws.com`
/// assume the role with `sts:AssumeRole`.
fn trust_allows_events(doc: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(doc) else {
        return false;
    };
    let contains = |value: Option<&Value>, want: &str| match value {
        Some(Value::String(s)) => s == want,
        Some(Value::Array(a)) => a.iter().any(|x| x.as_str() == Some(want)),
        _ => false,
    };
    let statements: Vec<&Value> = match v.get("Statement") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(s) => vec![s],
        None => vec![],
    };
    statements.iter().any(|s| {
        s.get("Effect").and_then(Value::as_str) == Some("Allow")
            && contains(
                s.get("Principal").and_then(|p| p.get("Service")),
                "events.amazonaws.com",
            )
            && contains(s.get("Action"), "sts:AssumeRole")
    })
}

/// One IAM Query call: `GET https://<host>/?Action=<op>&Version=2010-05-08&…`
/// with percent-encoded values (the unsigned request is signed host-side;
/// the global IAM hosts are one of the typehost's signing-scope exceptions).
/// Answers the XML body on 2xx; errors go through the shared XML error path
/// (`AccessDenied` → `permission_denied`, `NoSuchEntity` → `not_found`, …).
fn iam_call<H: HooksHost>(h: &mut H, host: &str, action: &str, params: &[(&str, String)]) -> Result<String, OpError> {
    let what = format!("IAM.{action}");
    let mut query = format!("Action={}&Version=2010-05-08", percent_encode(action));
    for (k, v) in params {
        query.push('&');
        query.push_str(&percent_encode(k));
        query.push('=');
        query.push_str(&percent_encode(v));
    }
    let req = HttpReq {
        method: "GET".into(),
        url: format!("https://{host}/?{query}"),
        headers: vec![],
        body: vec![],
    };
    let r = send(h, &what, req)?;
    if (200..300).contains(&r.status) {
        return Ok(String::from_utf8_lossy(&r.body).into_owned());
    }
    Err(xml_error(&what, &r))
}

fn role_arn_from(xml: &str, partition: &str, account: &str) -> String {
    xml_tag(xml, "Arn")
        .filter(|a| !a.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("arn:{partition}:iam::{account}:role/{INVOCATION_ROLE_NAME}"))
}

/// The role named in a `GetRole` answer, but only when its trust document
/// is the one Lid ensures: a role with our name but a different trust is
/// not ours to mutate, so registration fails rather than rewriting it.
fn verified_role_arn(xml: &str, partition: &str, account: &str) -> Result<String, OpError> {
    let decoded = xml_tag(xml, "AssumeRolePolicyDocument")
        .and_then(percent_decode)
        .unwrap_or_default();
    if !trust_allows_events(&decoded) {
        return Err(OpError::validation(format!(
            "IAM role {INVOCATION_ROLE_NAME} already exists but does not trust events.amazonaws.com with sts:AssumeRole; refusing to change a role Lid did not create"
        )));
    }
    Ok(role_arn_from(xml, partition, account))
}

fn get_invocation_role<H: HooksHost>(h: &mut H, host: &str, partition: &str, account: &str) -> Result<String, OpError> {
    let xml = iam_call(h, host, "GetRole", &[("RoleName", INVOCATION_ROLE_NAME.to_string())])?;
    verified_role_arn(&xml, partition, account)
}

/// Ensure the shared invocation role exists with Lid's trust, converge its
/// inline policy, and return its ARN for the PutTargets target. A missing
/// role is created (trusting `events.amazonaws.com` only); an existing one
/// with a foreign trust fails validation (see `verified_role_arn`). The
/// role is shared across registrations and is never deleted here.
fn ensure_invocation_role<H: HooksHost>(h: &mut H, partition: &str, account: &str) -> Result<String, OpError> {
    let host = iam_host(partition).ok_or_else(|| {
        OpError::validation(format!(
            "CreateConnection: partition {partition} has no known IAM endpoint"
        ))
    })?;
    let role_arn = match get_invocation_role(h, host, partition, account) {
        Ok(arn) => arn,
        Err(e) if e.code == "NoSuchEntity" => {
            let created = iam_call(
                h,
                host,
                "CreateRole",
                &[
                    ("RoleName", INVOCATION_ROLE_NAME.to_string()),
                    ("AssumeRolePolicyDocument", invocation_trust_document()),
                    ("Description", "Lid EventBridge API destinations".to_string()),
                ],
            );
            match created {
                Ok(xml) => role_arn_from(&xml, partition, account),
                // A concurrent register created it first: read it back once
                // (and hold it to the same trust check).
                Err(e) if is_already_exists(&e) => get_invocation_role(h, host, partition, account).map_err(|_| e)?,
                Err(e) => return Err(e),
            }
        }
        Err(e) => return Err(e),
    };
    iam_call(
        h,
        host,
        "PutRolePolicy",
        &[
            ("RoleName", INVOCATION_ROLE_NAME.to_string()),
            ("PolicyName", INVOCATION_ROLE_POLICY_NAME.to_string()),
            ("PolicyDocument", invocation_policy_document(partition, account)),
        ],
    )?;
    Ok(role_arn)
}

/// `CreateConnection`, returning the connection ARN. Names are deterministic
/// per registration, so a retry after a crash (or a rollback delete that
/// failed transiently) hits `ResourceAlreadyExistsException` instead of
/// bricking forever: adopt the existing connection found by exact name via
/// `ListConnections` and carry on (the registration secret is per
/// registration, so the adopted connection carries the same secret).
fn create_connection<H: HooksHost>(h: &mut H, region: &str, names: &Names) -> Result<String, OpError> {
    let body = json!({
        "Name": names.connection,
        "Description": "Lid CloudWatch alarm webhook",
        "AuthorizationType": "API_KEY",
        "AuthParameters": { "ApiKeyAuthParameters": {
            "ApiKeyName": SECRET_HEADER,
            "ApiKeyValue": SECRET_MARKER,
        } },
    });
    match events(h, region, "CreateConnection", body) {
        Ok(v) => arn_field(&v, &["ConnectionArn", "Arn"], "CreateConnection"),
        Err(e) if is_already_exists(&e) => {
            match events(h, region, "ListConnections", json!({ "NamePrefix": names.connection })) {
                Ok(list) => {
                    let found = list.get("Connections").and_then(Value::as_array).and_then(|a| {
                        a.iter()
                            .find(|c| field(c, &["Name"]) == Some(names.connection.as_str()))
                    });
                    match found {
                        Some(c) => arn_field(c, &["ConnectionArn", "Arn"], "CreateConnection").map_err(|_| e.clone()),
                        None => Err(e),
                    }
                }
                Err(_) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// `CreateApiDestination`, returning the destination ARN. On
/// `ResourceAlreadyExistsException` (delete+recreate form would orphan the
/// old destination's rule target), adopt the existing destination when its
/// endpoint is this registration's; a stale endpoint (an earlier attempt
/// with a different endpoint) is deleted and recreated once.
fn create_destination<H: HooksHost>(
    h: &mut H,
    region: &str,
    names: &Names,
    conn_arn: &str,
    endpoint: &str,
) -> Result<String, OpError> {
    let body = json!({
        "Name": names.destination,
        "ConnectionArn": conn_arn,
        "InvocationEndpoint": endpoint,
        "HttpMethod": "POST",
    });
    match events(h, region, "CreateApiDestination", body.clone()) {
        Ok(v) => arn_field(
            &v,
            &["ApiDestinationArn", "Arn", "DestinationArn"],
            "CreateApiDestination",
        ),
        Err(e) if is_already_exists(&e) => {
            let Ok(existing) = events(
                h,
                region,
                "DescribeApiDestination",
                json!({ "Name": names.destination }),
            ) else {
                return Err(e);
            };
            let Some(arn) = field(&existing, &["ApiDestinationArn", "Arn", "DestinationArn"]).map(str::to_string)
            else {
                return Err(e);
            };
            if field(&existing, &["InvocationEndpoint", "Endpoint"]).is_none_or(|ep| ep == endpoint) {
                return Ok(arn);
            }
            match events(h, region, "DeleteApiDestination", json!({ "Name": names.destination })) {
                Ok(_) => match events(h, region, "CreateApiDestination", body) {
                    Ok(v) => arn_field(
                        &v,
                        &["ApiDestinationArn", "Arn", "DestinationArn"],
                        "CreateApiDestination",
                    ),
                    Err(e2) => Err(e2),
                },
                Err(_) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

fn register<H: HooksHost>(h: &mut H, input: &Value) -> String {
    let region = region_of(input).unwrap_or_default();
    let fail = |e: OpError| error_json(Some(region.as_str()).filter(|r| !r.is_empty()), &e);
    if !is_region(&region) {
        return fail(OpError::validation("target: must be an AWS region"));
    }
    let Some(endpoint) = endpoint_of(input) else {
        return fail(OpError::validation("endpoint_url: required"));
    };
    if !valid_endpoint(&endpoint) {
        return fail(OpError::validation(
            "endpoint_url: must be an https URL on a public host",
        ));
    }
    let names = match names_for(input) {
        Ok(n) => n,
        Err(e) => return fail(e),
    };
    // 1. CreateConnection — API-key auth; the value is the marker, substituted
    //    host-side with the Lid-generated registration secret. Adopted by name
    //    on a retry that finds it already there (see create_connection).
    let conn_arn = match create_connection(h, &region, &names) {
        Ok(arn) => arn,
        Err(e) => return fail(e),
    };
    // 2. Ensure the shared invocation role EventBridge will assume for this
    //    destination (partition/account come from the connection ARN). On
    //    failure only the connection created above is rolled back — before
    //    any destination/rule/target exists — and the role itself is never
    //    deleted (it is shared and may pre-date this registration).
    let role_arn = match parse_connection_arn(&conn_arn)
        .and_then(|(partition, account)| ensure_invocation_role(h, &partition, &account))
    {
        Ok(arn) => arn,
        Err(e) => {
            cleanup(h, &region, &names, false, false, true);
            return fail(e);
        }
    };
    // 3. CreateApiDestination at the registration's Lid endpoint (adopted by
    //    name on a retry; see create_destination).
    let dest_arn = match create_destination(h, &region, &names, &conn_arn, &endpoint) {
        Ok(arn) => arn,
        Err(e) => {
            cleanup(h, &region, &names, false, false, true);
            return fail(e);
        }
    };
    // 4. PutRule matching all CloudWatch alarm state changes.
    if let Err(e) = events(
        h,
        &region,
        "PutRule",
        json!({
            "Name": names.rule,
            "EventPattern": EVENT_PATTERN,
            "Description": "Lid: CloudWatch alarm state changes",
            "State": "ENABLED",
        }),
    ) {
        cleanup(h, &region, &names, false, true, true);
        return fail(e);
    }
    // 5. PutTargets: rule -> destination. Real EventBridge requires RoleArn
    //    for an API-destination target (the role ensured in step 2).
    let targets = match events(
        h,
        &region,
        "PutTargets",
        json!({ "Rule": names.rule, "Targets": [{ "Id": TARGET_ID, "Arn": dest_arn, "RoleArn": role_arn }] }),
    ) {
        Ok(v) => v,
        Err(e) => {
            cleanup(h, &region, &names, true, true, true);
            return fail(e);
        }
    };
    if targets.get("FailedEntryCount").and_then(Value::as_u64).unwrap_or(0) > 0 {
        let entry = targets
            .get("FailedEntries")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or(Value::Null);
        let code = field(&entry, &["ErrorCode", "code"])
            .map(clean_code)
            .unwrap_or_else(|| "PutTargetsFailed".into());
        let message = field(&entry, &["ErrorMessage", "message"])
            .map(|m| clean(m, MAX_MESSAGE))
            .unwrap_or_else(|| "PutTargets: AWS reported a failed target".into());
        cleanup(h, &region, &names, true, true, true);
        return fail(OpError::provider(category_for(&code, 400), code, message, 400));
    }
    json!({
        "status": "installed",
        "target": region,
        "handle": names.handle_json(),
    })
    .to_string()
}

// ---- unregister (reverse order, 404-tolerant) ----

fn unregister<H: HooksHost>(h: &mut H, input: &Value) -> String {
    let region = region_of(input)
        .or_else(|| {
            input
                .get("handle")
                .and_then(|v| v.get("region"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    let fail = |e: OpError| error_json(Some(region.as_str()).filter(|r| !r.is_empty()), &e);
    if !is_region(&region) {
        return fail(OpError::validation("target: must be an AWS region"));
    }
    let names = match handle_of(input).or_else(|| names_for(input).ok()) {
        Some(n) => n,
        None => {
            return fail(OpError::validation(
                "handle: required ({connection, destination, rule})",
            ));
        }
    };
    let steps: [(&str, Value); 4] = [
        ("RemoveTargets", json!({ "Rule": names.rule, "Ids": [TARGET_ID] })),
        ("DeleteRule", json!({ "Name": names.rule })),
        ("DeleteApiDestination", json!({ "Name": names.destination })),
        ("DeleteConnection", json!({ "Name": names.connection })),
    ];
    let mut first: Option<OpError> = None;
    for (op, body) in steps {
        match events(h, &region, op, body) {
            Ok(_) => {}
            Err(e) if e.category == "not_found" => {}
            Err(e) => {
                if first.is_none() {
                    // Name the step in the message without echoing any body.
                    first = Some(OpError::provider(
                        e.category,
                        e.code.clone(),
                        format!("{op}: {}", e.message),
                        e.http_status,
                    ));
                }
            }
        }
    }
    match first {
        Some(e) => fail(e),
        None => json!({
            "status": "unregistered",
            "target": region,
            "handle": names.handle_json(),
        })
        .to_string(),
    }
}

// ---- status ----

fn status<H: HooksHost>(h: &mut H, input: &Value) -> String {
    let region = region_of(input)
        .or_else(|| {
            input
                .get("handle")
                .and_then(|v| v.get("region"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    let fail = |e: OpError| error_json(Some(region.as_str()).filter(|r| !r.is_empty()), &e);
    if !is_region(&region) {
        return fail(OpError::validation("target: must be an AWS region"));
    }
    let names = match handle_of(input).or_else(|| names_for(input).ok()) {
        Some(n) => n,
        None => {
            return fail(OpError::validation(
                "handle: required ({connection, destination, rule})",
            ));
        }
    };
    let dest = events(
        h,
        &region,
        "DescribeApiDestination",
        json!({ "Name": names.destination }),
    );
    let rule = events(h, &region, "DescribeRule", json!({ "Name": names.rule }));
    let mut missing: Vec<&str> = Vec::new();
    let mut hard: Option<OpError> = None;
    let dest_state = match &dest {
        Ok(v) => field(v, &["ApiDestinationState", "DestinationState", "State"]).map(str::to_string),
        Err(e) if e.category == "not_found" => {
            missing.push("destination");
            None
        }
        Err(e) => {
            hard = hard.or(Some(OpError::provider(
                e.category,
                e.code.clone(),
                format!("DescribeApiDestination: {}", e.message),
                e.http_status,
            )));
            None
        }
    };
    let rule_state = match &rule {
        Ok(v) => field(v, &["State"]).map(str::to_string),
        Err(e) if e.category == "not_found" => {
            missing.push("rule");
            None
        }
        Err(e) => {
            hard = hard.or(Some(OpError::provider(
                e.category,
                e.code.clone(),
                format!("DescribeRule: {}", e.message),
                e.http_status,
            )));
            None
        }
    };
    if let Some(e) = hard {
        return fail(e);
    }
    let mut out = json!({
        "status": if missing.is_empty() { "installed" } else { "missing" },
        "target": region,
        "handle": names.handle_json(),
    });
    if !missing.is_empty() {
        out["missing"] = json!(missing);
    }
    if dest.is_ok() {
        out["destination"] = json!({ "name": names.destination, "state": dest_state });
    }
    if rule.is_ok() {
        out["rule"] = json!({ "name": names.rule, "state": rule_state });
    }
    out.to_string()
}

// ---- list_targets: operable regions ----

fn cred_mode(input: &Value) -> Option<String> {
    let raw = lookup_str(input, &["credential_mode", "mode"])?;
    Some(match raw.to_ascii_lowercase().as_str() {
        "sso" => "sso".into(),
        "keys" | "static" | "access_key" | "access-keys" => "keys".into(),
        "role" | "assume_role" | "assume-role" | "assumed_role" => "role".into(),
        other => other.to_ascii_lowercase(),
    })
}

fn sso_region_of(input: &Value) -> Option<String> {
    lookup_str(
        input,
        &[
            "sso_region",
            "credential_region",
            "configured_region",
            "home_region",
            "region",
        ],
    )
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

/// Enabled regions from an EC2 `DescribeRegions` answer. The real
/// `Region.OptInStatus` enum (AWS API docs, `API_Region`) is
/// `opt-in-not-required` (enabled by default — the standard regions),
/// `opted-in` (an opt-in region this account has enabled) and
/// `not-opted-in` (excluded). Fields are read per `<item>` chunk, so their
/// order inside the item does not matter.
fn enabled_regions(xml: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for chunk in xml.split("<item>").skip(1) {
        let chunk = chunk.split("</item>").next().unwrap_or(chunk);
        let Some(name) = xml_tag(chunk, "regionName") else {
            continue;
        };
        let opt_in = xml_tag(chunk, "optInStatus");
        let state = xml_tag(chunk, "regionState");
        let enabled = matches!(opt_in, Some("opt-in-not-required") | Some("opted-in"))
            || (opt_in.is_none() && matches!(state, Some("enabled") | Some("enabled-by-default")));
        if enabled && is_region(name) && !out.iter().any(|r| r == name) {
            out.push(name.to_string());
        }
    }
    out.sort();
    out
}

fn xml_error(what: &str, r: &HttpResp) -> OpError {
    let xml = String::from_utf8_lossy(&r.body);
    let code = xml_tag(&xml, "Code")
        .map(clean_code)
        .unwrap_or_else(|| "unknown".into());
    let message = xml_tag(&xml, "Message")
        .map(|m| clean(m, MAX_MESSAGE))
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| format!("{what}: AWS answered {}", r.status));
    OpError::provider(category_for(&code, r.status), code, message, r.status)
}

fn list_targets<H: HooksHost>(h: &mut H, input: &Value) -> String {
    // Every credential mode — SSO, static keys, assume-role, and unknown —
    // lists the account's enabled regions this credential can see. There is
    // no per-region permission probing (that would need side-effectful
    // EventBridge calls): the enabled-region set is the offered set, and a
    // region the credential may not write to still surfaces its
    // `permission_denied` at install time, per region. (This supersedes
    // Decision 20's SSO singleton: SSO session credentials can sign any
    // region, so the configured SSO region is only an endpoint hint below.)
    let mode = cred_mode(input);
    let sso_region = sso_region_of(input);
    // The EC2 endpoint only needs a home region in the credential's
    // partition: GovCloud and China use their own, everything else
    // (including a standard-partition SSO hint such as `eu-west-1`) uses
    // `us-east-1`. A `sso_region`/`partition` hint selects the partition;
    // it never limits the listed targets.
    let partition = lookup_str(input, &["partition"]).unwrap_or_default();
    let hint = sso_region.as_deref().unwrap_or("");
    let gov = partition == "aws-us-gov" || hint.starts_with("us-gov-");
    let cn = partition == "aws-cn" || hint.starts_with("cn-");
    let home = if gov {
        "us-gov-west-1"
    } else if cn {
        "cn-north-1"
    } else {
        "us-east-1"
    };
    let req = HttpReq {
        method: "GET".into(),
        url: format!(
            "https://ec2.{home}.{}/?Action=DescribeRegions&Version=2016-11-15",
            dns_suffix(home)
        ),
        headers: vec![],
        body: vec![],
    };
    let r = match send(h, "DescribeRegions", req) {
        Ok(r) => r,
        Err(e) => return error_json(None, &e),
    };
    if !(200..300).contains(&r.status) {
        return error_json(None, &xml_error("DescribeRegions", &r));
    }
    let xml = String::from_utf8_lossy(&r.body);
    let regions = enabled_regions(&xml);
    if regions.is_empty() {
        return error_json(
            None,
            &OpError::provider(
                "provider_unavailable",
                "no_enabled_regions",
                "DescribeRegions: the answer names no enabled region",
                r.status,
            ),
        );
    }
    let mut out = json!({
        "targets": regions.iter().map(|r| json!({ "id": r, "label": r })).collect::<Vec<_>>(),
        "source": "ec2_describe_regions",
    });
    if let Some(m) = &mode {
        out["mode"] = json!(m);
    }
    out.to_string()
}

// ---- entry points ----

pub fn metadata() -> String {
    json!({ "slug": SLUG, "ops": OPS }).to_string()
}

pub fn invoke<H: HooksHost>(h: &mut H, op: &str, input: &str) -> Result<String, String> {
    let op = op.replace('-', "_");
    let value: Value = if input.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(input).map_err(|_| "the input is not JSON".to_string())?
    };
    if !value.is_object() {
        return Err("the input must be a JSON object".into());
    }
    Ok(match op.as_str() {
        "register" => register(h, &value),
        "unregister" => unregister(h, &value),
        "status" => status(h, &value),
        "list_targets" => list_targets(h, &value),
        _ => return Err(format!("unknown op {op}")),
    })
}

#[cfg(target_arch = "wasm32")]
mod component {
    use super::bindings::lid::hooks_component::host;
    use super::*;

    struct Wasm;

    impl HooksHost for Wasm {
        fn http(&mut self, req: HttpReq) -> Result<HttpResp, String> {
            let (status, headers, body) = host::http_request(&req.method, &req.url, &req.headers, &req.body)?;
            Ok(HttpResp { status, headers, body })
        }
        fn log(&mut self, line: &str) {
            host::log(line);
        }
    }

    struct Component;

    impl bindings::Guest for Component {
        fn invoke(op: String, input: String) -> Result<String, String> {
            super::invoke(&mut Wasm, &op, &input)
        }
        fn metadata() -> String {
            super::metadata()
        }
    }

    bindings::export!(Component with_types_in bindings);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct Fake {
        requests: Vec<HttpReq>,
        responses: VecDeque<Result<HttpResp, String>>,
    }

    impl Fake {
        fn new(responses: Vec<Result<HttpResp, String>>) -> Self {
            Fake {
                requests: vec![],
                responses: responses.into(),
            }
        }
        fn targets(&self) -> Vec<String> {
            self.requests
                .iter()
                .map(|r| {
                    if let Some((_, v)) = r.headers.iter().find(|(k, _)| k == "x-amz-target") {
                        return v.clone();
                    }
                    // IAM Query calls ride GET ?Action=… (no x-amz-target).
                    if let Some(q) = r.url.split('?').nth(1) {
                        for pair in q.split('&') {
                            if let Some(action) = pair.strip_prefix("Action=") {
                                return format!("IAM.{action}");
                            }
                        }
                    }
                    r.method.clone()
                })
                .collect()
        }
        fn query_param(&self, i: usize, key: &str) -> String {
            let url = &self.requests[i].url;
            let q = url.split('?').nth(1).unwrap_or("");
            for pair in q.split('&') {
                if let Some(v) = pair.strip_prefix(&format!("{key}=")) {
                    return percent_decode(v).unwrap_or_default();
                }
            }
            String::new()
        }
        fn body(&self, i: usize) -> Value {
            serde_json::from_slice(&self.requests[i].body).unwrap_or(Value::Null)
        }
    }

    impl HooksHost for Fake {
        fn http(&mut self, req: HttpReq) -> Result<HttpResp, String> {
            self.requests.push(req);
            self.responses
                .pop_front()
                .expect("a scripted response for every request")
        }
        fn log(&mut self, _: &str) {}
    }

    fn ok(body: &str) -> Result<HttpResp, String> {
        Ok(HttpResp {
            status: 200,
            headers: vec![("content-type".into(), "application/x-amz-json-1.1".into())],
            body: body.as_bytes().to_vec(),
        })
    }

    fn err(status: u16, code: &str, message: &str) -> Result<HttpResp, String> {
        Ok(HttpResp {
            status,
            headers: vec![("x-amzn-errortype".into(), code.into())],
            body: json!({ "__type": code, "message": message }).to_string().into_bytes(),
        })
    }

    fn xml_ok(body: &str) -> Result<HttpResp, String> {
        Ok(HttpResp {
            status: 200,
            headers: vec![("content-type".into(), "text/xml".into())],
            body: body.as_bytes().to_vec(),
        })
    }

    fn iam_err(status: u16, code: &str, message: &str) -> Result<HttpResp, String> {
        Ok(HttpResp {
            status,
            headers: vec![],
            body: format!(
                "<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error><RequestId>req-1</RequestId></ErrorResponse>"
            )
            .into_bytes(),
        })
    }

    const ACCOUNT: &str = "123456789012";
    fn role_arn(partition: &str) -> String {
        format!("arn:{partition}:iam::{ACCOUNT}:role/{INVOCATION_ROLE_NAME}")
    }
    fn trust_doc(service: &str) -> String {
        json!({
            "Version": "2012-10-17",
            "Statement": [{ "Effect": "Allow", "Principal": { "Service": service }, "Action": "sts:AssumeRole" }],
        })
        .to_string()
    }
    fn get_role_ok(partition: &str, trust: &str) -> Result<HttpResp, String> {
        xml_ok(&format!(
            "<GetRoleResponse><GetRoleResult><Role><RoleName>{INVOCATION_ROLE_NAME}</RoleName><Arn>{}</Arn><AssumeRolePolicyDocument>{}</AssumeRolePolicyDocument></Role></GetRoleResult></GetRoleResponse>",
            role_arn(partition),
            percent_encode(trust)
        ))
    }
    fn create_role_ok(partition: &str) -> Result<HttpResp, String> {
        xml_ok(&format!(
            "<CreateRoleResponse><CreateRoleResult><Role><RoleName>{INVOCATION_ROLE_NAME}</RoleName><Arn>{}</Arn></Role></CreateRoleResult></CreateRoleResponse>",
            role_arn(partition)
        ))
    }
    fn put_role_policy_ok() -> Result<HttpResp, String> {
        xml_ok(
            "<PutRolePolicyResponse><ResponseMetadata><RequestId>req-1</RequestId></ResponseMetadata></PutRolePolicyResponse>",
        )
    }
    fn conn_arn(partition: &str, region: &str) -> String {
        format!("arn:{partition}:events:{region}:{ACCOUNT}:connection/lid-reg-2-conn")
    }
    /// The IAM responses + the requests they add, for an already-existing role.
    fn existing_role(partition: &str) -> Vec<Result<HttpResp, String>> {
        vec![
            get_role_ok(partition, &invocation_trust_document()),
            put_role_policy_ok(),
        ]
    }

    const ENDPOINT: &str = "https://hooks.example.test/v1/source-deliveries/inst-1/reg-2";

    fn register_input() -> String {
        json!({
            "target": "eu-west-1",
            "endpoint_url": ENDPOINT,
            "registration_id": "reg-2",
            "instance_id": "inst-1",
        })
        .to_string()
    }

    fn run(op: &str, input: &str, responses: Vec<Result<HttpResp, String>>) -> (Value, Fake) {
        let mut h = Fake::new(responses);
        let out = invoke(&mut h, op, input).unwrap();
        (serde_json::from_str(&out).unwrap(), h)
    }

    #[test]
    fn register_creates_connection_destination_rule_target_in_order() {
        // Missing invocation role: GetRole answers NoSuchEntity, Lid creates
        // the shared role (trusting events.amazonaws.com only), puts the
        // invoke policy, then continues — and PutTargets carries RoleArn.
        let (out, h) = run(
            "register",
            &register_input(),
            vec![
                ok(
                    r#"{"Name":"lid-reg-2-conn","ConnectionArn":"arn:aws:events:eu-west-1:123456789012:connection/lid-reg-2-conn"}"#,
                ),
                iam_err(
                    404,
                    "NoSuchEntity",
                    "The Role with name lid-eventbridge-api-destination-invocation cannot be found.",
                ),
                create_role_ok("aws"),
                put_role_policy_ok(),
                ok(
                    r#"{"Name":"lid-reg-2-dest","ApiDestinationArn":"arn:aws:events:eu-west-1:123456789012:api-destination/lid-reg-2-dest"}"#,
                ),
                ok(r#"{"RuleArn":"arn:aws:events:eu-west-1:123456789012:rule/lid-reg-2-rule"}"#),
                ok(r#"{"FailedEntryCount":0,"FailedEntries":[]}"#),
            ],
        );
        assert_eq!(out["status"], "installed", "{out}");
        assert_eq!(out["target"], "eu-west-1");
        assert_eq!(
            out["handle"],
            json!({
                "connection": "lid-reg-2-conn",
                "destination": "lid-reg-2-dest",
                "rule": "lid-reg-2-rule",
            })
        );
        assert_eq!(
            h.targets(),
            [
                "AWSEvents.CreateConnection",
                "IAM.GetRole",
                "IAM.CreateRole",
                "IAM.PutRolePolicy",
                "AWSEvents.CreateApiDestination",
                "AWSEvents.PutRule",
                "AWSEvents.PutTargets",
            ]
        );
        // EventBridge calls stay on the regional host; IAM rides GET Query
        // calls on the global host, percent-encoded.
        for i in [0usize, 4, 5, 6] {
            assert_eq!(h.requests[i].url, "https://events.eu-west-1.amazonaws.com/", "{i}");
            assert_eq!(h.requests[i].method, "POST", "{i}");
        }
        for i in [1usize, 2, 3] {
            assert_eq!(h.requests[i].method, "GET", "{i}");
            assert!(
                h.requests[i].url.starts_with("https://iam.amazonaws.com/?Action="),
                "{}",
                h.requests[i].url
            );
            assert!(
                h.requests[i].url.contains("&Version=2010-05-08&"),
                "{}",
                h.requests[i].url
            );
            assert!(h.requests[i].body.is_empty(), "{i}");
        }
        assert_eq!(h.query_param(1, "RoleName"), INVOCATION_ROLE_NAME);
        let trust: Value = serde_json::from_str(&h.query_param(2, "AssumeRolePolicyDocument")).unwrap();
        assert_eq!(trust["Statement"][0]["Principal"]["Service"], "events.amazonaws.com");
        assert_eq!(trust["Statement"][0]["Action"], "sts:AssumeRole");
        assert_eq!(trust["Statement"][0]["Effect"], "Allow");
        assert!(
            h.query_param(2, "Description").contains("Lid"),
            "{}",
            h.query_param(2, "Description")
        );
        assert_eq!(h.query_param(3, "PolicyName"), INVOCATION_ROLE_POLICY_NAME);
        let policy: Value = serde_json::from_str(&h.query_param(3, "PolicyDocument")).unwrap();
        assert_eq!(policy["Statement"][0]["Action"], "events:InvokeApiDestination");
        assert_eq!(
            policy["Statement"][0]["Resource"],
            "arn:aws:events:*:123456789012:api-destination/*"
        );
        // The connection's API-key value is the marker only — never a secret.
        let auth = &h.body(0)["AuthParameters"]["ApiKeyAuthParameters"];
        assert_eq!(h.body(0)["AuthorizationType"], "API_KEY");
        assert_eq!(auth["ApiKeyName"], SECRET_HEADER);
        assert_eq!(auth["ApiKeyValue"], SECRET_MARKER);
        assert_eq!(
            h.body(4),
            json!({
                "Name": "lid-reg-2-dest",
                "ConnectionArn": "arn:aws:events:eu-west-1:123456789012:connection/lid-reg-2-conn",
                "InvocationEndpoint": ENDPOINT,
                "HttpMethod": "POST",
            })
        );
        assert_eq!(h.body(4)["InvocationEndpoint"], ENDPOINT);
        assert!(h.body(4).get("Endpoint").is_none(), "real member is InvocationEndpoint");
        assert_eq!(h.body(5)["Name"], "lid-reg-2-rule");
        assert_eq!(h.body(5)["EventPattern"], EVENT_PATTERN);
        assert_eq!(h.body(5)["State"], "ENABLED");
        assert_eq!(h.body(6)["Rule"], "lid-reg-2-rule");
        assert_eq!(h.body(6)["Targets"][0]["Id"], TARGET_ID);
        assert_eq!(
            h.body(6)["Targets"][0]["Arn"],
            "arn:aws:events:eu-west-1:123456789012:api-destination/lid-reg-2-dest"
        );
        assert_eq!(h.body(6)["Targets"][0]["RoleArn"], role_arn("aws"));
        assert!(!out.to_string().contains(SECRET_MARKER));
    }

    #[test]
    fn register_with_existing_invocation_role_puts_policy_and_succeeds() {
        let mut responses = vec![ok(&format!(
            r#"{{"ConnectionArn":"{}"}}"#,
            conn_arn("aws", "eu-west-1")
        ))];
        responses.extend(existing_role("aws"));
        responses.extend([
            ok(r#"{"ApiDestinationArn":"arn:d"}"#),
            ok("{}"),
            ok(r#"{"FailedEntryCount":0}"#),
        ]);
        let (out, h) = run("register", &register_input(), responses);
        assert_eq!(out["status"], "installed", "{out}");
        assert_eq!(
            h.targets(),
            [
                "AWSEvents.CreateConnection",
                "IAM.GetRole",
                "IAM.PutRolePolicy",
                "AWSEvents.CreateApiDestination",
                "AWSEvents.PutRule",
                "AWSEvents.PutTargets",
            ]
        );
        assert_eq!(h.body(5)["Targets"][0]["RoleArn"], role_arn("aws"));
    }

    #[test]
    fn register_get_role_access_denied_cleans_up_connection_only() {
        let (out, h) = run(
            "register",
            &register_input(),
            vec![
                ok(&format!(r#"{{"ConnectionArn":"{}"}}"#, conn_arn("aws", "eu-west-1"))),
                iam_err(403, "AccessDenied", "not authorized to perform: iam:GetRole"),
                ok("{}"),
            ],
        );
        assert_eq!(out["status"], "failed", "{out}");
        assert_eq!(out["error_category"], "permission_denied");
        assert_eq!(out["error"]["code"], "AccessDenied");
        // Connection only: no destination/rule/target call, no role delete.
        assert_eq!(
            h.targets(),
            [
                "AWSEvents.CreateConnection",
                "IAM.GetRole",
                "AWSEvents.DeleteConnection"
            ]
        );
    }

    #[test]
    fn register_create_role_access_denied_cleans_up_connection_only() {
        let (out, h) = run(
            "register",
            &register_input(),
            vec![
                ok(&format!(r#"{{"ConnectionArn":"{}"}}"#, conn_arn("aws", "eu-west-1"))),
                iam_err(404, "NoSuchEntity", "cannot be found"),
                iam_err(403, "AccessDenied", "not authorized to perform: iam:CreateRole"),
                ok("{}"),
            ],
        );
        assert_eq!(out["status"], "failed", "{out}");
        assert_eq!(out["error_category"], "permission_denied");
        assert_eq!(out["error"]["code"], "AccessDenied");
        assert_eq!(
            h.targets(),
            [
                "AWSEvents.CreateConnection",
                "IAM.GetRole",
                "IAM.CreateRole",
                "AWSEvents.DeleteConnection",
            ]
        );
    }

    #[test]
    fn register_wrong_trust_existing_role_fails_before_policy_and_destination() {
        // A role with our name trusting anyone else (the API-destinations
        // service-linked role's trust, say) is not Lid's to rewrite.
        let (out, h) = run(
            "register",
            &register_input(),
            vec![
                ok(&format!(r#"{{"ConnectionArn":"{}"}}"#, conn_arn("aws", "eu-west-1"))),
                get_role_ok("aws", &trust_doc("apidestinations.events.amazonaws.com")),
                ok("{}"),
            ],
        );
        assert_eq!(out["status"], "failed", "{out}");
        assert_eq!(out["error_category"], "validation_failed");
        assert!(
            out["error"]["message"]
                .as_str()
                .unwrap()
                .contains("does not trust events.amazonaws.com"),
            "{out}"
        );
        assert_eq!(
            h.targets(),
            [
                "AWSEvents.CreateConnection",
                "IAM.GetRole",
                "AWSEvents.DeleteConnection"
            ],
            "no PutRolePolicy, no destination"
        );
    }

    #[test]
    fn register_create_role_race_rereads_the_role_once() {
        let (out, h) = run(
            "register",
            &register_input(),
            vec![
                ok(&format!(r#"{{"ConnectionArn":"{}"}}"#, conn_arn("aws", "eu-west-1"))),
                iam_err(404, "NoSuchEntity", "cannot be found"),
                iam_err(409, "EntityAlreadyExists", "already exists"),
                get_role_ok("aws", &invocation_trust_document()),
                put_role_policy_ok(),
                ok(r#"{"ApiDestinationArn":"arn:d"}"#),
                ok("{}"),
                ok(r#"{"FailedEntryCount":0}"#),
            ],
        );
        assert_eq!(out["status"], "installed", "{out}");
        assert_eq!(
            h.targets(),
            [
                "AWSEvents.CreateConnection",
                "IAM.GetRole",
                "IAM.CreateRole",
                "IAM.GetRole",
                "IAM.PutRolePolicy",
                "AWSEvents.CreateApiDestination",
                "AWSEvents.PutRule",
                "AWSEvents.PutTargets",
            ]
        );
        assert_eq!(h.body(7)["Targets"][0]["RoleArn"], role_arn("aws"));
    }

    #[test]
    fn register_derives_names_from_the_endpoint_url() {
        let input = json!({ "region": "us-east-1", "webhook_url": ENDPOINT }).to_string();
        let mut responses = vec![ok(&format!(
            r#"{{"ConnectionArn":"{}"}}"#,
            conn_arn("aws", "us-east-1")
        ))];
        responses.extend(existing_role("aws"));
        responses.extend([
            ok(r#"{"ApiDestinationArn":"arn:d"}"#),
            ok("{}"),
            ok(r#"{"FailedEntryCount":0}"#),
        ]);
        let (out, h) = run("register", &input, responses);
        assert_eq!(out["status"], "installed", "{out}");
        assert_eq!(out["handle"]["connection"], "lid-reg-2-conn");
        assert_eq!(h.body(0)["Name"], "lid-reg-2-conn");
    }

    #[test]
    fn register_failure_rolls_back_what_it_created() {
        let mut responses = vec![ok(&format!(
            r#"{{"ConnectionArn":"{}"}}"#,
            conn_arn("aws", "eu-west-1")
        ))];
        responses.extend(existing_role("aws"));
        responses.extend([
            ok(r#"{"ApiDestinationArn":"arn:d"}"#),
            err(403, "AccessDeniedException", "not allowed"),
            ok("{}"),
            ok("{}"),
        ]);
        let (out, h) = run("register", &register_input(), responses);
        assert_eq!(out["status"], "failed");
        assert_eq!(out["error_category"], "permission_denied");
        assert_eq!(out["error"]["code"], "AccessDeniedException");
        assert_eq!(
            h.targets(),
            [
                "AWSEvents.CreateConnection",
                "IAM.GetRole",
                "IAM.PutRolePolicy",
                "AWSEvents.CreateApiDestination",
                "AWSEvents.PutRule",
                "AWSEvents.DeleteApiDestination",
                "AWSEvents.DeleteConnection",
            ]
        );
        assert!(
            !h.targets().iter().any(|t| t.contains("Role") && t.contains("Delete")),
            "the shared invocation role is never deleted"
        );
    }

    #[test]
    fn register_refuses_bad_input_without_calling_aws() {
        for input in [
            json!({ "target": "EU-west-1", "endpoint_url": ENDPOINT, "registration_id": "r" }).to_string(),
            json!({ "target": "eu-west-1", "endpoint_url": "http://x.example/hook", "registration_id": "r" })
                .to_string(),
            json!({ "target": "eu-west-1", "endpoint_url": "https://hooks.example.test/hook" }).to_string(),
        ] {
            let (out, h) = run("register", &input, vec![]);
            assert_eq!(out["error_category"], "validation_failed", "{input}");
            assert_eq!(out["error"]["code"], "invalid_input", "{input}");
            assert!(h.requests.is_empty(), "{input}");
        }
    }

    #[test]
    fn register_maps_throttling_and_redacts_marker_literals() {
        let (out, h) = run(
            "register",
            &register_input(),
            vec![err(429, "ThrottlingException", "slow down {{lid:generated-secret}}")],
        );
        assert_eq!(out["error_category"], "rate_limited");
        assert!(!out.to_string().contains(SECRET_MARKER), "{out}");
        assert_eq!(h.requests.len(), 1);
    }

    #[test]
    fn unregister_deletes_in_reverse_and_tolerates_404() {
        let input = json!({
            "target": "eu-west-1",
            "handle": {
                "connection": "arn:aws:events:eu-west-1:123456789012:connection/lid-reg-2-conn",
                "destination": "lid-reg-2-dest",
                "rule": "lid-reg-2-rule",
            },
        })
        .to_string();
        let (out, h) = run(
            "unregister",
            &input,
            vec![
                err(404, "ResourceNotFoundException", "no such rule"),
                ok("{}"),
                ok("{}"),
                ok("{}"),
            ],
        );
        assert_eq!(out["status"], "unregistered");
        assert_eq!(
            h.targets(),
            [
                "AWSEvents.RemoveTargets",
                "AWSEvents.DeleteRule",
                "AWSEvents.DeleteApiDestination",
                "AWSEvents.DeleteConnection",
            ]
        );
        assert_eq!(h.body(0), json!({ "Rule": "lid-reg-2-rule", "Ids": [TARGET_ID] }));
        assert_eq!(h.body(1), json!({ "Name": "lid-reg-2-rule" }));
        assert_eq!(h.body(2), json!({ "Name": "lid-reg-2-dest" }));
        // The connection ARN in the handle was reduced to its name.
        assert_eq!(h.body(3), json!({ "Name": "lid-reg-2-conn" }));
    }

    #[test]
    fn unregister_continues_past_other_errors_and_reports_the_first() {
        let input = json!({
            "region": "us-east-1",
            "handle": { "connection": "c", "destination": "d", "rule": "r" },
        })
        .to_string();
        let resp = |status: u16| {
            if status == 200 {
                ok("{}")
            } else {
                err(status, "InternalServerException", "boom")
            }
        };
        let (out, h) = run("unregister", &input, vec![resp(500), resp(200), resp(200), resp(200)]);
        assert_eq!(out["status"], "failed");
        assert_eq!(out["error_category"], "provider_unavailable");
        assert!(out["error"]["message"].as_str().unwrap().starts_with("RemoveTargets:"));
        assert_eq!(h.requests.len(), 4, "every delete is still attempted");
    }

    #[test]
    fn status_reports_installed_states() {
        let input = json!({
            "target": "eu-west-1",
            "handle": { "connection": "c", "destination": "d", "rule": "r" },
        })
        .to_string();
        let (out, h) = run(
            "status",
            &input,
            vec![
                ok(r#"{"Name":"d","ApiDestinationState":"ACTIVE"}"#),
                ok(r#"{"Name":"r","State":"ENABLED"}"#),
            ],
        );
        assert_eq!(out["status"], "installed");
        assert_eq!(out["destination"]["state"], "ACTIVE");
        assert_eq!(out["rule"]["state"], "ENABLED");
        assert_eq!(h.body(0), json!({ "Name": "d" }));
        assert_eq!(h.body(1), json!({ "Name": "r" }));
    }

    #[test]
    fn status_reports_missing_destination() {
        let input = json!({
            "target": "eu-west-1",
            "handle": { "connection": "c", "destination": "d", "rule": "r" },
        })
        .to_string();
        let (out, _) = run(
            "status",
            &input,
            vec![
                err(404, "ResourceNotFoundException", "gone"),
                ok(r#"{"State":"ENABLED"}"#),
            ],
        );
        assert_eq!(out["status"], "missing");
        assert_eq!(out["missing"], json!(["destination"]));
        assert_eq!(out["rule"]["state"], "ENABLED");
        assert!(out.get("destination").is_none());
    }

    fn describe_regions_resp(xml: &str) -> Result<HttpResp, String> {
        Ok(HttpResp {
            status: 200,
            headers: vec![],
            body: xml.as_bytes().to_vec(),
        })
    }

    fn target_ids(out: &Value) -> Vec<&str> {
        out["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn list_targets_sso_lists_enabled_regions_from_describe_regions() {
        // SSO is no longer the configured-region singleton (Decision 20
        // superseded): like every mode it lists the account's enabled
        // regions via EC2 — sorted, deduped, `not-opted-in` excluded. A
        // missing `sso_region` is fine too: it was only an endpoint hint.
        let xml = "\
            <DescribeRegionsResponse><regionInfo>\
            <item><optInStatus>opted-in</optInStatus><regionName>eu-west-1</regionName><regionState>enabled</regionState></item>\
            <item><optInStatus>opt-in-not-required</optInStatus><regionName>us-east-1</regionName><regionState>enabled</regionState></item>\
            <item><regionName>eu-south-2</regionName><optInStatus>not-opted-in</optInStatus><regionState>disabled</regionState></item>\
            <item><regionName>ap-south-1</regionName><regionState>enabled</regionState></item>\
            <item><optInStatus>opted-in</optInStatus><regionName>eu-west-1</regionName><regionState>enabled</regionState></item>\
            </regionInfo></DescribeRegionsResponse>";
        for input in [
            json!({ "credential": { "mode": "sso", "sso_region": "eu-west-1" } }).to_string(),
            json!({ "credential_mode": "sso", "sso_region": "ap-south-1" }).to_string(),
            json!({ "credential": { "mode": "sso" } }).to_string(),
        ] {
            let (out, h) = run("list_targets", &input, vec![describe_regions_resp(xml)]);
            assert_eq!(h.requests.len(), 1, "SSO listing asks EC2: {input}");
            assert_eq!(
                h.requests[0].url, "https://ec2.us-east-1.amazonaws.com/?Action=DescribeRegions&Version=2016-11-15",
                "{input}"
            );
            assert_eq!(out["source"], "ec2_describe_regions", "{input}");
            assert_eq!(out["mode"], "sso", "{input}");
            assert_eq!(target_ids(&out), ["ap-south-1", "eu-west-1", "us-east-1"], "{input}");
        }
    }

    #[test]
    fn list_targets_sso_home_hint_selects_the_partition_ec2_endpoint() {
        // The SSO configured region only chooses the DescribeRegions
        // endpoint's partition: GovCloud and China hints go to their own
        // EC2 home (a standard hint such as eu-west-1 uses us-east-1, above).
        let xml = "\
            <regionInfo>\
            <item><optInStatus>opt-in-not-required</optInStatus><regionName>us-gov-west-1</regionName></item>\
            </regionInfo>";
        let (out, h) = run(
            "list_targets",
            r#"{"credential":{"mode":"sso","sso_region":"us-gov-west-1"}}"#,
            vec![describe_regions_resp(xml)],
        );
        assert_eq!(
            h.requests[0].url,
            "https://ec2.us-gov-west-1.amazonaws.com/?Action=DescribeRegions&Version=2016-11-15"
        );
        assert_eq!(target_ids(&out), ["us-gov-west-1"]);
        let xml = "\
            <regionInfo>\
            <item><optInStatus>opt-in-not-required</optInStatus><regionName>cn-north-1</regionName></item>\
            </regionInfo>";
        let (out, h) = run(
            "list_targets",
            r#"{"credential":{"mode":"sso","sso_region":"cn-north-1"}}"#,
            vec![describe_regions_resp(xml)],
        );
        assert_eq!(
            h.requests[0].url,
            "https://ec2.cn-north-1.amazonaws.com.cn/?Action=DescribeRegions&Version=2016-11-15"
        );
        assert_eq!(target_ids(&out), ["cn-north-1"]);
    }

    #[test]
    fn list_targets_sso_describe_regions_error_propagates() {
        // No SSO shortcut on failure either: the EC2 error is returned as the
        // mapped category, so lid-profiles can fall back to manual entry.
        let xml =
            "<Response><Errors><Error><Code>AccessDenied</Code><Message>denied</Message></Error></Errors></Response>";
        let (out, h) = run(
            "list_targets",
            r#"{"credential":{"mode":"sso","sso_region":"eu-west-1"}}"#,
            vec![Ok(HttpResp {
                status: 403,
                headers: vec![],
                body: xml.as_bytes().to_vec(),
            })],
        );
        assert_eq!(h.requests.len(), 1);
        assert_eq!(out["error_category"], "permission_denied");
        assert_eq!(out["error"]["code"], "AccessDenied");
    }

    #[test]
    fn list_targets_static_lists_enabled_regions_from_describe_regions() {
        // Real EC2 values (RegionOptInStatus): opted-in and opt-in-not-required
        // (enabled by default) are in; not-opted-in is out. Field order inside
        // an <item> varies (optInStatus first here), as in AWS's own answers.
        let xml = "\
            <DescribeRegionsResponse><regionInfo>\
            <item><optInStatus>opted-in</optInStatus><regionName>eu-west-1</regionName><regionState>enabled</regionState></item>\
            <item><optInStatus>opt-in-not-required</optInStatus><regionName>us-east-1</regionName><regionState>enabled</regionState></item>\
            <item><regionName>eu-south-2</regionName><optInStatus>not-opted-in</optInStatus><regionState>disabled</regionState></item>\
            <item><regionName>ap-south-1</regionName><regionState>enabled</regionState></item>\
            </regionInfo></DescribeRegionsResponse>";
        let (out, h) = run(
            "list_targets",
            r#"{"credential":{"mode":"keys","partition":"aws"}}"#,
            vec![Ok(HttpResp {
                status: 200,
                headers: vec![],
                body: xml.as_bytes().to_vec(),
            })],
        );
        assert_eq!(h.requests.len(), 1);
        assert_eq!(h.requests[0].method, "GET");
        assert_eq!(
            h.requests[0].url,
            "https://ec2.us-east-1.amazonaws.com/?Action=DescribeRegions&Version=2016-11-15"
        );
        assert_eq!(out["source"], "ec2_describe_regions");
        let ids: Vec<&str> = out["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["ap-south-1", "eu-west-1", "us-east-1"]);
    }

    #[test]
    fn list_targets_maps_describe_regions_permission_errors() {
        let xml =
            "<Response><Errors><Error><Code>AccessDenied</Code><Message>denied</Message></Error></Errors></Response>";
        let (out, _) = run(
            "list_targets",
            r#"{"credential_mode":"role"}"#,
            vec![Ok(HttpResp {
                status: 403,
                headers: vec![],
                body: xml.as_bytes().to_vec(),
            })],
        );
        assert_eq!(out["error_category"], "permission_denied");
    }

    #[test]
    fn enabled_regions_uses_the_real_opt_in_status_enum() {
        // RegionOptInStatus (AWS API docs): opt-in-not-required (standard
        // regions, enabled by default) and opted-in are enabled;
        // not-opted-in is not.
        let xml = "\
            <regionInfo>\
            <item><optInStatus>opt-in-not-required</optInStatus><regionName>us-east-1</regionName></item>\
            <item><optInStatus>opted-in</optInStatus><regionName>eu-west-1</regionName></item>\
            <item><optInStatus>not-opted-in</optInStatus><regionName>eu-south-2</regionName></item>\
            </regionInfo>";
        assert_eq!(enabled_regions(xml), ["eu-west-1", "us-east-1"]);
    }

    #[test]
    fn register_retry_adopts_existing_connection_and_destination() {
        // Deterministic names: a retry after a crash finds both already there and
        // adopts them by name instead of bricking on AlreadyExists. The adopted
        // connection's ARN still drives the (idempotent) role ensure.
        let mut responses = vec![
            err(400, "ResourceAlreadyExistsException", "already exists"),
            ok(&format!(
                r#"{{"Connections":[{{"Name":"lid-reg-2-conn","ConnectionArn":"{}"}},{{"Name":"lid-other-conn","ConnectionArn":"arn:x"}}]}}"#,
                conn_arn("aws", "eu-west-1")
            )),
        ];
        responses.extend(existing_role("aws"));
        responses.extend([
            err(400, "ResourceAlreadyExistsException", "already exists"),
            ok(&format!(
                r#"{{"Name":"lid-reg-2-dest","ApiDestinationArn":"arn:d","InvocationEndpoint":"{ENDPOINT}"}}"#
            )),
            ok("{}"),
            ok(r#"{"FailedEntryCount":0}"#),
        ]);
        let (out, h) = run("register", &register_input(), responses);
        assert_eq!(out["status"], "installed", "{out}");
        assert_eq!(
            h.targets(),
            [
                "AWSEvents.CreateConnection",
                "AWSEvents.ListConnections",
                "IAM.GetRole",
                "IAM.PutRolePolicy",
                "AWSEvents.CreateApiDestination",
                "AWSEvents.DescribeApiDestination",
                "AWSEvents.PutRule",
                "AWSEvents.PutTargets",
            ]
        );
        assert_eq!(h.body(1), json!({ "NamePrefix": "lid-reg-2-conn" }));
        assert_eq!(h.body(7)["Targets"][0]["Arn"], "arn:d");
        assert_eq!(h.body(7)["Targets"][0]["RoleArn"], role_arn("aws"));
    }

    #[test]
    fn register_retry_recreates_a_destination_with_a_stale_endpoint() {
        let mut responses = vec![ok(&format!(
            r#"{{"ConnectionArn":"{}"}}"#,
            conn_arn("aws", "eu-west-1")
        ))];
        responses.extend(existing_role("aws"));
        responses.extend([
            err(400, "ResourceAlreadyExistsException", "already exists"),
            ok(
                r#"{"Name":"lid-reg-2-dest","ApiDestinationArn":"arn:old","InvocationEndpoint":"https://hooks.example.test/stale"}"#,
            ),
            ok("{}"),
            ok(r#"{"ApiDestinationArn":"arn:new"}"#),
            ok("{}"),
            ok(r#"{"FailedEntryCount":0}"#),
        ]);
        let (out, h) = run("register", &register_input(), responses);
        assert_eq!(out["status"], "installed", "{out}");
        assert_eq!(h.targets()[5], "AWSEvents.DeleteApiDestination");
        assert_eq!(h.targets()[6], "AWSEvents.CreateApiDestination");
        assert_eq!(h.body(8)["Targets"][0]["Arn"], "arn:new");
        assert_eq!(h.body(8)["Targets"][0]["RoleArn"], role_arn("aws"));
    }

    #[test]
    fn list_targets_explicit_keys_mode_wins_over_sso_hints() {
        // account_id/sso_region facts on a keys credential must not change
        // the listing: every mode lists enabled regions via EC2, and an
        // explicit `keys` mode is reported back as such.
        let xml = "\
            <regionInfo>\
            <item><optInStatus>opt-in-not-required</optInStatus><regionName>us-east-1</regionName></item>\
            <item><optInStatus>opted-in</optInStatus><regionName>eu-west-1</regionName></item>\
            </regionInfo>";
        let (out, h) = run(
            "list_targets",
            r#"{"credential":{"mode":"keys","account_id":"123456789012","sso_region":"eu-west-1"}}"#,
            vec![Ok(HttpResp {
                status: 200,
                headers: vec![],
                body: xml.as_bytes().to_vec(),
            })],
        );
        assert_eq!(h.requests.len(), 1, "EC2 is asked for enabled regions");
        assert_eq!(out["mode"], "keys");
        assert_eq!(out["source"], "ec2_describe_regions");
        let ids: Vec<&str> = out["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["eu-west-1", "us-east-1"]);
    }

    #[test]
    fn register_in_aws_cn_uses_the_china_dns_suffix() {
        // Partition aws-cn: EventBridge on amazonaws.com.cn, IAM on
        // iam.cn-north-1.amazonaws.com.cn, and the policy/RoleArn carry the
        // aws-cn partition.
        let input = json!({
            "target": "cn-north-1",
            "endpoint_url": ENDPOINT,
            "registration_id": "reg-2",
        })
        .to_string();
        let (out, h) = run(
            "register",
            &input,
            vec![
                ok(&format!(
                    r#"{{"ConnectionArn":"{}"}}"#,
                    conn_arn("aws-cn", "cn-north-1")
                )),
                iam_err(404, "NoSuchEntity", "cannot be found"),
                create_role_ok("aws-cn"),
                put_role_policy_ok(),
                ok(&format!(
                    r#"{{"ApiDestinationArn":"arn:aws-cn:events:cn-north-1:{}:api-destination/lid-reg-2-dest"}}"#,
                    ACCOUNT
                )),
                ok("{}"),
                ok(r#"{"FailedEntryCount":0}"#),
            ],
        );
        assert_eq!(out["status"], "installed", "{out}");
        for i in [0usize, 4, 5, 6] {
            assert_eq!(h.requests[i].url, "https://events.cn-north-1.amazonaws.com.cn/", "{i}");
        }
        for i in [1usize, 2, 3] {
            assert!(
                h.requests[i]
                    .url
                    .starts_with("https://iam.cn-north-1.amazonaws.com.cn/?Action="),
                "{}",
                h.requests[i].url
            );
        }
        let policy: Value = serde_json::from_str(&h.query_param(3, "PolicyDocument")).unwrap();
        assert_eq!(
            policy["Statement"][0]["Resource"],
            "arn:aws-cn:events:*:123456789012:api-destination/*"
        );
        assert_eq!(h.body(6)["Targets"][0]["RoleArn"], role_arn("aws-cn"));
    }

    #[test]
    fn register_in_aws_us_gov_uses_the_gov_iam_endpoint() {
        let input = json!({
            "target": "us-gov-west-1",
            "endpoint_url": ENDPOINT,
            "registration_id": "reg-2",
        })
        .to_string();
        let mut responses = vec![ok(&format!(
            r#"{{"ConnectionArn":"{}"}}"#,
            conn_arn("aws-us-gov", "us-gov-west-1")
        ))];
        responses.extend(existing_role("aws-us-gov"));
        responses.extend([
            ok(r#"{"ApiDestinationArn":"arn:d"}"#),
            ok("{}"),
            ok(r#"{"FailedEntryCount":0}"#),
        ]);
        let (out, h) = run("register", &input, responses);
        assert_eq!(out["status"], "installed", "{out}");
        for i in [1usize, 2] {
            assert!(
                h.requests[i]
                    .url
                    .starts_with("https://iam.us-gov.amazonaws.com/?Action="),
                "{}",
                h.requests[i].url
            );
        }
        let policy: Value = serde_json::from_str(&h.query_param(2, "PolicyDocument")).unwrap();
        assert_eq!(
            policy["Statement"][0]["Resource"],
            "arn:aws-us-gov:events:*:123456789012:api-destination/*"
        );
        assert_eq!(h.body(5)["Targets"][0]["RoleArn"], role_arn("aws-us-gov"));
    }

    #[test]
    fn list_targets_in_aws_cn_uses_the_china_ec2_endpoint() {
        let xml = "\
            <regionInfo>\
            <item><optInStatus>opt-in-not-required</optInStatus><regionName>cn-north-1</regionName></item>\
            <item><optInStatus>opted-in</optInStatus><regionName>cn-northwest-1</regionName></item>\
            </regionInfo>";
        let (out, h) = run(
            "list_targets",
            r#"{"credential_mode":"keys","partition":"aws-cn"}"#,
            vec![Ok(HttpResp {
                status: 200,
                headers: vec![],
                body: xml.as_bytes().to_vec(),
            })],
        );
        assert_eq!(
            h.requests[0].url,
            "https://ec2.cn-north-1.amazonaws.com.cn/?Action=DescribeRegions&Version=2016-11-15"
        );
        let ids: Vec<&str> = out["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["cn-north-1", "cn-northwest-1"]);
    }

    #[test]
    fn metadata_names_the_slug_and_ops() {
        let v: Value = serde_json::from_str(&metadata()).unwrap();
        assert_eq!(v["slug"], SLUG);
        assert_eq!(v["ops"], json!(["register", "unregister", "status", "list_targets"]));
    }

    #[test]
    fn unknown_ops_are_guest_errors() {
        let mut h = Fake::default();
        assert!(invoke(&mut h, "transform", "{}").is_err());
        assert!(invoke(&mut h, "register", "not json").is_err());
    }
}
