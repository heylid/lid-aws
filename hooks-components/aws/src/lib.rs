//! The `aws` hooks component (`lid:hooks-component@0.1.0`, epic
//! heylid/lid-system-docs#230, IN8/IN9, Decision 20): EventBridge provisioning
//! for the `aws.cloudwatch_alarm` direct type.
//!
//! One registration is one AWS region. `register` creates, in order, an
//! EventBridge **connection** (API-key auth: the `X-Lid-Secret` header whose
//! value is the `{{lid:generated-secret}}` marker — the host substitutes the
//! Lid-generated registration secret host-side, so this guest never sees it),
//! an **API destination** at the registration's Lid endpoint, a **rule**
//! matching every CloudWatch alarm state change, and a **target** binding
//! rule to destination. The structured handle returned is
//! `{connection, destination, rule}` (resource *names*: the describe/delete
//! APIs below take names, not ARNs). `unregister` deletes in reverse order
//! and tolerates 404s; `status` describes destination and rule (EventBridge
//! has no describe-connection call); `list_targets` returns operable regions
//! — the SSO credential's configured region alone, or the account's enabled
//! regions (`ec2:DescribeRegions`) for a static / assume-role credential.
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

#[derive(Debug)]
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

/// One EventBridge JSON-1.1 call: `POST https://events.{region}.amazonaws.com/`
/// with `X-Amz-Target: AmazonEventBridge.<op>`.
fn events<H: HooksHost>(h: &mut H, region: &str, op: &str, body: Value) -> Result<Value, OpError> {
    let what = format!("AmazonEventBridge.{op}");
    let req = HttpReq {
        method: "POST".into(),
        url: format!("https://events.{region}.amazonaws.com/"),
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
        destination.then_some((
            "DeleteApiDestination",
            json!({ "ApiDestinationName": names.destination }),
        )),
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
    //    host-side with the Lid-generated registration secret.
    let conn = match events(
        h,
        &region,
        "CreateConnection",
        json!({
            "Name": names.connection,
            "Description": "Lid CloudWatch alarm webhook",
            "AuthorizationType": "API_KEY",
            "AuthParameters": { "ApiKeyAuthParameters": {
                "ApiKeyName": SECRET_HEADER,
                "ApiKeyValue": SECRET_MARKER,
            } },
        }),
    ) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let Some(conn_arn) = field(&conn, &["ConnectionArn", "Arn"]).map(str::to_string) else {
        cleanup(h, &region, &names, false, false, true);
        return fail(OpError::provider(
            "provider_unavailable",
            "missing_arn",
            "CreateConnection: the answer has no connection ARN",
            200,
        ));
    };
    // 2. CreateApiDestination at the registration's Lid endpoint.
    let dest = match events(
        h,
        &region,
        "CreateApiDestination",
        json!({
            "Name": names.destination,
            "ConnectionArn": conn_arn,
            "Endpoint": endpoint,
            "HttpMethod": "POST",
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            cleanup(h, &region, &names, false, false, true);
            return fail(e);
        }
    };
    let Some(dest_arn) = field(&dest, &["ApiDestinationArn", "Arn", "DestinationArn"]).map(str::to_string) else {
        cleanup(h, &region, &names, false, true, true);
        return fail(OpError::provider(
            "provider_unavailable",
            "missing_arn",
            "CreateApiDestination: the answer has no destination ARN",
            200,
        ));
    };
    // 3. PutRule matching all CloudWatch alarm state changes.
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
    // 4. PutTargets: rule -> destination.
    let targets = match events(
        h,
        &region,
        "PutTargets",
        json!({ "Rule": names.rule, "Targets": [{ "Id": TARGET_ID, "Arn": dest_arn }] }),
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
        (
            "DeleteApiDestination",
            json!({ "ApiDestinationName": names.destination }),
        ),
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

/// Enabled regions from an EC2 `DescribeRegions` answer: `optInStatus` of
/// `enabled` (opted in) or `not-opt-in-required` (on by default). Regions the
/// account has not opted into report `opt-in-not-required` and are excluded.
fn enabled_regions(xml: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find("<regionName>") {
        let after = &rest[at + "<regionName>".len()..];
        let Some(end) = after.find("</regionName>") else { break };
        let (name, tail) = after.split_at(end);
        let window: String = tail.chars().take(400).collect();
        let opt_in = xml_tag(&window, "optInStatus");
        let state = xml_tag(&window, "regionState");
        let enabled = matches!(opt_in, Some("enabled") | Some("not-opt-in-required"))
            || (opt_in.is_none() && state == Some("enabled"));
        if enabled && is_region(name) && !out.iter().any(|r| r == name) {
            out.push(name.to_string());
        }
        rest = &after[end..];
    }
    out.sort();
    out
}

fn ec2_error(what: &str, r: &HttpResp) -> OpError {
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
    let mode = cred_mode(input);
    let sso_region = sso_region_of(input);
    let sso_hint = lookup_str(input, &["account_id", "start_url"]).is_some();
    if mode.as_deref() == Some("sso")
        || (sso_region.is_some() && sso_hint)
        || (mode.is_none() && sso_region.is_some() && lookup_str(input, &["sso_region"]).is_some())
    {
        // SSO: the credential's configured region is the only operable one
        // (Decision 20); no AWS call is made (or needed).
        let Some(region) = sso_region else {
            return error_json(
                None,
                &OpError::validation(
                    "sso_region: required for an SSO credential (its configured region is the only operable region)",
                ),
            );
        };
        if !is_region(&region) {
            return error_json(Some(&region), &OpError::validation("sso_region: must be an AWS region"));
        }
        return json!({
            "targets": [{ "id": region, "label": region }],
            "source": "sso_configured_region",
            "mode": "sso",
        })
        .to_string();
    }
    // Static / assume-role (and unknown): the account's enabled regions. The
    // EC2 endpoint only needs a home region; GovCloud uses its own.
    let gov = lookup_str(input, &["partition"]).is_some_and(|p| p == "aws-us-gov")
        || sso_region.as_deref().is_some_and(|r| r.starts_with("us-gov-"));
    let home = if gov { "us-gov-west-1" } else { "us-east-1" };
    let req = HttpReq {
        method: "GET".into(),
        url: format!("https://ec2.{home}.amazonaws.com/?Action=DescribeRegions&Version=2016-11-15"),
        headers: vec![],
        body: vec![],
    };
    let r = match send(h, "DescribeRegions", req) {
        Ok(r) => r,
        Err(e) => return error_json(None, &e),
    };
    if !(200..300).contains(&r.status) {
        return error_json(None, &ec2_error("DescribeRegions", &r));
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
                    r.headers
                        .iter()
                        .find(|(k, _)| k == "x-amz-target")
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| r.method.clone())
                })
                .collect()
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
        let (out, h) = run(
            "register",
            &register_input(),
            vec![
                ok(
                    r#"{"Name":"lid-reg-2-conn","ConnectionArn":"arn:aws:events:eu-west-1:123456789012:connection/lid-reg-2-conn"}"#,
                ),
                ok(
                    r#"{"Name":"lid-reg-2-dest","ApiDestinationArn":"arn:aws:events:eu-west-1:123456789012:api-destination/lid-reg-2-dest"}"#,
                ),
                ok(r#"{"RuleArn":"arn:aws:events:eu-west-1:123456789012:rule/lid-reg-2-rule"}"#),
                ok(r#"{"FailedEntryCount":0,"FailedEntries":[]}"#),
            ],
        );
        assert_eq!(out["status"], "installed");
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
                "AmazonEventBridge.CreateConnection",
                "AmazonEventBridge.CreateApiDestination",
                "AmazonEventBridge.PutRule",
                "AmazonEventBridge.PutTargets",
            ]
        );
        for r in &h.requests {
            assert_eq!(r.url, "https://events.eu-west-1.amazonaws.com/");
            assert_eq!(r.method, "POST");
        }
        // The connection's API-key value is the marker only — never a secret.
        let auth = &h.body(0)["AuthParameters"]["ApiKeyAuthParameters"];
        assert_eq!(h.body(0)["AuthorizationType"], "API_KEY");
        assert_eq!(auth["ApiKeyName"], SECRET_HEADER);
        assert_eq!(auth["ApiKeyValue"], SECRET_MARKER);
        assert_eq!(
            h.body(1),
            json!({
                "Name": "lid-reg-2-dest",
                "ConnectionArn": "arn:aws:events:eu-west-1:123456789012:connection/lid-reg-2-conn",
                "Endpoint": ENDPOINT,
                "HttpMethod": "POST",
            })
        );
        assert_eq!(h.body(2)["Name"], "lid-reg-2-rule");
        assert_eq!(h.body(2)["EventPattern"], EVENT_PATTERN);
        assert_eq!(h.body(2)["State"], "ENABLED");
        assert_eq!(h.body(3)["Rule"], "lid-reg-2-rule");
        assert_eq!(h.body(3)["Targets"][0]["Id"], TARGET_ID);
        assert_eq!(
            h.body(3)["Targets"][0]["Arn"],
            "arn:aws:events:eu-west-1:123456789012:api-destination/lid-reg-2-dest"
        );
        assert!(!out.to_string().contains(SECRET_MARKER));
    }

    #[test]
    fn register_derives_names_from_the_endpoint_url() {
        let input = json!({ "region": "us-east-1", "webhook_url": ENDPOINT }).to_string();
        let (out, h) = run(
            "register",
            &input,
            vec![
                ok(r#"{"ConnectionArn":"arn:c"}"#),
                ok(r#"{"ApiDestinationArn":"arn:d"}"#),
                ok("{}"),
                ok(r#"{"FailedEntryCount":0}"#),
            ],
        );
        assert_eq!(out["handle"]["connection"], "lid-reg-2-conn");
        assert_eq!(h.body(0)["Name"], "lid-reg-2-conn");
    }

    #[test]
    fn register_failure_rolls_back_what_it_created() {
        let (out, h) = run(
            "register",
            &register_input(),
            vec![
                ok(r#"{"ConnectionArn":"arn:c"}"#),
                ok(r#"{"ApiDestinationArn":"arn:d"}"#),
                err(403, "AccessDeniedException", "not allowed"),
                ok("{}"),
                ok("{}"),
            ],
        );
        assert_eq!(out["status"], "failed");
        assert_eq!(out["error_category"], "permission_denied");
        assert_eq!(out["error"]["code"], "AccessDeniedException");
        assert_eq!(
            h.targets(),
            [
                "AmazonEventBridge.CreateConnection",
                "AmazonEventBridge.CreateApiDestination",
                "AmazonEventBridge.PutRule",
                "AmazonEventBridge.DeleteApiDestination",
                "AmazonEventBridge.DeleteConnection",
            ]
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
                "AmazonEventBridge.RemoveTargets",
                "AmazonEventBridge.DeleteRule",
                "AmazonEventBridge.DeleteApiDestination",
                "AmazonEventBridge.DeleteConnection",
            ]
        );
        assert_eq!(h.body(0), json!({ "Rule": "lid-reg-2-rule", "Ids": [TARGET_ID] }));
        assert_eq!(h.body(1), json!({ "Name": "lid-reg-2-rule" }));
        assert_eq!(h.body(2), json!({ "ApiDestinationName": "lid-reg-2-dest" }));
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

    #[test]
    fn list_targets_sso_is_the_configured_region_alone() {
        for input in [
            json!({ "credential": { "mode": "sso", "sso_region": "eu-west-1" } }).to_string(),
            json!({ "credential_mode": "sso", "sso_region": "ap-south-1" }).to_string(),
        ] {
            let (out, h) = run("list_targets", &input, vec![]);
            assert!(h.requests.is_empty(), "SSO listing must not call AWS: {input}");
            let id = out["targets"][0]["id"].as_str().unwrap();
            assert!(is_region(id));
            assert_eq!(out["source"], "sso_configured_region");
        }
        let (out, h) = run("list_targets", r#"{"credential":{"mode":"sso"}}"#, vec![]);
        assert_eq!(out["error_category"], "validation_failed");
        assert!(h.requests.is_empty());
    }

    #[test]
    fn list_targets_static_lists_enabled_regions_from_describe_regions() {
        let xml = "\
            <DescribeRegionsResponse><regionInfo>\
            <item><regionName>eu-west-1</regionName><optInStatus>enabled</optInStatus></item>\
            <item><regionName>us-east-1</regionName><optInStatus>not-opt-in-required</optInStatus></item>\
            <item><regionName>eu-south-2</regionName><optInStatus>opt-in-not-required</optInStatus></item>\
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
