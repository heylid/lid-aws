//! AWS Signature Version 4, in headers (and, for the EKS token, in the query). Signs `host`,
//! `x-amz-date`, `x-amz-security-token` (with a session) and any extra headers given. The path is
//! signed as sent: double-encoded for every service but S3, and as is (one encoding, no
//! normalization: `//` and dot segments kept) for S3 ([`PathMode::Verbatim`]). The query is
//! decoded and re-encoded the canonical way. A URL this module can't sign without guessing (dot
//! segments or `//` outside S3, raw non-ASCII, `+` or a malformed `%` in the query, a port other
//! than 443, user info, a fragment) is refused.

use crate::util::{amz_datetime, hex, hmac_sha256, percent_decode, sha256_hex, uri_encode};

pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

/// An `https` URL split the way SigV4 needs it.
#[derive(Debug, PartialEq, Eq)]
pub struct Url {
    /// Lower-case, without the port.
    pub host: String,
    /// As sent, starting with `/`.
    pub path: String,
    /// As sent, without the `?`; may be empty.
    pub query: String,
}

pub const MAX_URL: usize = 8192;

/// How the path is canonicalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathMode {
    /// Every service but S3: the path is double-encoded, and must already be normalized (no `//`,
    /// no `.` or `..` segment): a path that is not is refused, not normalized.
    Strict,
    /// S3: the path as sent, encoded once, nothing normalized.
    Verbatim,
}

impl PathMode {
    pub fn of_service(service: &str) -> PathMode {
        if service == "s3" {
            PathMode::Verbatim
        } else {
            PathMode::Strict
        }
    }
}

fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Characters allowed as is in a path or a query (RFC 3986 `pchar` plus `/` and `?`, less `+` in
/// the query, which servers read inconsistently).
fn pchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_'
                | b'.'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'/'
                | b'%'
        )
}

pub fn parse_url(url: &str, mode: PathMode) -> Result<Url, &'static str> {
    if url.len() > MAX_URL {
        return Err("the URL is too long");
    }
    let rest = url.strip_prefix("https://").ok_or("the URL is not https")?;
    if rest.contains('#') {
        return Err("the URL has a fragment");
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    if authority.contains('@') {
        return Err("the URL has user info");
    }
    let host = match authority.rsplit_once(':') {
        Some((h, "443")) => h,
        Some(_) => return Err("the URL's port is not 443"),
        None => authority,
    };
    if !host_ok(host) {
        return Err("the URL's host is not a lower-case DNS name");
    }
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, q),
        None => (rest, ""),
    };
    let path = if path.is_empty() { "/" } else { path };
    if !path.bytes().all(pchar) || !query.bytes().all(|b| pchar(b) && b != b'+' || b == b'?') {
        return Err("the URL has characters that must be percent-encoded");
    }
    if mode == PathMode::Strict && (path.contains("//") || path.split('/').any(|s| s == "." || s == "..")) {
        return Err("the URL's path is not normalized");
    }
    if percent_decode(path).is_none() {
        return Err("the URL's path has a malformed escape");
    }
    canonical_query(query)?;
    Ok(Url {
        host: host.to_string(),
        path: path.to_string(),
        query: query.to_string(),
    })
}

pub fn canonical_query(query: &str) -> Result<String, &'static str> {
    if query.is_empty() {
        return Ok(String::new());
    }
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let k = percent_decode(k).ok_or("the URL's query has a malformed escape")?;
        let v = percent_decode(v).ok_or("the URL's query has a malformed escape")?;
        pairs.push((uri_encode(&k, false), uri_encode(&v, false)));
    }
    pairs.sort();
    Ok(pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&"))
}

/// A lower-case RFC 7230 token: letters (lower-case), digits and ``!#$%&'*+-.^_`|~``.
pub fn header_name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// The canonical URI: the path double-encoded, or, for S3, as sent.
fn canonical_path(path: &str, mode: PathMode) -> String {
    match mode {
        PathMode::Strict => uri_encode(path.as_bytes(), true),
        PathMode::Verbatim => path.to_string(),
    }
}

fn trim_all(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub struct Request<'a> {
    pub method: &'a str,
    pub url: &'a Url,
    /// How the path is canonicalized (`PathMode::of_service` for a client's own scope).
    pub path: PathMode,
    /// The payload hash as signed: lower-case hex SHA-256 of the body, or `UNSIGNED-PAYLOAD` or
    /// `STREAMING-UNSIGNED-PAYLOAD-TRAILER`.
    pub payload: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    /// Seconds since the epoch.
    pub time: u64,
    /// Other headers to sign: lower-case names.
    pub extra_headers: &'a [(&'a str, &'a str)],
}

pub const PAYLOAD_LITERALS: &[&str] = &["UNSIGNED-PAYLOAD", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"];

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A signing scope's region or service: lower-case letters, digits and `-`.
pub fn scope_word_ok(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The signing key for a date (`YYYYMMDD`), region and service.
fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

#[derive(Debug)]
pub struct Signed {
    pub authorization: String,
    pub amz_date: String,
    pub canonical_request: String,
    pub string_to_sign: String,
}

pub fn sign(req: &Request<'_>, creds: &Credentials) -> Result<Signed, &'static str> {
    if req.method.is_empty() || req.method.len() > 16 || !req.method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err("the method is not an upper-case word");
    }
    if !is_sha256_hex(req.payload) && !PAYLOAD_LITERALS.contains(&req.payload) {
        return Err("the payload hash is not lower-case hex SHA-256 or an unsigned literal");
    }
    if !scope_word_ok(req.region, 32) || !scope_word_ok(req.service, 64) {
        return Err("the signing scope is malformed");
    }
    let amz_date = amz_datetime(req.time);
    let date = &amz_date[..8];
    let mut headers: Vec<(String, String)> = vec![
        ("host".into(), req.url.host.clone()),
        ("x-amz-date".into(), amz_date.clone()),
    ];
    if let Some(t) = &creds.session_token {
        headers.push(("x-amz-security-token".into(), t.clone()));
    }
    // The builtin headers above can't be given again; a name given more than once joins its
    // trimmed values with `,` in order, as SigV4's canonical headers do.
    let builtin = headers.len();
    for (n, v) in req.extra_headers {
        if !header_name_ok(n) {
            return Err("a header name is not a lower-case HTTP token");
        }
        if headers[..builtin].iter().any(|(h, _)| h == n) {
            return Err("a header the signature sets is given");
        }
        match headers[builtin..].iter_mut().find(|(h, _)| h == n) {
            Some((_, joined)) => {
                joined.push(',');
                joined.push_str(&trim_all(v));
            }
            None => headers.push((n.to_string(), trim_all(v))),
        }
    }
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let signed_headers = headers.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        canonical_path(&req.url.path, req.path),
        canonical_query(&req.url.query)?,
        canonical_headers,
        signed_headers,
        req.payload
    );
    let scope = format!("{date}/{}/{}/aws4_request", req.region, req.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_signing = signing_key(&creds.secret_access_key, date, req.region, req.service);
    let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    Ok(Signed {
        authorization: format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            creds.access_key_id
        ),
        amz_date,
        canonical_request,
        string_to_sign,
    })
}

/// A query-signed (presigned) `GET /` with the given query, `host` and one more header signed,
/// no body: the EKS token's `GetCallerIdentity` (contract §4.1). Returns the whole URL.
pub struct Presign<'a> {
    pub host: &'a str,
    /// The query before the `X-Amz-*` parameters, e.g. `Action=GetCallerIdentity&Version=2011-06-15`.
    pub query: &'a str,
    /// One more header to sign besides `host`, if any (lower-case name).
    pub header: Option<(&'a str, &'a str)>,
    pub region: &'a str,
    pub service: &'a str,
    pub time: u64,
    pub expires: u32,
}

pub fn presign_get(p: &Presign<'_>, creds: &Credentials) -> Result<String, &'static str> {
    if !host_ok(p.host) || !scope_word_ok(p.region, 32) || !scope_word_ok(p.service, 64) {
        return Err("the presigned request's host or scope is malformed");
    }
    if let Some((hname, _)) = p.header
        && (hname == "host"
            || !hname
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    {
        return Err("a header name is not lower-case");
    }
    let amz_date = amz_datetime(p.time);
    let date = &amz_date[..8];
    let scope = format!("{date}/{}/{}/aws4_request", p.region, p.service);
    let signed_headers = match p.header {
        Some((hname, _)) => format!("host;{hname}"),
        None => "host".to_string(),
    };
    let mut query = p.query.to_string();
    let mut add = |k: &str, v: &str| {
        if !query.is_empty() {
            query.push('&');
        }
        query.push_str(&format!(
            "{}={}",
            uri_encode(k.as_bytes(), false),
            uri_encode(v.as_bytes(), false)
        ));
    };
    add("X-Amz-Algorithm", "AWS4-HMAC-SHA256");
    add("X-Amz-Credential", &format!("{}/{scope}", creds.access_key_id));
    add("X-Amz-Date", &amz_date);
    add("X-Amz-Expires", &p.expires.to_string());
    add("X-Amz-SignedHeaders", &signed_headers);
    if let Some(t) = &creds.session_token {
        add("X-Amz-Security-Token", t);
    }
    // The URL keeps this order (the AWS CLI's); the canonical request sorts.
    let canonical_query = canonical_query(&query)?;
    let extra = p
        .header
        .map(|(n, v)| format!("{n}:{}\n", trim_all(v)))
        .unwrap_or_default();
    let canonical_request = format!(
        "GET\n/\n{canonical_query}\nhost:{}\n{extra}\n{signed_headers}\n{}",
        p.host,
        sha256_hex(b"")
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_signing = signing_key(&creds.secret_access_key, date, p.region, p.service);
    let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    Ok(format!("https://{}/?{query}&X-Amz-Signature={signature}", p.host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = parse_url(
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/a.b-v1%3A0/invoke",
            PathMode::Strict,
        )
        .unwrap();
        assert_eq!(u.host, "bedrock-runtime.us-east-1.amazonaws.com");
        assert_eq!(u.path, "/model/a.b-v1%3A0/invoke");
        assert_eq!(u.query, "");
        let u = parse_url("https://h.amazonaws.com:443?a=b", PathMode::Strict).unwrap();
        assert_eq!((u.path.as_str(), u.query.as_str()), ("/", "a=b"));
        for bad in [
            "http://h.amazonaws.com/",
            "https://h.amazonaws.com:444/",
            "https://u@h.amazonaws.com/",
            "https://H.amazonaws.com/",
            "https://h.amazonaws.com/a#b",
            "https://h.amazonaws.com/a/../b",
            "https://h.amazonaws.com/a/./b",
            "https://h.amazonaws.com//a",
            "https://h.amazonaws.com/a b",
            "https://h.amazonaws.com/\u{1234}",
            "https://h.amazonaws.com/a%2",
            "https://h.amazonaws.com/?a=b+c",
            "https://h.amazonaws.com/?a=%zz",
            "https://127.0.0.1.amazonaws.com\\@evil/",
            "https://[::1]/",
            "https:///a",
            "https://-a.amazonaws.com/",
        ] {
            assert!(parse_url(bad, PathMode::Strict).is_err(), "{bad}");
        }
        assert!(
            parse_url(
                &format!("https://h.amazonaws.com/{}", "a".repeat(MAX_URL)),
                PathMode::Strict
            )
            .is_err()
        );
        // S3 keeps the path as sent.
        let u = parse_url("https://b.s3.amazonaws.com//a/./b/../c%20d", PathMode::Verbatim).unwrap();
        assert_eq!(u.path, "//a/./b/../c%20d");
        assert!(parse_url("https://b.s3.amazonaws.com/a b", PathMode::Verbatim).is_err());
    }

    #[test]
    fn query_canonical_order() {
        assert_eq!(canonical_query("b=2&a=1&a=0&c").unwrap(), "a=0&a=1&b=2&c=");
        assert_eq!(canonical_query("k=a%2Fb:c").unwrap(), "k=a%2Fb%3Ac");
    }
}
