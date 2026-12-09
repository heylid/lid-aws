//! AWS Signature Version 4, in headers. Signs `host`, `x-amz-date`, `x-amz-security-token`
//! (with a session) and any extra headers given; the path is signed as sent, double-encoded (every
//! service but S3); the query is decoded and re-encoded the canonical way. A URL this module can't
//! sign without guessing (dot segments, `//`, raw non-ASCII, `+` or a malformed `%` in the query,
//! a port other than 443, user info, a fragment) is refused.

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

pub fn parse_url(url: &str) -> Result<Url, &'static str> {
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
    if path.contains("//") || path.split('/').any(|s| s == "." || s == "..") {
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

fn canonical_query(query: &str) -> Result<String, &'static str> {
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

fn trim_all(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub struct Request<'a> {
    pub method: &'a str,
    pub url: &'a Url,
    /// Lower-case hex SHA-256 of the body.
    pub payload_sha256: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    /// Seconds since the epoch.
    pub time: u64,
    /// Other headers to sign: lower-case names.
    pub extra_headers: &'a [(&'a str, &'a str)],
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
    if req.payload_sha256.len() != 64
        || !req
            .payload_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("the body hash is not lower-case hex SHA-256");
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
    for (n, v) in req.extra_headers {
        if !n
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("a header name is not lower-case");
        }
        if headers.iter().any(|(h, _)| h == n) {
            return Err("a header is given twice");
        }
        headers.push((n.to_string(), trim_all(v)));
    }
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let signed_headers = headers.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        uri_encode(req.url.path.as_bytes(), true),
        canonical_query(&req.url.query)?,
        canonical_headers,
        signed_headers,
        req.payload_sha256
    );
    let scope = format!("{date}/{}/{}/aws4_request", req.region, req.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac_sha256(format!("AWS4{}", creds.secret_access_key).as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, req.region.as_bytes());
    let k_service = hmac_sha256(&k_region, req.service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = parse_url("https://bedrock-runtime.us-east-1.amazonaws.com/model/a.b-v1%3A0/invoke").unwrap();
        assert_eq!(u.host, "bedrock-runtime.us-east-1.amazonaws.com");
        assert_eq!(u.path, "/model/a.b-v1%3A0/invoke");
        assert_eq!(u.query, "");
        let u = parse_url("https://h.amazonaws.com:443?a=b").unwrap();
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
            assert!(parse_url(bad).is_err(), "{bad}");
        }
        assert!(parse_url(&format!("https://h.amazonaws.com/{}", "a".repeat(MAX_URL))).is_err());
    }

    #[test]
    fn query_canonical_order() {
        assert_eq!(canonical_query("b=2&a=1&a=0&c").unwrap(), "a=0&a=1&b=2&c=");
        assert_eq!(canonical_query("k=a%2Fb:c").unwrap(), "k=a%2Fb%3Ac");
    }
}
