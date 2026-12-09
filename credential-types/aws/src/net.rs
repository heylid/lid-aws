//! What the type needs from the host, as a trait (the component uses the WIT imports; unit tests
//! use a fake), and the checks on every answer.

use crate::redact::Redactor;

pub struct HttpReq {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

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

pub trait Host {
    fn http(&mut self, req: HttpReq) -> Result<HttpResp, String>;
    fn now(&self) -> u64;
    fn log(&mut self, line: &str);
}

/// Why a call to AWS failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Fail {
    /// AWS refused the credential (or the sign-in): during `refresh`, the credential needs signing
    /// in again.
    Auth(String),
    /// The type refuses what the user gave (a role of another account, an unsupported partition):
    /// the user's to fix, like `Auth`, but nothing AWS said.
    Refused(String),
    /// Anything else: the network, throttling, AWS's errors, an answer the type can't read.
    Other(String),
}

impl Fail {
    pub fn message(self) -> String {
        match self {
            Fail::Auth(m) | Fail::Refused(m) | Fail::Other(m) => m,
        }
    }
}

/// The largest answer the type reads (the host's cap is 1 MiB; STS and IAM Identity Center
/// answer in a few KiB).
pub const MAX_RESPONSE: usize = 64 * 1024;

/// Sends a request; a host error, a redirect (never followed) or an oversized answer is `Other`.
pub fn send<H: Host>(h: &mut H, red: &Redactor, what: &str, req: HttpReq) -> Result<HttpResp, Fail> {
    // `*.awsapps.com` and `*.signin.aws` are host patterns only so the sign-in link may be shown (amendment 5.3):
    // the type never calls such a host, whatever the host would allow.
    if is_awsapps(&req.url) {
        return Err(Fail::Other(format!(
            "{what}: the request is refused (not an AWS API host)"
        )));
    }
    match h.http(req) {
        Err(reason) => Err(Fail::Other(format!(
            "{what}: the request failed ({})",
            red.clean(&reason, 100)
        ))),
        Ok(r) if (300..400).contains(&r.status) => Err(Fail::Other(format!(
            "{what}: AWS answered with a redirect ({}), which Lid does not follow",
            r.status
        ))),
        Ok(r) if r.body.len() > MAX_RESPONSE => Err(Fail::Other(format!("{what}: the answer is too large"))),
        Ok(r) => {
            h.log(&red.clean(&format!("{what}: status {}", r.status), 200));
            Ok(r)
        }
    }
}

/// Whether a URL's host is on `awsapps.com` or `signin.aws`, the sign-in link's hosts (or unparsable as `https://<host>/...`).
pub fn is_awsapps(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return true;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    let host = host
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    ["awsapps.com", "signin.aws"]
        .iter()
        .any(|d| host == *d || host.strip_suffix(d).is_some_and(|h| h.ends_with('.')))
}

/// Retrying may help: throttled or a server error.
pub fn transient(status: u16) -> bool {
    status == 429 || status >= 500
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(Vec<String>);
    impl Host for Fake {
        fn http(&mut self, req: HttpReq) -> Result<HttpResp, String> {
            self.0.push(req.url);
            Err("fake".into())
        }
        fn now(&self) -> u64 {
            0
        }
        fn log(&mut self, _: &str) {}
    }

    fn req(url: &str) -> HttpReq {
        HttpReq {
            method: "GET".into(),
            url: url.into(),
            headers: vec![],
            body: vec![],
        }
    }

    #[test]
    fn the_type_never_calls_a_sign_in_link_host() {
        let red = Redactor::default();
        for url in [
            "https://d-1234567890.awsapps.com/start/",
            "https://D-1234567890.AWSAPPS.COM/start/",
            "https://d-1234567890.awsapps.com./start/",
            "https://d-1234567890.awsapps.com:443/x",
            "https://user@d-1234567890.awsapps.com/x",
            "https://awsapps.com/",
            "https://us-east-1.signin.aws/platform/authorize?request_uri=x",
            "https://US-EAST-1.SIGNIN.AWS./x",
            "https://signin.aws/",
            "http://x.example/",
        ] {
            let mut h = Fake(vec![]);
            let r = send(&mut h, &red, "X", req(url));
            assert!(matches!(r, Err(Fail::Other(_))), "{url}");
            assert!(h.0.is_empty(), "{url}: the host was called");
        }
        let mut h = Fake(vec![]);
        let _ = send(&mut h, &red, "X", req("https://oidc.eu-west-1.amazonaws.com/token"));
        assert_eq!(h.0.len(), 1);
    }
}
