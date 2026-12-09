//! AWS's published SigV4 test suite (the cases that apply; see sigv4-vectors/README.md).

use std::{fs, path::Path};

use aws::sigv4::{Credentials, Request, parse_url, sign};
use aws::util::{parse_rfc3339_utc, sha256_hex};

struct Case {
    method: String,
    url: String,
    time: u64,
    region: String,
    service: String,
    creds: Credentials,
    canonical: String,
    signature: Option<String>,
}

fn json_str(json: &str, key: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap();
    let mut cur = &v;
    for k in key.split('.') {
        cur = cur.get(k)?;
    }
    cur.as_str().map(str::to_string)
}

fn load(dir: &Path) -> Case {
    let read = |f: &str| fs::read_to_string(dir.join(f)).ok();
    let request = read("request.txt").unwrap();
    let mut lines = request.lines();
    let start: Vec<&str> = lines.next().unwrap().split(' ').collect();
    let (method, path) = (start[0], start[1]);
    let mut host = String::new();
    let mut amz_date = None;
    for l in lines.take_while(|l| !l.is_empty()) {
        let (k, v) = l.split_once(':').unwrap();
        match k.to_ascii_lowercase().as_str() {
            "host" => host = v.trim().to_string(),
            "x-amz-date" => amz_date = Some(v.trim().to_string()),
            other => panic!("{}: header {other} is not one the type signs", dir.display()),
        }
    }
    let canonical = read("header-canonical-request.txt").unwrap();
    let signed = read("header-signed-request.txt").unwrap_or_default();
    let auth = signed
        .lines()
        .find_map(|l| l.strip_prefix("Authorization:"))
        .map(|a| a.trim().to_string());
    let scope: Vec<String> = auth
        .as_deref()
        .and_then(|a| a.split("Credential=").nth(1))
        .map(|c| c.split(',').next().unwrap().split('/').map(str::to_string).collect())
        .unwrap_or_default();
    let (creds, time, region, service) = match read("context.json") {
        Some(ctx) => (
            Credentials {
                access_key_id: json_str(&ctx, "credentials.access_key_id").unwrap(),
                secret_access_key: json_str(&ctx, "credentials.secret_access_key").unwrap(),
                session_token: if ctx.contains("\"omit_session_token\": true") {
                    None
                } else {
                    json_str(&ctx, "credentials.token")
                },
            },
            parse_rfc3339_utc(&json_str(&ctx, "timestamp").unwrap()).unwrap(),
            json_str(&ctx, "region").unwrap(),
            json_str(&ctx, "service").unwrap(),
        ),
        None => {
            // The two older cases: the date in the request, the scope in the signed request. The
            // key is `aws-sigv4`'s test key for the one whose access key is `ANOTREAL`.
            let d = amz_date.clone().unwrap();
            let iso = format!(
                "{}-{}-{}T{}:{}:{}Z",
                &d[0..4],
                &d[4..6],
                &d[6..8],
                &d[9..11],
                &d[11..13],
                &d[13..15]
            );
            let secret = if scope[0] == "ANOTREAL" {
                "notrealrnrELgWzOk3IfjzDKtFBhDby"
            } else {
                "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
            };
            (
                Credentials {
                    access_key_id: scope[0].clone(),
                    secret_access_key: secret.into(),
                    session_token: None,
                },
                parse_rfc3339_utc(&iso).unwrap(),
                scope[2].clone(),
                scope[3].clone(),
            )
        }
    };
    let signature = read("header-signature.txt").map(|s| s.trim().to_string()).or_else(|| {
        auth.as_deref()
            .and_then(|a| a.split("Signature=").nth(1))
            .map(|s| s.trim().to_string())
    });
    Case {
        method: method.into(),
        url: format!("https://{host}{path}"),
        time,
        region,
        service,
        creds,
        canonical,
        signature,
    }
}

#[test]
fn published_vectors() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sigv4-vectors");
    let mut n = 0;
    let mut dirs: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let c = load(&dir);
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        // `get-vanilla-utf8-query` sends the key raw; the type takes URLs already encoded.
        let url = c.url.replace('\u{1234}', "%E1%88%B4");
        let url = parse_url(&url).unwrap_or_else(|e| panic!("{name}: {e}"));
        let signed = sign(
            &Request {
                method: &c.method,
                url: &url,
                payload_sha256: &sha256_hex(b""),
                region: &c.region,
                service: &c.service,
                time: c.time,
                extra_headers: &[],
            },
            &c.creds,
        )
        .unwrap();
        let mut expected = c.canonical.trim_end().to_string();
        if name == "double-encode-path" {
            // This case's canonical request file carries another date than its request (aws-sigv4
            // checks the two with different times); the signature below is the date-exact check.
            expected = expected.replace("x-amz-date:20210511T154045Z", "x-amz-date:20150830T123600Z");
        }
        assert_eq!(signed.canonical_request, expected, "{name}: canonical request");
        if let Some(sig) = &c.signature {
            // double-url-encode's signed request was made with another key: its canonical request
            // is the vector.
            if name != "double-url-encode" {
                assert!(
                    signed.authorization.ends_with(&format!("Signature={sig}")),
                    "{name}: {}",
                    signed.authorization
                );
            }
        }
        n += 1;
    }
    assert_eq!(n, 15);
}
