//! The harness's own boundary: the linker, the limits, the host's network checks. typehost's
//! tests are lid-credentials'; these keep the harness honest.

use std::{net::IpAddr, time::Instant};

use lid_aws_harness::{HttpReq, Needs, Raw, check_request, matches_pattern, non_public, shown_url_ok};

const NEEDS: Needs = Needs {
    instances: 1,
    tables: 0,
    memories: 1,
};

#[test]
fn a_component_importing_wasi_is_refused() {
    let wat = r#"(component (import "wasi:filesystem/types@0.2.0" (instance (export "stat" (func)))))"#;
    assert!(Raw::from_bytes(wat.as_bytes()).is_err());
    let err = lid_aws_harness::Harness::from_bytes(wat.as_bytes())
        .err()
        .expect("refused");
    assert!(format!("{err:#}").contains("imports"), "{err:#}");
}

const LIMITS: &str = r#"
(component
  (core module $m
    (memory 1)
    (func $spin (export "spin") (loop $l (br $l)))
    (func (export "grow") (drop (memory.grow (i32.const 1100))))
    (func $r (export "recurse") (call $r))
    (func (export "ok"))
  )
  (core instance $i (instantiate $m))
  (func (export "spin") (canon lift (core func $i "spin")))
  (func (export "grow") (canon lift (core func $i "grow")))
  (func (export "recurse") (canon lift (core func $i "recurse")))
  (func (export "ok") (canon lift (core func $i "ok")))
)
"#;

#[test]
fn an_infinite_loop_traps_at_the_deadline_and_the_next_call_works() {
    let raw = Raw::from_bytes(LIMITS.as_bytes()).unwrap();
    let t = Instant::now();
    let err = raw.call("spin", 50, NEEDS).unwrap_err();
    let took = t.elapsed();
    assert!(format!("{err:?}").contains("interrupt"), "{err:?}");
    assert!(took.as_millis() >= 45 && took.as_millis() < 1000, "{took:?}");
    raw.call("ok", 50, NEEDS).unwrap();
}

#[test]
fn memory_over_64_mib_traps() {
    let raw = Raw::from_bytes(LIMITS.as_bytes()).unwrap();
    // 1100 pages of 64 KiB on top of one: just over 64 MiB.
    assert!(raw.call("grow", 50, NEEDS).is_err());
}

#[test]
fn deep_recursion_traps() {
    let raw = Raw::from_bytes(LIMITS.as_bytes()).unwrap();
    let err = raw.call("recurse", 1000, NEEDS).unwrap_err();
    assert!(format!("{err:?}").contains("stack"), "{err:?}");
}

#[test]
fn instance_limits_bind() {
    // The limits are one above `needs`: (0, 0, 0) allows one instance and one memory, too few
    // for a component with two.
    let tight = Needs {
        instances: 0,
        tables: 0,
        memories: 0,
    };
    let two = r#"(component
      (core module $a (memory 1)) (core module $b (memory 1) (func (export "ok")))
      (core instance (instantiate $a)) (core instance $i (instantiate $b))
      (func (export "ok") (canon lift (core func $i "ok"))))"#;
    let raw2 = Raw::from_bytes(two.as_bytes()).unwrap();
    assert!(raw2.call("ok", 50, tight).is_err());
    assert!(
        raw2.call(
            "ok",
            50,
            Needs {
                instances: 2,
                tables: 0,
                memories: 2
            }
        )
        .is_ok()
    );
}

fn req(url: &str) -> HttpReq {
    HttpReq {
        method: "GET".into(),
        url: url.into(),
        headers: vec![],
        body: vec![],
    }
}

/// The `aws` type's patterns (amendment 3.1).
fn patterns() -> Vec<String> {
    aws::HOST_PATTERNS.iter().map(|p| p.to_string()).collect()
}

#[test]
fn the_network_checks() {
    let patterns = patterns();
    let public = |_: &str| IpAddr::from([52, 94, 236, 248]);
    for good in [
        "https://sts.us-east-1.amazonaws.com/",
        "https://sts.us-east-1.amazonaws.com:443/",
        "https://oidc.eu-west-1.amazonaws.com/token",
        "https://portal.sso.eu-west-1.amazonaws.com/federation/credentials",
        "https://STS.US-EAST-1.amazonaws.com/",
    ] {
        assert!(check_request(&req(good), &patterns, &public).is_ok(), "{good}");
    }
    for bad in [
        "http://169.254.169.254/",
        "https://169.254.169.254/",
        "https://evil.example/",
        "https://localhost.amazonaws.com.evil.example/",
        "https://amazonaws.com/",
        "https://evilamazonaws.com/",
        "http://sts.us-east-1.amazonaws.com/",
        "https://sts.us-east-1.amazonaws.com:8443/",
        "https://user:pw@sts.us-east-1.amazonaws.com/",
        "https://[::1]/",
        // Pattern misses: a trailing dot, an underscore, upper case, a bare suffix.
        "https://sts.us-east-1.amazonaws.com./",
        "https://sts.us_east.amazonaws.com/",
        "https://api.aws/",
        "https://evilapi.aws/",
    ] {
        assert!(check_request(&req(bad), &patterns, &public).is_err(), "{bad}");
    }
    let private = |_: &str| IpAddr::from([10, 0, 0, 1]);
    assert!(check_request(&req("https://sts.internal.amazonaws.com/"), &patterns, &private).is_err());
    let mut big = req("https://sts.us-east-1.amazonaws.com/");
    big.body = vec![0; 64 * 1024 + 1];
    assert!(check_request(&big, &patterns, &public).is_err());
    for h in [
        "Host",
        "Cookie",
        "Forwarded",
        "X-Forwarded-For",
        "X-Real-IP",
        "Proxy-Authorization",
        "X-Lid-Sandbox",
        "TE",
        "Upgrade",
        "Expect",
    ] {
        let mut r = req("https://sts.us-east-1.amazonaws.com/");
        r.headers.push((h.into(), "x".into()));
        assert!(check_request(&r, &patterns, &public).is_err(), "{h}");
    }
}

#[test]
fn patterns_and_shown_urls() {
    let p = patterns();
    assert!(matches_pattern("bedrock-runtime.us-east-1.amazonaws.com", &p));
    assert!(matches_pattern("device.sso.eu-west-1.amazonaws.com", &p));
    // `**.` is one or more labels (WIT 0.3.0): any AWS API host, the names customers control
    // under it included (what `apply` may sign is the type's own business, and the callers').
    for hit in [
        "my-bucket.s3.amazonaws.com",
        "a.b.c.s3.us-east-1.amazonaws.com",
        "ec2-1-2-3-4.compute-1.amazonaws.com",
        "abc123.execute-api.us-east-1.amazonaws.com",
        "sts.amazonaws.com",
        "aws-mcp.us-east-1.api.aws",
        "bedrock.us.east.amazonaws.com",
        "x.amazonaws.com",
    ] {
        assert!(matches_pattern(hit, &p), "{hit}");
    }
    for miss in [
        "amazonaws.com.evil.example",
        "evilamazonaws.com",
        ".amazonaws.com",
        "api.aws",
        "evilapi.aws",
        "bedrock..amazonaws.com",
        "Bedrock.us-east-1.amazonaws.com",
        "bedrock.us-east-1.amazonaws.com.",
        "bedrock.us_east.amazonaws.com",
        "1.2.3.4",
    ] {
        assert!(!matches_pattern(miss, &p), "{miss}");
    }
    assert!(shown_url_ok(
        "https://device.sso.eu-west-1.amazonaws.com/?user_code=AB",
        &p
    ));
    for bad in [
        "https://abc.execute-api.eu-west-1.evil.example/",
        "http://device.sso.eu-west-1.amazonaws.com/",
        "https://device.sso.eu-west-1.amazonaws.com:8443/",
    ] {
        assert!(!shown_url_ok(bad, &p), "{bad}");
    }
}

#[test]
fn addresses() {
    for ip in [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "0.0.0.0",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(non_public(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["52.94.236.248", "2600:1f18::1"] {
        assert!(!non_public(ip.parse().unwrap()), "{ip}");
    }
}
