//! The harness's own boundary: the linker, the limits, the host's network checks. typehost's
//! tests are lid-credentials'; these keep the harness honest.

use std::{net::IpAddr, time::Instant};

use lid_aws_harness::{HttpReq, Needs, Raw, check_request, non_public, under_suffix};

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

#[test]
fn the_network_checks() {
    let suffixes = vec![".amazonaws.com".to_string()];
    let public = |_: &str| IpAddr::from([52, 94, 236, 248]);
    assert!(check_request(&req("https://sts.amazonaws.com/"), &suffixes, &public).is_ok());
    assert!(check_request(&req("https://sts.amazonaws.com:443/"), &suffixes, &public).is_ok());
    for bad in [
        "http://169.254.169.254/",
        "https://169.254.169.254/",
        "https://evil.example/",
        "https://localhost.amazonaws.com.evil.example/",
        "https://amazonaws.com/",
        "https://evilamazonaws.com/",
        "http://sts.amazonaws.com/",
        "https://sts.amazonaws.com:8443/",
        "https://user:pw@sts.amazonaws.com/",
        "https://[::1]/",
    ] {
        assert!(check_request(&req(bad), &suffixes, &public).is_err(), "{bad}");
    }
    let private = |_: &str| IpAddr::from([10, 0, 0, 1]);
    assert!(check_request(&req("https://internal.amazonaws.com/"), &suffixes, &private).is_err());
    let mut big = req("https://sts.amazonaws.com/");
    big.body = vec![0; 64 * 1024 + 1];
    assert!(check_request(&big, &suffixes, &public).is_err());
    let mut host = req("https://sts.amazonaws.com/");
    host.headers.push(("Host".into(), "evil.example".into()));
    assert!(check_request(&host, &suffixes, &public).is_err());
}

#[test]
fn addresses_and_suffixes() {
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
    let s = vec![".amazonaws.com".to_string()];
    assert!(under_suffix("bedrock-runtime.us-east-1.amazonaws.com", &s));
    assert!(
        !under_suffix("amazonaws.com.evil.example", &s)
            && !under_suffix("evilamazonaws.com", &s)
            && !under_suffix(".amazonaws.com", &s)
    );
}
