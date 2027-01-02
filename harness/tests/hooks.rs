//! Boundary for the `aws` hooks component (`dist/aws-hooks.wasm`, epic #230,
//! IN8): it must import only the hooks host interface — no WASI, no
//! credential-type host — and export `invoke`/`metadata`. Its behaviour
//! against mocked AWS APIs is covered by the crate's unit tests
//! (`hooks-components/aws`); this test crosses the real component boundary
//! the way lid-extensions' hooks engine loads it. Skipped when
//! `LID_AWS_HOOKS_WASM` is unset (scripts/test.sh and CI set it after
//! building).

use std::path::PathBuf;

fn hooks_component() -> Option<PathBuf> {
    std::env::var_os("LID_AWS_HOOKS_WASM").map(PathBuf::from)
}

#[test]
fn the_hooks_component_imports_only_the_hooks_host() {
    let Some(path) = hooks_component() else {
        return;
    };
    let engine = lid_aws_harness::engine().unwrap();
    let c = wasmtime::component::Component::from_file(&engine, &path).unwrap();
    let imports: Vec<String> = c
        .component_type()
        .imports(&engine)
        .map(|(n, _)| n.to_string())
        .collect();
    assert_eq!(imports, ["lid:hooks-component/host@0.1.0"]);
    let exports: Vec<String> = c
        .component_type()
        .exports(&engine)
        .map(|(n, _)| n.to_string())
        .collect();
    assert!(
        exports.iter().any(|e| e.contains("invoke")),
        "exports invoke: {exports:?}"
    );
    assert!(
        exports.iter().any(|e| e.contains("metadata")),
        "exports metadata: {exports:?}"
    );
}
