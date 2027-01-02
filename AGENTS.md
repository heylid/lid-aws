# lid-aws: agent instructions

The AWS extension for Lid: the `aws` credential type, a wasm component run by lid-credentials'
`typehost`. Public, MIT. Built-in: Lid pins this repository's commit (lid-profiles, for
`lid-extension.yaml`) and a release's `aws-<version>.wasm` by sha256 (lid-credentials). How work
moves across Lid is in `heylid/lid-system-docs` `CONTRIBUTING.md`; this repository came from epic
heylid/lid-system-docs#96, whose contract (§1 threat model, §2 WIT, §4 extensions, §5 `aws`)
binds it.

## Layout

- `lid-extension.yaml`: the manifest (`credential_types`; the format is lid-system-docs
  `docs/extensions.md`).
- `credential-types/aws/src/`: `lib.rs` (metadata, commands, refresh, apply, `operation` (`eks-token`), the
  component's exports), `fields.rs` (fields, patterns and the same checks by hand), `sigv4.rs` (the signer
  and URL parsing), `sts.rs`, `sso.rs` (IAM Identity Center), `state.rs` (the opaque state),
  `redact.rs`, `xml.rs`, `net.rs` (the `Host` trait the logic is written against), `util.rs`.
  `tests/`: AWS's SigV4 vectors.
- `hooks-components/aws/src/lib.rs`: the hooks component (`lid:hooks-component@0.1.0`, slug `aws`):
  EventBridge provisioning for `aws.cloudwatch_alarm` per target region (register/unregister/
  status/list_targets), written against its own `HooksHost` trait with mocked-host unit tests.
  It imports only `lid:hooks-component/host`; its secrets never appear (the slot credential is
  applied host-side, the `{{lid:generated-secret}}` marker is substituted host-side).
- `hooks/aws.yaml`: the hooks file (`hooks:` in `lid-extension.yaml`): `header-secret` signature
  (`X-Lid-Secret`), component registration bound to the `aws` slot with `component_list` targets
  persisted in the instance's `regions` parameter, and the `aws.cloudwatch_alarm` subset schema.
  Guide and component contract: `docs/hooks.md`.
- `setup.md`: the setup guide (`setup:` in `lid-extension.yaml`; at most 16 KiB, no templates, a
  `## Failures` section). Keep it true to the type's modes and fields and to what the sandbox
  refuses; `scripts/validate.py` checks its shape and `scripts/test-setup-guide.sh` tests that.
- `wit/0.3.0/`: vendored from lid-credentials; never edit here (see `wit/README.md`).
  `wit/hooks/hooks.wit`: `lid:hooks-component@0.1.0`, vendored from lid-extensions; never edit here.
- `integrations/aws.yaml`, `files/`, `scripts/ecr-docker.sh`: the `aws` integration (format in
  lid-system-docs `docs/extensions.md`; `scripts/validate.py` checks it against `schemas/`).
- `harness/`: wasmtime with typehost's linker and limits, a fake network (`src/lib.rs`), and the
  tests that cross the boundary (`tests/aws.rs`, `tests/boundary.rs`). Keep its limits equal to
  typehost's (contract §1.1–§1.3, §1.5, §2) when either changes.
- `tools/componentize/`: core module to component, no WASI.
- `scripts/`: `build.sh`, `repro.sh`, `test.sh`, `check-wit.sh`. `docs/aws.md`: the type's
  behavior.

## Commands

```sh
scripts/test.sh                                       # build the component, run every test
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --target wasm32-unknown-unknown -p lid-aws-type -p lid-aws-hooks --locked -- -D warnings
scripts/repro.sh                                      # two builds compared
scripts/check-wit.sh <branch>                         # wit/0.3.0 vs lid-credentials'
```

On the shared laptop, run cargo through `lid-cargo` (`CARGO_CMD=lid-cargo scripts/test.sh`).

## Rules

- **Never print a secret yourself**, not even to check its format: a key, a token, a `.env`
  or credentials file. Load it into an environment variable and check it by its length or by
  a request's status. (Guardrail 7 in
  [CONTRIBUTING](https://github.com/heylid/lid-system-docs/blob/main/CONTRIBUTING.md#guardrails).)
- **Clean up after your tests**: stop every process and remove every container your run
  started, and check (`ps`, `docker ps`) before you report done. A container that was already
  running belongs to other work: never reuse or stop it. (Guardrail 8.)
- **Security is the bar** (the epic's §1). The type assumes hostile input: check every field
  again (`fields.rs`; the hand-written checks must agree with the patterns: a harness test
  checks), cap and strictly parse every answer, never echo an upstream body, never put a secret,
  token, device code or state in an error or a log (`redact.rs`), refuse rather than guess (a
  URL the signer can't sign exactly is refused, not normalized).
- **Imports:** the component may import only `lid:credential-type/host` (and `/types`). No
  WASI: don't switch the build to `wasm32-wasip2`, and don't add a dependency that needs an OS
  (randomness, clocks, files); a harness test checks the imports.
- **What `apply` signs:** any request on `**.amazonaws.com` and `**.api.aws` (epic #117 §4.1); what
  may be sent is decided by lid-credentials (the forward's Bedrock check, the proxy's refusals).
  It never signs for `*.awsapps.com` or `*.signin.aws`. Outside S3 a path it would have to
  normalize is refused. The only value that leaves Lid is `eks-token`'s, at most 14 minutes.
- **Signing:** compared with `aws-sigv4` in the harness tests; a change to what is signed needs
  a case there.
- **Stored data is a contract:** field names, modes, `state`'s JSON (`v: 1`) and the
  continuation are read by later versions. Changing them needs a version and a reader for the
  old form.
- **wit/** changes come from lid-credentials only (its CI compares the copies). **Releases:**
  the build and tests run read-only; only the publish job holds a write token, and runs no
  cargo. `vX.Y.Z` tags only on `main` (lid-credentials' `main` pins only these);
  `vX.Y.Z-rc.N` tags only on an `epic-*` branch, published as pre-releases for an epic's
  preview. The crates' version is bumped in the same PR. A pin's sha256 comes from a local
  `scripts/repro.sh <version>` on the tagged commit, never from the release notes. Never rewrite
  a published tag (Lid pins its sha256). Agents don't push tags unless asked.
- CI runs on GitHub-hosted runners (public repository): never runs-on or self-hosted labels.
