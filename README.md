# lid-aws

The AWS extension for [Lid](https://heylid.com). It is built into Lid, like
[`lid-github`](https://github.com/heylid/lid-github): Lid pins a commit of this repository for
the manifest, and a release of it for the compiled credential type.

## What it does

It holds the **`aws` credential type**: a WebAssembly component that signs requests to
**AWS** with AWS Signature Version 4: Amazon Bedrock for Lid itself, and any AWS API for the
agent's sandbox (through Lid's egress proxy, which re-signs the sandbox's requests). It also
mints the EKS token (operation `eks-token`). Lid runs it inside its credential service, in a
sandboxed wasm runtime with no access to anything but the one credential it is applying; the
credential never enters a sandbox. A credential is one of:

| Mode | You give | Lid signs with |
|---|---|---|
| `keys` | a long-term access key ID (`AKIA…`) and secret access key; the partition (`aws`, or `aws-us-gov`) | those keys |
| `role` | the keys and a role ARN (optional external ID and session name) | the role's temporary keys, from STS `AssumeRole`, renewed before they expire |
| `sso` | your IAM Identity Center start URL and region, an account ID and a role (permission set) | the role's temporary keys, after you sign in with a device code; renewed with the sign-in's refresh token |

Connecting checks the credential (`sts:GetCallerIdentity`) and shows its account ID. `apply`
signs a request on any host under `amazonaws.com` or `api.aws` with the headers, scope and payload
it is given (S3 canonicalized as S3); what may be sent is decided by the callers (lid-credentials'
forward, which keeps its own Bedrock-only check, and the egress proxy) and by the credential's IAM
permissions. The details (requests, renewal, errors, limits) are in [`docs/aws.md`](docs/aws.md).

The **`aws` integration** (`integrations/aws.yaml`) sets up a sandbox: `~/.aws/credentials` and
`~/.aws/config` with placeholder keys and the region (a parameter), a boot script that lets Docker
log in to ECR (`scripts/ecr-docker.sh`), instructions for the agent, and, if the attachment turns
it on, AWS's managed AWS MCP Server, a remote `http` server at `https://aws-mcp.us-east-1.api.aws/mcp`
that needs no sandbox: lid-credentials signs each request with the credential (service
`aws-mcp`, the region in `_meta.AWS_REGION`), and a test run makes one signed read-only call
(`aws___get_tasks` with a dummy task id, the `probe`: read-only, and unlike `tools/list` or
`aws___list_regions` it needs a valid signature). It runs commands inside AWS with the credential's
permissions, so **IAM is the boundary**: the instructions carry the deny policy
(`aws:CalledViaAWSMCP`) to apply, and the switch is off by default. The real credential never
enters the sandbox.

What the IAM identity needs: whatever the agent is to do; for Lid's own Bedrock use,
`bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream` (Converse and ConverseStream
use the same two), `bedrock:ListFoundationModels` and `bedrock:ListInferenceProfiles`; for
`role`, the keys' identity needs `sts:AssumeRole` on the role.

## The setup guide

`setup.md` is the extension's setup guide, named by `setup: setup.md` in `lid-extension.yaml`. Lid
serves it to the person connecting AWS and to Lid's setup agent, which reads it before telling
the user what to create. It covers where to create the credential, the exact permissions and
why, what to enter for each setting, and a Failures table that maps an error to its fix. It chooses between access keys, an assumed role and IAM Identity Center, and keeps the
permissions for models (Bedrock) apart from those for the sandbox (the `aws` integration).
It is Markdown, at most 16 KiB, with no templates (`{{ ... }}`), and it must keep a `## Failures`
section. Every step is checked against the provider's current documentation, which the guide
links; the provider's wording may change, so update the guide when it does.
`scripts/test-setup-guide.sh` tests these checks, and the validator runs them.

## How it is laid out

```
lid-extension.yaml          the extension: name, title, its setup guide, its credential type, integration and hooks
setup.md                    the setup guide (served to people and to Lid's setup agent)
integrations/aws.yaml       the `aws` integration (files/, scripts/ecr-docker.sh): what a sandbox gets
credential-types/aws/       the `aws` type: a Rust crate compiled to a component
hooks/aws.yaml              the `aws.cloudwatch_alarm` hook type (signature, registration, schema; guide: docs/hooks.md)
hooks-components/aws/       the `aws` hooks component: EventBridge provisioning per region (epic #230)
wit/0.3.0/                  lid:credential-type@0.3.0, vendored from lid-credentials (see wit/README.md)
wit/hooks/                  lid:hooks-component@0.1.0, vendored from lid-extensions (see wit/README.md)
schemas/                    lid-profiles' manifest schemas, vendored (scripts/validate.py)
harness/                    tests only: runs a component the way Lid's typehost does
tools/componentize/         wraps the compiled module into a component (no WASI)
scripts/                    build.sh, repro.sh, test.sh, check-wit.sh, validate.py, lint-scripts.sh
```

## Development

Rust is pinned by `rust-toolchain.toml` (with the `wasm32-unknown-unknown` target).

```sh
scripts/build.sh              # dist/aws.wasm, dist/aws-hooks.wasm and dist/SHA256SUMS
scripts/test.sh               # build, then every test (the harness runs both components)
scripts/repro.sh              # two builds from scratch at different paths; fails if they differ
scripts/check-wit.sh [branch] # wit/ against lid-credentials' (needs gh with access to it)
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --target wasm32-unknown-unknown -p lid-aws-type -p lid-aws-hooks --locked -- -D warnings
```

`CARGO_CMD` makes the scripts run another cargo (e.g. a wrapper that limits jobs).

**Why not `wasm32-wasip2`.** Rust's standard library for `wasm32-wasip2` makes the component
import `wasi:cli`, `wasi:io` and `wasi:clocks`, and Lid's host links nothing but its own `host`
interface, so it would refuse the component. The type is built for `wasm32-unknown-unknown` and
wrapped into a component by `tools/componentize` (`wit-component`, no WASI adapter); its only
imports are `lid:credential-type/host` and `/types`.

**Tests.** Unit tests (`cargo test -p lid-aws-type`) cover the signer (and AWS's published
SigV4 test vectors, in `credential-types/aws/tests/sigv4-vectors/`), the field checks, parsing
and redaction. The harness tests (`harness/tests/`) run the built component in wasmtime with
typehost's linker and limits: the signatures are compared with `aws-sigv4`'s (the AWS SDK's
signer) for Bedrock, S3 and other services' requests, the EKS token is compared with the AWS CLI's
own output, and and STS and IAM Identity Center are fakes, including
hostile answers (huge, malformed, redirects, errors echoing a secret). The hooks component's
unit tests (`cargo test -p lid-aws-hooks`) run its EventBridge/EC2 logic against a scripted
fake host — request order and bodies (including the `{{lid:generated-secret}}` marker, never
a value), rollback, 404-tolerant uninstall, SSO vs enabled-region listing, and error-category
mapping — and `harness/tests/hooks.rs` checks the built component imports only
`lid:hooks-component/host@0.1.0`. The `aws.cloudwatch_alarm` hook, its IAM guide and the
component contract are in `docs/hooks.md` (declared from `hooks/aws.yaml`).

**CI** (`.github/workflows/ci.yml`, GitHub-hosted runners: this repository is public): fmt,
clippy, the build, the tests, the reproducibility check, and the integration's manifests (schema)
and script (shellcheck). `wit/` is compared with
lid-credentials' from lid-credentials' CI, which can read this public repository;
`scripts/check-wit.sh` is the same check, run by hand.

## Releases

Two kinds of tag, both matching the version `X.Y.Z` in `credential-types/*/Cargo.toml`:

| Tag | Tagged commit | Published as | Pinned by |
|---|---|---|---|
| `vX.Y.Z` | on `main` | a release | lid-credentials' `main` (only final releases) |
| `vX.Y.Z-rc.N` | on an `epic-*` branch | a pre-release | an epic's preview, before the epic merges |

`.github/workflows/release.yml` checks the tag against its branch and the version, builds twice
from scratch and compares, and runs the tests on the result, in a read-only job (no token on
disk); a second job, which runs no build, checks `SHA256SUMS` and publishes `aws-<version>.wasm`
and `SHA256SUMS` (`<version>` is the tag without the `v`, `-rc.N` included).

Lid's credential service pins a release's URL and sha256 (`credential-types.toml` in
lid-credentials); a new release reaches Lid only through a reviewed bump there. **Take the
sha256 for a pin from a local `scripts/repro.sh <version>` run on the tagged commit**, not from
the release notes or the release's `SHA256SUMS`: the build is reproducible, so a local build is
the independent check that the published file is what the source builds.

A change to a field's name, a mode or what is stored is a change to every stored AWS credential
in Lid: it must read what earlier versions stored.

## License

MIT, see [`LICENSE`](LICENSE). The SigV4 test vectors are Apache-2.0 (see their README).
