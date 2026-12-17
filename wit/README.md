# Vendored WIT

`0.3.0/credential-type.wit` is `lid:credential-type@0.3.0`, the interface between a credential
type and Lid's host (`typehost`). It belongs to the private `heylid/lid-credentials` repository
(its `wit/0.3.0/`), which owns it (heylid/lid-system-docs#117, contract §1); this copy must stay
identical. Don't edit it here: change it in lid-credentials and copy it again.

0.3.0 is 0.1.0 (epic #96) plus `apply`'s `headers`, `scope` and `payload`, `**.` host patterns,
the `operation` export and `sandbox` in the metadata. This crate is built against 0.3.0 only;
0.1.0 and 0.2.0 (epic #109) are not vendored.

Copied from: heylid/lid-credentials, branch `epic-117-aws-gcp-sandboxes`, commit
`6f36b4ace17c9df5ef8c4c2b68b006253535a4fe`.

lid-credentials' CI compares the versions vendored here; `scripts/check-wit.sh [branch]` does
the same by hand (it needs `gh` with read access to lid-credentials).
