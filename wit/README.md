# Vendored WIT

`0.3.0/credential-type.wit` is `lid:credential-type@0.3.0`, the interface between a credential
type and Lid's host (`typehost`). It belongs to the private `heylid/lid-credentials` repository
(its `wit/0.3.0/`), which owns it (heylid/lid-system-docs#117, contract §1); this copy must stay
identical. Don't edit it here: change it in lid-credentials and copy it again.

0.3.0 is 0.1.0 (epic #96) plus `apply`'s `headers`, `scope` and `payload`, `**.` host patterns,
the `operation` export and `sandbox` in the metadata. This crate is built against 0.3.0 only;
0.1.0 and 0.2.0 (epic #109) are not vendored.

Copied from: heylid/lid-credentials main, commit `c3f31a173ed9675d5de72d726b7fbdb8b36f05a5` (the commit
that last changed `wit/0.3.0/credential-type.wit`; the file is byte-identical to the earlier copy).

lid-credentials' CI compares the versions vendored here; `scripts/check-wit.sh [branch]` does
the same by hand (it needs `gh` with read access to lid-credentials).

`hooks/hooks.wit` is `lid:hooks-component@0.1.0`, the interface between a hooks component and
Lid's host (`typehost`), owned by `heylid/lid-extensions` (`wit/hooks/hooks.wit`, epic
heylid/lid-system-docs#230). It is vendored unchanged for the `aws` hooks component
(`hooks-components/aws`); don't edit it here — change it in lid-extensions and copy it again.
`scripts/check-wit.sh` compares only the numeric version directories (`0.3.0/`), so this copy
is checked by eye against lid-extensions when it changes.
