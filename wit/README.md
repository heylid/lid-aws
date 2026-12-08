# Vendored WIT

`credential-type.wit` is `lid:credential-type@0.1.0`, the interface between a credential type and
Lid's host (`typehost`). It belongs to the private `heylid/lid-credentials` repository (its
`wit/`), which owns it (heylid/lid-system-docs#96, contract §2); this copy must stay identical.
Don't edit it here: change it in lid-credentials and copy it again.

Copied from: heylid/lid-credentials at 9bc8dc8 (branch `epic-96-wasm-credential-types`), plus
the text of contract amendment 5.2 (`error-kind`, `step-error`) as the planner gave it, until
lid-credentials has it on the branch.

lid-credentials' CI compares the copies; `scripts/check-wit.sh [branch]` does the same by hand
(it needs `gh` with read access to lid-credentials).
