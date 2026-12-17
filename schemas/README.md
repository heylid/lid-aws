# Vendored schemas

`extension.json` and `integration.json` are copies of `schemas/` in the private
`heylid/lid-profiles` repository, which owns them (epic 99 contract, section 1.4; `credential_types` since epic 96). They are
copied here because this public repository's CI cannot read a private one. Copy them from
the lid-profiles commit this repository's pinned commit is built against, and name that
commit here.

Copied from: heylid/lid-profiles at 609d2dd060d6217804e6f21ab7aad103ac32807b (main; the commit that
last changed `schemas/`, epic 117). `integration.json` has the MCP `credential` field of epic 109
and the `mcp` entries' `meta` and `probe` of epic 117 (amendments AI23 and AI30).

The schema cannot express every limit: `scripts/validate.py` also checks that `meta` and `probe`
are on http servers, that `probe` needs a credential, and that a probe argument is at most 3 deep and 1 KiB.
