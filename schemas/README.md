# Vendored schemas

`extension.json` and `integration.json` are copies of `schemas/` in the private
`heylid/lid-profiles` repository, which owns them (epic 99 contract, section 1.4; `credential_types` since epic 96). They are
copied here because this public repository's CI cannot read a private one. Copy them from
the lid-profiles commit this repository's pinned commit is built against, and name that
commit here.

Copied from: heylid/lid-profiles at cb1c81a7fc14b0454b08fc9f031341e16a76782b (branch
`epic-117-aws-gcp-sandboxes`; `integration.json` gains the MCP `credential` field of epic 109), except
`extension.json`, which is from 17265326901f83118e3b130cbf7bc499cae9cbe4 (branch `epic-139-onboarding`, epic
heylid/lid-system-docs#139: it adds the `setup` key and nothing else). Re-vendor both from `main`
once that branch has merged.

**Gap:** the `mcp` entries' `meta` and `probe` (epic 117, amendment AI23 and AI30) are not in
the schema yet: they come from lid-profiles (heylid/lid-profiles#23). Until they are,
`scripts/validate.py` checks their shape by hand, as the contract gives it, and takes them out
before the schema runs. Remove that when the schemas are copied again.
