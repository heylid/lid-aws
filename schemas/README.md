# Vendored schemas

`extension.json` and `integration.json` are copies of `schemas/` in the private
`heylid/lid-profiles` repository, which owns them (epic 99 contract, section 1.4; `credential_types` since epic 96). They are
copied here because this public repository's CI cannot read a private one. Copy them from
the lid-profiles commit this repository's pinned commit is built against, and name that
commit here.

Copied from: heylid/lid-profiles at 75b7d79e01cb9f11bba050a9f909ec553f65a48f (main), except
`extension.json`, which is from 17265326901f83118e3b130cbf7bc499cae9cbe4 (branch `epic-139-onboarding`, epic
heylid/lid-system-docs#139: it adds the `setup` key and nothing else). Re-vendor both from `main`
once that branch has merged.
