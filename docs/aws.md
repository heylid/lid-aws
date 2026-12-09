# The `aws` credential type

What the type does at each call of `lid:credential-type@0.1.0` (`wit/`). The contract is
heylid/lid-system-docs#96 (§5 for this type, §1 for the threat model). Times are seconds since
the epoch, from the host's `now()`.

## Metadata

- Slug `aws`; host patterns (contract amendment 3.1; `*` is exactly one DNS label)
  `bedrock-runtime.*.amazonaws.com`, `bedrock.*.amazonaws.com`, `sts.*.amazonaws.com`,
  `oidc.*.amazonaws.com`, `portal.sso.*.amazonaws.com`, `device.sso.*.amazonaws.com`: the host
  lets the credential and the type's requests reach only these (not S3 buckets, API Gateway or
  `ec2-…` names, which customers control); headers `authorization`, `x-amz-date`,
  `x-amz-security-token`, `x-amz-content-sha256` (declared; the last is never set today);
  `*.awsapps.com` and `*.signin.aws`, which are there for one reason: the IAM Identity Center
  sign-in link (today `https://<sso_region>.signin.aws/platform/authorize?request_uri=...`; the
  SDK docs show `https://<alias>.awsapps.com/start/#/device?user_code=...`; amendment 5.3) must match a host
  pattern to be shown. The type never calls such a host (`net::send` refuses it before the
  host is asked), never signs for it (`apply` refuses every host that is not a Bedrock one) and
  never injects anything for it. The pattern does widen the host's match for `http-request` and
  for the forward to every awsapps.com alias (anyone can register one) and every `signin.aws` name; the type uses neither
  for it, and the forward carries no header for it because `apply` refuses;
  `body-hash: true`; delivery `proxy`; `on-response: false` (the host never calls it).
- Commands: `connect` (new credential) and `sign_in_again` (existing: runs `connect` again from
  the stored settings, for a credential in `needs_reauth`).
- Fields, each with a pattern the host checks and the same check in the type:

| Field | Kind | Mode | Rule |
|---|---|---|---|
| `mode` | select | all | `keys`, `role`, `sso` |
| `access_key_id` | string | keys, role | `^(AKIA\|ASIA)[A-Z0-9]{16}$`; the type refuses `ASIA…` (temporary keys need a session token, which no field takes) |
| `secret_access_key` | secret | keys, role | 40 of `[A-Za-z0-9/+]` |
| `partition` | select, optional (`aws`) | keys | `aws`, `aws-us-gov` |
| `role_arn` | string | role | `^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]{1,512}$` |
| `external_id` | string, optional | role | `[A-Za-z0-9_+=,.@:/-]{2,1224}` |
| `session_name` | string, optional (`lid`) | role | `[A-Za-z0-9_+=,.@-]{2,64}` |
| `start_url` | string | sso | `https://<name>.awsapps.com/start` (optional trailing `/`) |
| `sso_region` | string | sso | `^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$` |
| `account_id` | string | sso | 12 digits |
| `role_name` | string | sso | `[A-Za-z0-9_+=,.@-]{1,64}` |

  `shown-when` is `mode` with the modes in the table. Fields are not `required` in the metadata
  (only `mode` is): the type requires each mode's own. The patterns use explicit
  ASCII classes where the contract wrote `\w` and `\d` (Rust's are Unicode).
- The type refuses an unknown field, a field given twice, a field of another mode and a missing
  required one. An empty value counts as absent. Messages name the field and the rule, never the
  value.

## Stored credential

- `secrets`: `secret_access_key` (`keys`, `role`); none for `sso`.
- `fields`: the mode's settings, plus `account_id` from `GetCallerIdentity` for `keys` and
  `role` (for `sso` it is the setting).
- `state` (JSON, `v: 1`, at most 64 KiB): `session` (temporary keys and their expiry) for
  `role` and `sso`; `sso` (the OIDC client id and secret, the access token, its expiry, the
  refresh token) for `sso`. Tokens and the client secret are in `state` only.
- `expires-at`: the session's expiry (`role`, `sso`); none for `keys`.

## `connect`

No values: a `form` step with the fields. Otherwise the values are checked, then:

STS is `sts.us-east-1.amazonaws.com` (signing region `us-east-1`) for partition `aws`: a regional
endpoint, whose session tokens are valid in every region, opt-in ones included (the global
`sts.amazonaws.com`'s are not), and which is always active. For `aws-us-gov` it is
`sts.us-gov-west-1.amazonaws.com`. Other partitions are refused (`aws-cn` is not under
`.amazonaws.com`).

- **`keys`:** `GET https://<sts>/?Action=GetCallerIdentity&Version=2011-06-15` for the
  `partition` field's STS, signed (service `sts`). Stored with the account ID.
- **`role`:** `POST https://<sts>/` `AssumeRole` for the role ARN's partition (form body:
  `RoleArn`, `RoleSessionName`, `DurationSeconds=3600`, `ExternalId` if set), signed with the
  keys; then `GetCallerIdentity` signed with the session.
- **`sso`:** `POST https://oidc.<sso_region>.amazonaws.com/client/register` (a public client,
  scope `sso:account:access`), then `/device_authorization` with the start URL; returns a
  `device-code` step (the user code, the verification URL, the interval at least 5 s, the
  expiry at most 30 minutes). The verification URL must be `https://device.sso.<sso_region>.amazonaws.com`,
  then nothing, a path or a query (no port, user info or fragment): `verificationUriComplete`,
  else `verificationUri`, else the step is an error.
  The continuation (JSON, at most 16 KiB) holds the settings, the client and the device code;
  the host seals it.
- **Polling** (`connect` or `sign_in_again` with the continuation): the continuation must be the
  same command's, its settings must pass the checks, and it must not have expired. It is bound
  to the call: a `connect` poll has no credential; a `sign_in_again` poll's credential must have
  exactly the continuation's settings. `POST
  /token` (device-code grant): `authorization_pending` → `pending(false)`, `slow_down` →
  `pending(true)`, any other refusal → `error`. On a token: `GET
  https://portal.sso.<sso_region>.amazonaws.com/federation/credentials?account_id=…&role_name=…`
  (`x-amz-sso_bearer_token`), then `GetCallerIdentity` at `sts.<sso_region>.amazonaws.com`
  with the role's keys, which must name the account asked for. Stored.

## `refresh`

- `keys`, or a session with more than 10 minutes left: `unchanged`, no request.
- `role`: `AssumeRole` again → `new`.
- `sso`: with less than a minute left on the access token, the refresh-token grant first (no
  refresh token, or an expired client → `needs-reauth`); then the role's credentials → `new`.
- AWS refusing the credential (an STS 4xx other than those below; for IAM Identity Center
  `invalid_grant`, `expired_token`, `invalid_client`, `unauthorized_client`, `access_denied`,
  401, 403) → `needs-reauth` with the reason.
- Anything that may pass → `failed` with the reason, and a log line: the network, a redirect,
  5xx, throttling (`Throttling`, `ThrottlingException`, `RequestLimitExceeded`, 429), a clock
  off (`RequestExpired`, `RequestTimeTooSkewed`, `SignatureDoesNotMatch` saying the signature
  expired), `IDPCommunicationError`, an unreadable answer. The host keeps the stored credential
  and retries with backoff; `apply` refuses once the session has expired.
- A stored credential the type can't read → `needs-reauth`.

## `apply`

- The URL must be `https://`, port 443 or none, no user info or fragment, a lower-case host, a
  path with no dot segments, `//`, raw spaces or non-ASCII, a query without `+` or a malformed
  escape. The host must be `bedrock-runtime.<region>.amazonaws.com` or
  `bedrock.<region>.amazonaws.com` (service `bedrock`), else "this credential signs requests to
  Bedrock only".
- Only what Lid calls (contract amendment 2.2), else "this credential signs only Bedrock's model
  calls and model lists": on `bedrock-runtime`, `POST /model/<id>/invoke`,
  `invoke-with-response-stream`, `converse` or `converse-stream`, with no query and the model id
  one path segment (an inference-profile ARN's `/` is sent as `%2F`); on `bedrock`,
  `GET /foundation-models` or `GET /inference-profiles` (any query). Control-plane calls
  (logging configuration, provisioned throughput, guardrails, custom models…) are refused.
- The body hash must be 64 lower-case hex.
- Keys: `keys` signs with the stored keys; `role` and `sso` with the session, refused when there
  is none or it has expired.
- SigV4: signed headers `host`, `x-amz-date` and, with a session, `x-amz-security-token`; the
  path as sent, double-encoded (`%3A` is signed as `%253A`, as AWS expects of every service but
  S3); the query decoded and re-encoded, sorted. Returns `authorization`, `x-amz-date` and, with
  a session, `x-amz-security-token`.

## `on-response`

Not called (`on-response: false`); the export answers `allow`.

## Errors, logs and limits

- An answer from AWS is read only if it is at most 64 KiB (the host's own cap is 1 MiB),
  answered 200 and parses strictly (XML leaves for STS, JSON for IAM Identity Center; keys and
  tokens are checked for length and characters, a session must not be expired). A redirect is
  an error: the host never follows one, nor does the type.
- An error names the step and AWS's status and error code, and at most 200 characters of
  AWS's message, printable only, with every secret the type holds (the secret key, session
  token, client secret, device code, tokens; also base64 padded or not, standard or URL-safe,
  and URL-encoded with upper- or lower-case escapes) replaced by
  `[redacted]`. The host redacts again and caps at 500 characters.
- Log lines (status codes, refresh failures) are redacted the same way.
- Requests per call: at most 3 (the host allows 8).
