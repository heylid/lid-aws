# The `aws` credential type

What the type does at each call of `lid:credential-type@0.3.0` (`wit/0.3.0/`). The contracts are
heylid/lid-system-docs#96 (§5 for this type, §1 for the threat model) and #117 (§1 and §4.1:
signing for sandboxes, `operation`). Times are seconds since
the epoch, from the host's `now()`.

## Metadata

- Slug `aws`; `sandbox: aws` (the type can be bound in a sandbox, through the egress proxy's AWS
  adapter); host patterns `**.amazonaws.com` and `**.api.aws` (`**.` is one or more labels:
  every AWS API host; the type's `http-request` may reach them, though it calls only STS, OIDC
  and the IAM Identity Center portal), and `*.awsapps.com` and `*.signin.aws`, which are there
  for one reason: the IAM Identity Center sign-in link (today
  `https://<sso_region>.signin.aws/platform/authorize?request_uri=...`; the SDK docs show
  `https://<alias>.awsapps.com/start/#/device?user_code=...`; amendment 5.3) must match a host
  pattern to be shown. The type never calls such a host (`net::send` refuses it before the host
  is asked), never signs for it (`apply` refuses every host that is not under `amazonaws.com` or
  `api.aws`) and never injects anything for it; headers `authorization`, `x-amz-date`,
  `x-amz-security-token`, `x-amz-content-sha256` (declared; the last is never set);
  `body-hash: true`; delivery `proxy`; `on-response: false` (the host never calls it).
- Operations: `eks-token` (`sandbox: true`), below.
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
  scope `sso:account:access`), then `/device_authorization` at that region's endpoint with
  the start URL (AWS refuses the start URL + region pair when they do not belong together);
  returns a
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
  401, 403; for the refresh-token grant, any 4xx but the transient ones — 429, 408, `slow_down`,
  and `ThrottlingException`, `SlowDownException`, `TooManyRequestsException`,
  `RequestTimeoutException` (and `Throttling`, `RequestLimitExceeded`, `RequestTimeout`,
  `SlowDown`) as the error type — whatever its code or body, e.g.
  `400 invalid_request` once the sign-in has ended: it sends only what was stored, so retrying
  can't help) → `needs-reauth` with the reason, and a `refresh needs sign-in: …` log line with
  it (the host keeps no reason of its own).
- Anything that may pass → `failed` with the reason, and a log line: the network, a redirect,
  5xx, throttling (`Throttling`, `ThrottlingException`, `RequestLimitExceeded`, 429), a clock
  off (`RequestExpired`, `RequestTimeTooSkewed`, `SignatureDoesNotMatch` saying the signature
  expired), `IDPCommunicationError`, an unreadable answer. The host keeps the stored credential
  and retries with backoff; `apply` refuses once the session has expired.
- A stored credential the type can't read → `needs-reauth`.

## `apply`

Signs a request on any host under `amazonaws.com` or `api.aws`, for Lid (Bedrock, through the
forward) and for the sandbox (any service, through the egress proxy). Nothing is checked about
what the request does: Lid's forward and the proxy decide what may be signed (the proxy refuses
`AssumeRole` and the like); the IAM permissions of the credential decide the rest.

- The request: `method`, `url`, `headers` (lower-case names and the outgoing values: what the
  client signs; at most 64, 16 KiB), `scope` (the client's own region and service) and
  `payload` (`sha256(64 lower-case hex)`, or the literal `UNSIGNED-PAYLOAD` or
  `STREAMING-UNSIGNED-PAYLOAD-TRAILER`; any other literal, such as the chunk-signed
  `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, is refused).
- Without a `scope` only Bedrock's can be derived from the host (`bedrock-runtime.<region>…` and
  `bedrock.<region>…`, service `bedrock`), as Lid's own calls come; any other host without one
  is refused ("no signing scope"). A scope's region and service are lower-case letters, digits
  and `-`.
- The URL must be `https://`, port 443 or none, no user info or fragment, a lower-case host, no
  raw spaces or non-ASCII (the client sends them percent-encoded), a query without `+` or a
  malformed escape. Outside S3 the path must also have no dot segments and no `//`: it is
  refused, not normalized.
- **S3** (`scope.service == s3`): the canonical URI is the path **as sent**, encoded once, with
  nothing normalized: `//`, dot segments, `%20`, percent-encoded unicode and reserved characters
  are signed exactly as the client wrote them. Every other service: the path double-encoded
  (`%3A` is signed as `%253A`).
- Headers: each is signed with its value (whitespace trimmed and collapsed). `host`, if given,
  must be the URL's own (the signer adds it). `authorization`, `x-amz-date` and
  `x-amz-security-token` are refused (the caller strips them: the signature sets them);
  `x-amz-content-sha256` must equal the payload and appear once. A name must be a lower-case
  RFC 7230 token (letters, digits and ``!#$%&'*+-.^_`|~``). A name given more than once is signed
  with its trimmed values joined by `,` in order (64 entries at most, each counted). A value
  with a line break is refused.
- Keys: `keys` signs with the stored keys; `role` and `sso` with the session, refused when there
  is none or it has expired.
- SigV4: signed headers `host`, `x-amz-date`, `x-amz-security-token` (with a session) and the
  given ones; the query decoded, re-encoded and sorted. Returns `authorization`, `x-amz-date`
  and, with a session, `x-amz-security-token`.

## `operation`

Only `eks-token`, with input exactly `cluster` (an EKS cluster name, 1 to 100 of `A-Za-z0-9_-`,
starting with a letter or digit) and `region`. No network. It returns the bearer token `aws eks
get-token` makes: `k8s-aws-v1.` and the unpadded URL-safe base64 of a query-signed `GET
https://sts.<region>.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15` with `host` and
`x-k8s-aws-id: <cluster>` signed and `X-Amz-Expires=60` (the AWS CLI's own output, byte for
byte, is a test vector). It is the one result that leaves Lid: `expires-at` is 14 minutes
ahead, or the session's end when that is sooner (the host also requires at most an hour). An
unknown name is `unknown operation`.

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
- Log lines (status codes, refresh failures, needs-sign-in reasons) are redacted the same way.
- Requests per call: at most 3 (the host allows 8).
