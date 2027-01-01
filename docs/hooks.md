# CloudWatch alarm webhooks (the `aws` integration)

When you install the webhook on an `aws` instance, Lid creates — in each
region you select — an EventBridge connection, API destination, rule and
target in your AWS account, using that instance's AWS credential. From then
on every CloudWatch alarm state change in those regions (to `OK`, `ALARM`
or `INSUFFICIENT_DATA`) is delivered to Lid as an `aws.cloudwatch_alarm`
event your handlers can subscribe to. EventBridge delivery is at-least-once,
so Lid dedupes redeliveries on the event envelope `id` (declared as
`delivery_id_field: id` in `hooks/aws.yaml`): the same alarm event delivered
twice fires your handler once. Nothing is created when you merely
save the instance: installation is the explicit Install action on the
instance's Webhooks page, and Uninstall removes exactly what was created.

## Regions are the targets

Each region is a separate registration with its own Lid endpoint and secret.
Pick regions with the region picker (it asks the credential which regions
it can operate in — see below); your selection is stored in the instance's
`regions` parameter. Adding a region and pressing Install creates its
resources; removing one and pressing Install (or Uninstall) deletes them.

What Lid creates in a region, named for the registration (`lid-<id>-…`):

1. A **connection** (`API_KEY` auth): EventBridge sends the header
   `X-Lid-Secret` with the registration secret Lid generated for this
   registration. The secret itself is never shown to the component or
   written in AWS by hand — Lid substitutes it host-side when it creates
   the connection.
2. An **API destination** pointing at this registration's Lid endpoint
   (`POST /v1/source-deliveries/<instance>/<registration>`), using that
   connection.
3. A **rule** matching every CloudWatch alarm state change:
   `{"source":["aws.cloudwatch"],"detail-type":["CloudWatch Alarm State Change"]}`.
4. A **target** binding the rule to the API destination.

## Permissions the credential needs

Install, status checks and uninstall run as your credential, so it needs
EventBridge permissions in each selected region, plus `ec2:DescribeRegions`
to list operable regions for a static or assume-role credential:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "events:CreateConnection",
        "events:DeleteConnection",
        "events:ListConnections",
        "events:CreateApiDestination",
        "events:DescribeApiDestination",
        "events:DeleteApiDestination",
        "events:PutRule",
        "events:DescribeRule",
        "events:DeleteRule",
        "events:PutTargets",
        "events:RemoveTargets"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": ["ec2:DescribeRegions"],
      "Resource": "*"
    }
  ]
}
```

`Resource: "*"` is the simple form: several of these actions (creating a
connection or API destination) do not take a resource ARN. To narrow it,
scope the rule/target actions to the `lid-*` rule ARNs in the regions you
use, e.g. `arn:aws:events:<region>:<account>:rule/lid-*`, and keep
`ec2:DescribeRegions` on `"*"`. A dedicated credential for this — separate
from the sandbox credential — is the least-privilege option; for `role`
credentials the user's identity also needs `sts:AssumeRole` on the role, as
usual.

## IAM Identity Center (SSO) credentials: one region

An SSO credential's temporary keys come from one sign-in, and Lid offers
exactly one operable region for it: the credential's configured (IAM
Identity Center) region. The picker shows only that region. If your alarms
live in other regions, connect a second credential for the webhook — an
access-key (`keys`) or assumed-role (`role`) credential finds every region
the account has enabled — or use the manual endpoint below in each region.

## Manual endpoint alternative

If the credential must not create EventBridge resources, create a **manual
endpoint** for the type instead (Webhooks → New manual endpoint): Lid shows
the endpoint URL and the `X-Lid-Secret` value once, and the registration is
`pending` until the first valid delivery arrives. Then, per region, in the
EventBridge console (or CLI):

1. **Connections → Create**: name it anything, authorization type
   **API key**, header name `X-Lid-Secret`, value the secret Lid showed.
2. **API destinations → Create**: endpoint = the Lid URL, method `POST`,
   the connection above.
3. **Rules → Create**: event pattern
   `{"source":["aws.cloudwatch"],"detail-type":["CloudWatch Alarm State Change"]}`,
   type EventBridge event, target the API destination.

Deliveries to a manual endpoint are verified and fired exactly like
component-installed ones; Lid just never creates or deletes the AWS side
for you. (The role-mode `aws` credential's sandbox signing is unaffected.)

## Failures

| What you see | Cause and fix |
|---|---|
| Install fails with `permission_denied` | The credential lacks one of the EventBridge actions above in that region (or `ec2:DescribeRegions` for the picker). Add it (the error names the AWS code, e.g. `AccessDeniedException`). |
| The region picker shows only one region | An SSO credential: only its configured region is operable. Use a `keys`/`role` credential for multi-region alarms. |
| `validation_failed` on install | The endpoint or region Lid passed was malformed — retry; if it persists, report it with the region name. |
| Refresh shows a region `missing` | Someone deleted the rule or destination in AWS. Press Install again to recreate, or Uninstall to forget it. |
| Alarms fire for some regions only | Each region is its own registration: check the Webhooks page per region, and that the rule there is `ENABLED`. |
| Manual endpoint stays `pending` | No delivery has arrived yet, or deliveries fail the `X-Lid-Secret` check: re-check the connection's API key header name and value in that region. |

## Component contract (for lid-profiles / lid-extensions)

The component (`hooks-components/aws`, slug `aws`, ops `register`,
`unregister`, `status`, `list_targets`) is invoked by lid-extensions with
the slot credential applied host-side and the `{{lid:generated-secret}}`
marker substituted host-side; the guest never sees a credential or the
registration secret. Inputs (JSON object; aliases accepted):

- `register`: `target` (region), `endpoint_url`, `registration_id`,
  `instance_id`. Success: `{"status":"installed","target":<region>,
  "handle":{"connection":<name>,"destination":<name>,"rule":<name>}}`.
  Names are derived deterministically from the registration id (or the ids
  in `endpoint_url`): `lid-<id>-conn`, `lid-<id>-dest`, `lid-<id>-rule`
  (sanitized, ≤64 chars). A mid-sequence failure deletes what was created
  (reverse order, forced rule delete) before reporting. On a retry that
  finds a deterministic name already there (`ResourceAlreadyExistsException`),
  the existing connection (via `ListConnections`) or destination (via
  `DescribeApiDestination`, endpoint-checked; deleted and recreated once if
  stale) is adopted instead of bricking — `PutRule`/`PutTargets` are upserts
  by name/id. China regions (`cn-*`) use `events.<region>.amazonaws.com.cn`.
- `unregister`: `target`, `handle`. `RemoveTargets` → `DeleteRule` →
  `DeleteApiDestination` → `DeleteConnection`; `not_found` at any step is
  success, other errors are still attempted through and the first is
  reported. Success: `{"status":"unregistered",…}`.
- `status`: `target`, `handle`. Describes destination and rule.
  `{"status":"installed","destination":{"name":…,"state":…},"rule":{…}}`
  or `{"status":"missing","missing":["destination"|"rule"]}`.
- `list_targets`: `credential` (or top-level fields) with the slot
  credential's non-secret `mode` (`keys`/`role`/`sso`) and, for SSO,
  `sso_region` (aliases `credential_region`, `configured_region`). An
  explicit `mode` always wins; `account_id`/`start_url` mark SSO only when
  no mode was sent. SSO → singleton
  `{"targets":[{"id":<region>,"label":<region>}],"source":"sso_configured_region"}`;
  otherwise `ec2:DescribeRegions` (home region `us-east-1`, `us-gov-west-1`
  for `aws-us-gov`, `cn-north-1` on `amazonaws.com.cn` for `aws-cn`) filtered
  to enabled regions (`optInStatus` `opt-in-not-required` — enabled by
  default — or `opted-in`; `not-opted-in` regions are excluded), sorted:
  `{"targets":[{"id":…,"label":…}],"source":"ec2_describe_regions"}`.

Failures return `{"status":"failed","error_category":<category>,"error":
{"category":…,"code":<AWS code>,"message":<truncated>,"http_status":…}}`
with category one of `permission_denied`, `not_found`,
`validation_failed`, `rate_limited`, `provider_unavailable` (IN9), so
profiles can record the per-target error without the guest trapping.
