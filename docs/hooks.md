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
2. The shared **invocation role** EventBridge assumes to call API
   destinations: Lid ensures a role named
   `lid-eventbridge-api-destination-invocation` in the account (see
   "Permissions" below), trusting `events.amazonaws.com` only, with an
   inline policy allowing `events:InvokeApiDestination` on the account's
   API destinations. It is shared across registrations and regions, and
   uninstall never deletes it.
3. An **API destination** whose invocation endpoint (`InvocationEndpoint`) is this registration's Lid endpoint
   (`POST /v1/source-deliveries/<instance>/<registration>`), using that
   connection.
4. A **rule** matching every CloudWatch alarm state change:
   `{"source":["aws.cloudwatch"],"detail-type":["CloudWatch Alarm State Change"]}`.
5. A **target** binding the rule to the API destination, passing the
   invocation role (step 2) as the target's `RoleArn` — EventBridge
   refuses an API-destination target without a role trusted to invoke it.

## Permissions the credential needs

Install, status checks and uninstall run as your credential, so it needs
EventBridge permissions in each selected region, plus `ec2:DescribeRegions`
to list operable regions — for every credential mode, SSO included:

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
    },
    {
      "Effect": "Allow",
      "Action": ["iam:GetRole", "iam:PutRolePolicy", "iam:PassRole"],
      "Resource": "arn:aws:iam::<account>:role/lid-eventbridge-api-destination-invocation"
    },
    {
      "Effect": "Allow",
      "Action": ["iam:CreateRole"],
      "Resource": "*"
    }
  ]
}
```

In the `aws-us-gov` partition the role ARN is
`arn:aws-us-gov:iam::<account>:role/lid-eventbridge-api-destination-invocation`
(and `arn:aws-cn:…` in `aws-cn`). `iam:CreateRole` cannot be scoped to a
role that does not exist yet, so it stays on `"*"`; scope the other three
to the role ARN as shown.

Lid ensures the invocation role if it is missing: it creates
`lid-eventbridge-api-destination-invocation` trusting only
`events.amazonaws.com` (`sts:AssumeRole`), with the inline policy
`lid-invoke-api-destination` allowing `events:InvokeApiDestination` on
`arn:<partition>:events:*:<account>:api-destination/*`, and re-puts that
policy on every install. The role is shared across registrations and is
**not** deleted on uninstall. Pre-creating it yourself with the same
trust and inline policy also works — Lid then only converges the policy;
a pre-existing role of that name trusting someone else makes install
fail rather than being rewritten.

`Resource: "*"` is the simple form: several of these actions (creating a
connection or API destination) do not take a resource ARN. To narrow it,
scope the rule/target actions to the `lid-*` rule ARNs in the regions you
use, e.g. `arn:aws:events:<region>:<account>:rule/lid-*`, and keep
`ec2:DescribeRegions` on `"*"`. A dedicated credential for this — separate
from the sandbox credential — is the least-privilege option; for `role`
credentials the user's identity also needs `sts:AssumeRole` on the role, as
usual.

## IAM Identity Center (SSO) credentials

An SSO credential lists regions exactly like a `keys` or `role` credential:
the picker offers every region enabled (opted-in) for the account that this
credential can see, not just the credential's configured IAM Identity
Center region. That configured region is only the hint that selects the EC2
endpoint used for the listing (`us-east-1` for the standard partition,
`us-gov-west-1` for GovCloud, `cn-north-1` for China); it never limits the
offered set.

Two consequences worth knowing. The listing needs `ec2:DescribeRegions`;
without it the listing fails and the picker falls back to manual region
entry. And the listing makes no per-region EventBridge probe (that would
need side-effectful calls), so being listed is not a promise the credential
may write there: install in a region can still fail with `permission_denied`
if the SSO permission set lacks the EventBridge actions in that region.

## Manual endpoint alternative

If the credential must not create EventBridge resources, create a **manual
endpoint** for the type instead (Webhooks → New manual endpoint): Lid shows
the endpoint URL and the `X-Lid-Secret` value once, and the registration is
`pending` until the first valid delivery arrives. Then, per region, in the
EventBridge console (or CLI):

1. **Connections → Create**: name it anything, authorization type
   **API key**, header name `X-Lid-Secret`, value the secret Lid showed.
2. **API destinations → Create**: invocation endpoint (`InvocationEndpoint`) = the Lid URL, method `POST`,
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
| Install fails with `permission_denied` | The credential lacks one of the EventBridge actions above in that region, one of the IAM actions for the invocation role (`iam:GetRole`/`iam:CreateRole`/`iam:PutRolePolicy`/`iam:PassRole`), or `ec2:DescribeRegions` for the picker. Add it (the error names the AWS code, e.g. `AccessDeniedException`). |
| Install fails saying the invocation role does not trust EventBridge | A role named `lid-eventbridge-api-destination-invocation` already exists with a different trust policy. Lid refuses to rewrite a role it did not create: fix that role's trust to allow `events.amazonaws.com` with `sts:AssumeRole`, or delete it and let Lid recreate it. |
| The region picker shows few or no regions, or falls back to manual entry | The account has few regions enabled/opted-in, or the credential lacks `ec2:DescribeRegions` (the listing is needed for every mode, SSO included). Allow it, or enter regions manually. |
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
  (sanitized, ≤64 chars). After the connection, the guest parses the
  partition/account from the connection ARN and ensures the shared
  invocation role (`lid-eventbridge-api-destination-invocation`, IAM Query
  GETs on the partition's global IAM host): `GetRole` (trust verified to
  allow `events.amazonaws.com`/`sts:AssumeRole` — a foreign trust fails
  `validation_failed` without mutating the role), `CreateRole` on
  `NoSuchEntity` (one re-read on the already-exists race), then
  `PutRolePolicy` (`lid-invoke-api-destination`, `events:InvokeApiDestination`
  on `arn:<partition>:events:*:<account>:api-destination/*`) on every
  register; the role is never deleted. The resulting role ARN is sent as
  the PutTargets target's `RoleArn`. An ensure-role failure rolls back
  only the connection, before any destination/rule/target is created.
  A mid-sequence failure deletes what was created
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
  credential's non-secret `mode` (`keys`/`role`/`sso`; also echoed back as
  `mode` when sent) and, for SSO, `sso_region` (aliases
  `credential_region`, `configured_region`). Every mode — SSO, keys, role
  and unknown — returns the account's enabled regions via
  `ec2:DescribeRegions` (home region `us-east-1`, `us-gov-west-1` for
  `aws-us-gov` or a `us-gov-*` hint, `cn-north-1` on `amazonaws.com.cn` for
  `aws-cn` or a `cn-*` hint; the SSO configured region, when sent, is only
  that home-region/partition hint), filtered to enabled regions
  (`optInStatus` `opt-in-not-required` — enabled by default — or `opted-in`;
  `not-opted-in` regions are excluded), deduped and sorted:
  `{"targets":[{"id":…,"label":…}],"source":"ec2_describe_regions"}`.
  There is no per-region permission probe: a listed region can still fail
  `permission_denied` at install. A `DescribeRegions` failure (e.g. no
  `ec2:DescribeRegions`) is returned as the mapped error, for profiles to
  fall back to manual entry. EventBridge calls carry
  `X-Amz-Target: AWSEvents.<op>`.

Failures return `{"status":"failed","error_category":<category>,"error":
{"category":…,"code":<AWS code>,"message":<truncated>,"http_status":…}}`
with category one of `permission_denied`, `not_found`,
`validation_failed`, `rate_limited`, `provider_unavailable` (IN9), so
profiles can record the per-target error without the guest trapping.
