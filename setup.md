# Setting up AWS for Lid

One AWS credential in Lid serves two different uses. Set up the permissions for the use you want:

- **Models**: Lid calls Amazon Bedrock with the credential (a Bedrock connection in Lid).
- **Sandbox**: the agent's sandbox uses AWS (the AWS CLI, SDKs, Terraform, `kubectl` to EKS, SSM,
  ECR, and optionally AWS's managed MCP server) through the `aws` integration.

Lid signs each request outside the sandbox. The sandbox holds only placeholder keys, never the
real credential. The same credential may serve both uses, but give each use its own role or user
when you can: the sandbox's permissions are only what the agent should be able to do.

## Choose how to connect

| Mode | Choose it when | What you give Lid |
|---|---|---|
| `sso` (IAM Identity Center) | Your organization signs in through IAM Identity Center. Best for a person: no long-term key. You sign in again when the sign-in lapses. | Start URL, Identity Center Region, account ID, permission set (role) name; then a device-code sign-in |
| `role` | You want the permissions on a role that has no keys of its own, or a role in another account. | An IAM user's access key, plus the role's ARN (and optionally an external ID and session name) |
| `keys` | The simplest. Fine for a dedicated IAM user with narrow permissions. | An access key ID (`AKIA...`) and secret access key, and the partition |

Temporary keys (`ASIA...`) are not accepted: Lid takes no session token. The partitions are `aws`
(default) and `aws-us-gov`; `aws-cn` is not supported. Lid checks the credential when you connect
(`sts:GetCallerIdentity`) and shows the account ID.

## Mode `keys`: create an IAM user and key

1. In the IAM console (<https://console.aws.amazon.com/iam>), **Users**, **Create user**. Attach
   only the policy you need (see below).
2. Open the user, **Security credentials**, **Access keys**, **Create access key**. On **Access key
   best practices & alternatives** choose **Other**, **Next**, then **Create access key**.
3. On **Retrieve access keys** use **Show** to see the secret once. Put the access key ID and
   secret access key in Lid's credential form, never in the chat.

Source: [Managing access keys for IAM users](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-key-self-managed.html).

## Mode `role`: an assumed role

1. Create the role (IAM, **Roles**, **Create role**) with the permissions you want. The default
   maximum session duration of 1 hour is enough: Lid assumes it for 3600 seconds and renews it.
2. The role's trust policy must allow the IAM user whose keys you give Lid to `sts:AssumeRole`. To
   require an external ID, add `"Condition": {"StringEquals": {"sts:ExternalId": "<value>"}}`
   and enter the same value as the external ID in Lid.
3. The user also needs `sts:AssumeRole` on the role's ARN in its own policy.
4. In Lid give: the user's keys, the **role ARN** (`arn:aws:iam::<account>:role/<name>`; `arn:aws-us-gov:...` in the `aws-us-gov` partition), and
   optionally the external ID and a session name (default `lid`).

Source: [The confused deputy problem](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html).

## Mode `sso`: IAM Identity Center

1. Open the AWS access portal (your administrator gives the URL) and sign in. Find the account
   and the role (permission set) the agent should use. The account ID is shown under the account
   name; the role name is the permission set (for example `PowerUserAccess`).
2. Choose **Access keys** (or **Command line or programmatic access**). Under **AWS IAM Identity
   Center credentials** it shows the `SSO Start URL` and `SSO Region`.
3. In Lid give: the start URL (`https://<name>.awsapps.com/start`, other forms are refused),
   the SSO Region (for example `us-east-1`), the 12-digit account ID and the role name.
4. Lid shows a code and a link (`https://device.sso.<region>.amazonaws.com`). Open it, check the
   code, approve. The code is valid for up to 30 minutes.

The session length is the permission set's (1 to 12 hours). Lid renews it with the sign-in's
refresh token; when that can no longer renew, the credential needs **Sign in again**.

Source: [Getting IAM Identity Center user credentials](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtogetcredentials.html).

## Permissions for models (Bedrock)

What Lid needs to run a model from the account behind this credential (in the `aws-us-gov` partition use `arn:aws-us-gov:` ARNs, and enable models on the Bedrock console's **Model access** page):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
      "Resource": [
        "arn:aws:bedrock:*::foundation-model/*",
        "arn:aws:bedrock:*:*:inference-profile/*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": ["bedrock:ListFoundationModels", "bedrock:ListInferenceProfiles"],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": ["aws-marketplace:ViewSubscriptions", "aws-marketplace:Subscribe"],
      "Resource": "*",
      "Condition": {"StringEquals": {"aws:CalledViaLast": "bedrock.amazonaws.com"}}
    }
  ]
}
```

The Converse API uses the same two invoke actions. To narrow it, list only the inference profile
and the model in each Region the profile routes to. The Marketplace statement is needed only the
first time a third-party model is used in the account; the account's administrator can run the
first call instead and then remove it.

**Model access:**
- Most models turn on at first use; there is no request to submit in commercial Regions.
- Anthropic models before Claude Opus 4.7 need the first-time-use form once per account or
  organization: in the Bedrock console choose **Model catalog**, an Anthropic model, and
  complete the form.
- Use the Region of the Lid Bedrock connection. A model offered only through an inference profile
  needs the profile's id (for example `us.anthropic.claude-...`; prefixes such as `us.`, `eu.`, `apac.` and `global.` exist) as the model. Find ids with
  `aws bedrock list-inference-profiles --region <region>`.
- If Service Control Policies block a Region, a cross-Region profile fails when any of its
  destination Regions is blocked.

A Bedrock API key is a different credential type in Lid (a secret); it covers models only.

Sources: [Request access to models](https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html),
[Prerequisites for inference profiles](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-prereq.html),
[Supported Regions and models for inference profiles](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-support.html).

## Permissions for the sandbox (the `aws` integration)

Give the credential only what the agent's tasks need. It can do anything the IAM permissions
allow. Start from nothing and add, for example:

- Look around: the managed policy `ViewOnlyAccess` (resources and basic metadata). `ReadOnlyAccess` also reads data, for example DynamoDB items.
- S3: `s3:ListBucket` on the bucket's ARN, and `s3:GetObject`, `s3:PutObject` on `<bucket ARN>/*`.
- ECR: `ecr:GetAuthorizationToken` (resource `*`), and on the repository the layer, image and upload actions your pull or push needs (see AWS's ECR permissions page).
- EKS: `eks:DescribeCluster`, and an EKS access entry for the identity in the cluster.

Settings:

| Where | Name | What to enter |
|---|---|---|
| Integration | Default region | The Region the CLI and SDKs use when a command names none (default `us-east-1`; a Region such as `eu-west-1`) |
| Attachment | `mcp` (default off) | On adds AWS's managed AWS MCP Server, a remote server that needs no sandbox: Lid signs each request with this credential. It runs commands and code inside AWS with the credential's permissions, so IAM is the limit. AWS now checks the downstream service's permissions; its `aws-mcp:*` actions no longer have effect. |

To block risky actions only when they come through that server, apply the deny policy on `aws:CalledViaAWSMCP` that the integration's agent instructions carry, and review it: its list is Lid's, not AWS's. The test run makes one read-only call to the server (to check the signature).

**Refused by design, even with the permissions:** presigned URLs and other tokens made with the
local keys (`aws s3 presign`, RDS and MSK IAM tokens), and `sts assume-role`, `get-session-token`
and `get-federation-token`. The refusal appears as a `lid_refused` error. If a task needs another
role, connect a credential that assumes that role.

Docker's automatic ECR login covers only this account's registry in the default Region.

## Permissions for CloudWatch alarm webhooks (the `aws` integration)

Installing the `aws.cloudwatch_alarm` webhook on an instance creates, per selected region
(the instance's `regions` parameter), an EventBridge connection, API destination, rule and
target as this credential. It needs, in each region: `events:CreateConnection`,
`events:DeleteConnection`, `events:ListConnections`, `events:CreateApiDestination`, `events:DescribeApiDestination`,
`events:DeleteApiDestination`, `events:PutRule`, `events:DescribeRule`, `events:DeleteRule`,
`events:PutTargets` and `events:RemoveTargets` (resource `"*"` is the simple form; several
create actions take no resource ARN), plus `ec2:DescribeRegions` on `"*"` so the region
picker can list the account's enabled regions. Install also ensures one shared IAM role,
`lid-eventbridge-api-destination-invocation`, that EventBridge assumes to call the API
destinations: the credential needs `iam:GetRole`, `iam:PutRolePolicy` and `iam:PassRole` on
that role's ARN (`arn:aws:iam::<account>:role/lid-eventbridge-api-destination-invocation`;
`arn:aws-us-gov:…` or `arn:aws-cn:…` in those partitions), and `iam:CreateRole` on `"*"` (a
role that does not exist yet cannot be scoped to). If the role is missing Lid creates it,
trusting only `events.amazonaws.com`, with an inline policy allowing
`events:InvokeApiDestination` on `arn:<partition>:events:*:<account>:api-destination/*`;
it is shared across registrations and is **not** deleted on uninstall. Pre-creating it with
the same trust and policy also works. The full guide — including the manual
endpoint alternative, where you create the same EventBridge resources yourself against a
Lid manual endpoint instead — is the hooks guide in this repository (`docs/hooks.md`),
summarised on the instance's Webhooks page.

The region picker lists the regions enabled (opted-in) for the account for every credential
mode, IAM Identity Center (`sso`) included: an SSO credential's configured region only chooses
the endpoint used to list them, it does not limit the picker to that region. Listing needs
`ec2:DescribeRegions` (without it the picker falls back to manual entry), and install can still
fail with `permission_denied` in a listed Region if the credential lacks the EventBridge
actions there.

## Failures

| What you see | Cause and fix |
|---|---|
| Connect refuses a field: access key ID not `AKIA...`, secret not 40 characters, bad role ARN, start URL not `https://<name>.awsapps.com/start` | A typo or the wrong kind of value. `ASIA...` keys are temporary and are refused. Copy the values again. |
| `InvalidClientTokenId`, `SignatureDoesNotMatch` when connecting | The key ID or secret is wrong, or the key is deactivated or deleted. Create a new key. |
| `AccessDenied` on `sts:AssumeRole` | The role's trust policy doesn't allow the user, the external ID differs, or the user's policy lacks `sts:AssumeRole` on the role. |
| Device sign-in times out or `expired_token` | The code expired (30 minutes at most). Start again. |
| Credential shows it needs **Sign in again** | The IAM Identity Center sign-in lapsed, or AWS refused the credential. Sign in again, or replace the keys. |
| `AccessDeniedException` calling a model | The identity can't invoke it (check the policy and the profile's Regions), the Anthropic form is not done, the Marketplace subscription is still completing (up to 15 minutes) or failed for lack of permission, or an SCP blocks the Region. |
| A model call is refused because the model can't be invoked on demand and needs an inference profile | Use the inference profile id (for example with a `us.`, `eu.` or `global.` prefix) as the model. |
| `lid_refused` in the sandbox | A call Lid never signs (see above). Use a credential for the other role, or another approach. |
| A request to another Region or account's ECR needs login | Do it by hand: `aws ecr get-login-password --region <region> \| docker login --username AWS --password-stdin <account>.dkr.ecr.<region>.amazonaws.com`. |
| Webhook install fails with `permission_denied` (`AccessDeniedException`) | The credential lacks an EventBridge action above in that Region, an IAM action for the invocation role (`iam:GetRole`/`iam:CreateRole`/`iam:PutRolePolicy`/`iam:PassRole`), or `ec2:DescribeRegions`. Add it, or use a manual endpoint in that Region. |
| The alarm region picker shows only one Region, or falls back to manual entry | Few Regions are enabled/opted-in for the account, or the credential lacks `ec2:DescribeRegions` (needed to list Regions for every mode, `sso` included). Allow it, or enter Regions manually. |
| A manual alarm endpoint stays `pending` | No delivery yet, or the connection's `X-Lid-Secret` API-key header name/value differs from what Lid showed. Re-check them in that Region. |

MCP source: [Understanding IAM for managed AWS MCP servers](https://aws.amazon.com/blogs/security/understanding-iam-for-managed-aws-mcp-servers).
Error codes are AWS's. Rows without a code describe a symptom.
