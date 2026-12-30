# Read-only S3 through BAP

An agent lists and reads an S3 bucket with no AWS key on its machine. Design: [ADR-018](adr/ADR-018-Cloud-Access-Through-Token-Trust.md).

**Status: not yet tried against a real AWS account.**

## How it works

1. `bapedge identity cloud exec` runs the AWS CLI with S3 pointed at a proxy on this machine.
2. The proxy gets a one-use grant for the calling agent and sends the call to the BAP gateway.
3. The gateway checks the grant, asks the control plane for a 5-minute role token, trades it at AWS for
   temporary credentials, signs the call and returns S3's answer.

## Setup

**Control plane.** Set `BAP_CLOUD_ISSUER_URL=https://<your host>/cloud` and `BAP_GATEWAY_TOKEN`. Make only
these two paths reachable from the internet:

- `/cloud/.well-known/openid-configuration`
- `/cloud/jwks`

**AWS.** Add an IAM OIDC provider with the issuer URL and audience `sts.amazonaws.com`. Create a role that
allows `s3:ListBucket` and `s3:GetObject` on the bucket, with this trust condition:

```json
"Condition": {"StringEquals": {
  "<your host>/cloud:aud": "sts.amazonaws.com",
  "<your host>/cloud:sub": "spiffe://<trust domain>/role/<agent role>"
}}
```

**Gateway.** Set `BAP_GATEWAY_TOKEN` to the same value and start with `--aws aws.json`:

```json
{"buckets": [{"name": "reports", "role_arn": "arn:aws:iam::123456789012:role/build-reader", "region": "us-east-1"}]}
```

**BAP policy.** Turn `grant_rules.enforce` on. It applies to every grant, so add rules for your other work
first. Then add, for the agent type:

| Action | Resource |
|---|---|
| `aws.s3.list` | `aws://123456789012/s3/reports` |
| `aws.s3.read` | `aws://123456789012/s3/reports` |
| `cloud.token` | `aws://123456789012/role/build-reader` |

The host's permitted scopes must include the two actions and the bucket resource.

**Workstation.** Remove other AWS credentials, or an agent can go around BAP with them.

## Use

From a shell inside an agent instance:

```
bapedge identity cloud exec --gateway https://<gateway> -- aws s3 ls s3://reports/
bapedge identity cloud exec --gateway https://<gateway> -- aws s3 cp s3://reports/q1.csv .
```

## Limits

- Listing and reading objects only. Listing buckets, versions, tags, ACLs and every write are refused.
- The command must be `aws` (CLI 2.13 or later, which reads `AWS_ENDPOINT_URL_S3`). SDK scripts are not
  supported yet.
- Only S3 goes through BAP. Other AWS services get the placeholder key and fail.
- Removing a rule or using the kill switch stops the next call.

## Acceptance test (not yet run)

| Command (after `bapedge identity cloud exec --gateway <url> --`) | Expected |
|---|---|
| `aws s3 ls s3://<allowed>/` | objects listed |
| `aws s3 cp "s3://<allowed>/a file.txt" out.txt` | same bytes |
| `aws s3 ls s3://<other>/` | refused |
| `aws s3 rm s3://<allowed>/<key>` | refused |
| the first again, after removing the `aws.s3.list` rule | refused |

CloudTrail should show the BAP session as the role session name.
