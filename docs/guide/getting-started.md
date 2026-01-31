# Getting Started

This guide walks you through installing Sentinel, creating your first policy, and issuing policy-gated AWS credentials.

## Prerequisites

### Required

- **Go 1.25+** - For building from source
- **AWS Account** - With permissions to create SSM parameters
- **AWS Credentials** - For initial setup (see [Configuring AWS Credentials](#configuring-aws-credentials) below)

### Optional

- **aws-vault** - Sentinel shares the same keyring backend
- **DynamoDB tables** - For approval workflows and break-glass features

## Configuring AWS Credentials

Sentinel needs AWS credentials to read policies from SSM and assume roles. Choose the method that matches your organization's setup.

### Option 1: AWS IAM Identity Center (SSO) - Recommended

Most organizations use SSO. Configure your profile in `~/.aws/config`:

```ini
[profile dev-sso]
sso_start_url = https://your-org.awsapps.com/start
sso_region = us-east-1
sso_account_id = 123456789012
sso_role_name = DeveloperAccess
region = us-west-2
```

Then just run Sentinel - it handles SSO login automatically:

```bash
sentinel init bootstrap --profile dev-sso --plan
```

Sentinel opens your browser for SSO authentication when needed, caches the token, and refreshes it automatically. No separate `aws sso login` required.

### Option 2: IAM User Credentials

For IAM users with access keys, configure `~/.aws/credentials`:

```ini
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
```

### Option 3: Environment Variables

Export credentials directly:

```bash
export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
export AWS_REGION=us-west-2
```

### Option 4: IAM Role (EC2/ECS/Lambda)

When running on AWS infrastructure, Sentinel automatically uses the attached IAM role. No configuration needed.

### Required IAM Permissions

Sentinel needs these minimum permissions to operate:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SentinelReadPolicies",
      "Effect": "Allow",
      "Action": [
        "ssm:GetParameter",
        "ssm:GetParameters"
      ],
      "Resource": "arn:aws:ssm:*:*:parameter/sentinel/policies/*"
    },
    {
      "Sid": "SentinelIdentity",
      "Effect": "Allow",
      "Action": "sts:GetCallerIdentity",
      "Resource": "*"
    }
  ]
}
```

For bootstrapping (creating policies), also add:

```json
{
  "Sid": "SentinelBootstrap",
  "Effect": "Allow",
  "Action": "ssm:PutParameter",
  "Resource": "arn:aws:ssm:*:*:parameter/sentinel/policies/*"
}
```

See [Deployment](deployment.md) for complete IAM policies including approval workflows and break-glass.

## Installation

### From Source

```bash
go install github.com/byteness/aws-vault/v7/cmd/sentinel@latest
```

### Verify Installation

```bash
sentinel --version
sentinel --help
```

## Quick Start

### Step 1: Deploy Lambda TVM

**Sentinel v1.22+ requires Lambda TVM for credential vending.** Deploy the Token Vending Machine:

```bash
cd terraform/sentinel-tvm
terraform init
terraform apply -var="region=us-east-1"

# Capture the TVM URL
export SENTINEL_TVM_URL=$(terraform output -raw api_gateway_url)
```

See [Lambda TVM Deployment](../LAMBDA_TVM_DEPLOYMENT.md) for detailed setup and IAM configuration.

### Step 2: Bootstrap SSM Parameters

Create policy parameters in AWS Systems Manager Parameter Store:

```bash
# Preview what will be created
sentinel init bootstrap --profile dev --plan

# Create the parameters
sentinel init bootstrap --profile dev

# Verify status
sentinel init status
```

This creates an SSM parameter at `/sentinel/policies/dev` with a default-deny policy.

### Step 3: Customize Your Policy

The initial policy denies all access. Edit it to match your requirements.

**Using AWS CLI:**

```bash
# Download current policy
aws ssm get-parameter \
  --name /sentinel/policies/dev \
  --query 'Parameter.Value' \
  --output text > policy.yaml

# Edit policy.yaml (see example below)

# Upload updated policy
aws ssm put-parameter \
  --name /sentinel/policies/dev \
  --value file://policy.yaml \
  --type String \
  --overwrite
```

**Example policy.yaml:**

```yaml
version: "1"
rules:
  - name: allow-dev-team
    effect: allow
    conditions:
      profiles:
        - dev
      users:
        - alice
        - bob
    reason: Development team access

  - name: default-deny
    effect: deny
    conditions: {}
    reason: No matching rule
```

### Step 4: Test Credentials

```bash
# Test credential issuance
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws sts get-caller-identity

# Or start an interactive shell
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- bash
```

## Using sentinel exec

The `exec` command runs a command (or shell) with TVM-vended credentials:

```bash
# Start a shell with credentials
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- bash

# Run a specific command
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws s3 ls
```

**How it works:**

1. Client signs the request with your AWS credentials (SigV4)
2. API Gateway validates IAM authentication
3. Lambda TVM loads policy from SSM (`/sentinel/policies/dev`)
4. Lambda evaluates policy against your identity
5. If allowed, Lambda calls AssumeRole with SourceIdentity stamping
6. Lambda returns temporary credentials
7. Your command runs with those credentials

**Environment Variables Set:**
- `AWS_CONTAINER_CREDENTIALS_FULL_URI` - TVM endpoint URL
- `AWS_SENTINEL` - Set to profile name (prevents nested sessions)

**Common Flags:**

| Flag | Description |
|------|-------------|
| `--profile` | Profile name to request from TVM (required) |
| `--remote-server` | TVM Lambda URL (required) |
| `--region` | AWS region (passed to subprocess environment) |

**Credential Refresh:**

The AWS SDK automatically refreshes credentials from the TVM as they approach expiration. Policy is re-evaluated on each refresh, enabling real-time access control.

## SDK Integration (Alternative to sentinel exec)

For applications that need to fetch credentials directly without using `sentinel exec`:

```bash
# Set the TVM as the credential source
export AWS_CONTAINER_CREDENTIALS_FULL_URI="$SENTINEL_TVM_URL?profile=dev"

# Now any AWS SDK call automatically uses the TVM
aws s3 ls
python my_app.py  # boto3 fetches from TVM
terraform apply   # AWS provider fetches from TVM
```

The AWS SDK automatically:
1. Detects `AWS_CONTAINER_CREDENTIALS_FULL_URI`
2. Makes HTTP GET requests to the TVM
3. Signs requests with your base AWS credentials
4. Receives temporary role credentials
5. Auto-refreshes as credentials expire

**Note:** `credential_process` integration is planned for a future release.

## Verifying It Works

### Check Your Identity

First, verify which AWS identity Sentinel sees for policy evaluation:

```bash
sentinel whoami
```

Output:
```
AWS Identity
============

ARN:             arn:aws:iam::123456789012:user/alice
Account:         123456789012
Identity Type:   iam-user
Raw Username:    alice
Policy Username: alice

The policy username is used for matching against Sentinel policy rules.
```

The "Policy Username" is what matches against the `users` condition in your policies.

### Check Policy Status

```bash
sentinel init status
```

Output:
```
Sentinel Policy Status
======================

Policy Root: /sentinel/policies

Profiles:
  dev    v1  (last modified: 2026-01-17 10:30:22)

Total: 1 policy parameter
```

### Test with AWS CLI

```bash
aws sts get-caller-identity --profile dev
```

If successful, you'll see your assumed role identity.

### Check Decision Logs

Decision logs are written to CloudWatch Logs by the Lambda TVM:

```bash
# View recent TVM logs
aws logs tail /aws/lambda/sentinel-tvm --follow
```

Logs include policy decisions, credential issuance, and device posture verification.

## Multi-Profile Setup

Bootstrap multiple profiles at once:

```bash
sentinel init bootstrap --profile dev --profile staging --profile prod
```

Access each profile through the TVM:

```bash
# Development
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws s3 ls

# Staging
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile staging -- aws s3 ls

# Production
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile prod -- aws s3 ls
```

**Tip:** Add shell aliases to simplify daily use:

```bash
# Add to ~/.bashrc or ~/.zshrc
alias sentinel-dev='sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev --'
alias sentinel-staging='sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile staging --'
alias sentinel-prod='sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile prod --'

# Then use:
sentinel-dev aws s3 ls
sentinel-prod terraform plan
```

## Enabling Approval Workflows

For sensitive profiles, require human approval:

```yaml
version: "1"
rules:
  - name: prod-requires-approval
    effect: require_approval
    conditions:
      profiles:
        - prod
    reason: Production access requires approval
```

See [Approval Workflows](approval-workflows.md) for complete setup.

## Enabling Break-Glass Access

For emergency access that bypasses normal policy:

```bash
sentinel breakglass \
  --profile prod \
  --reason-code incident \
  --justification "Production outage, need immediate access" \
  --breakglass-table sentinel-breakglass
```

See [Break-Glass Access](break-glass.md) for complete setup.

## Next Steps

- [Core Concepts](concepts.md) - Understand policy evaluation and effects
- [CLI Reference](commands.md) - Complete command reference
- [Policy Reference](policy-reference.md) - Full YAML schema documentation
- [Deployment](deployment.md) - Production deployment guide
