# Quickstart

Get Sentinel running in 5 minutes.

Sentinel gates AWS credential issuance through policies stored in SSM Parameter Store.

## Prerequisites

- AWS credentials configured (SSO, IAM user, or environment variables)
- Go 1.25+ (for building from source)

## Install

```bash
go install github.com/byteness/aws-vault/v7/cmd/sentinel@latest
```

## Quick Setup

### Step 1: Deploy Lambda TVM

Deploy the Token Vending Machine (required for v1.22+):

```bash
cd terraform/sentinel-tvm
terraform init
terraform apply -var="region=us-east-1"

# Capture the TVM URL
export SENTINEL_TVM_URL=$(terraform output -raw api_gateway_url)
```

See [Lambda TVM Deployment](LAMBDA_TVM_DEPLOYMENT.md) for detailed setup.

### Step 2: Generate configs

```bash
sentinel config generate --template basic --profile dev
```

This outputs starter policy YAML. Save it locally or pipe to a file.

### Step 3: Bootstrap SSM parameters

```bash
sentinel init bootstrap --profile dev
```

This creates `/sentinel/policies/dev` in SSM Parameter Store.

### Step 4: Test it works

```bash
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws sts get-caller-identity
```

If successful, you'll see your AWS identity in the output.

## Alternative: Interactive Setup

For guided configuration:

```bash
sentinel init wizard
```

The wizard discovers your AWS profiles, helps you select features, and generates IAM policies.

## Optional: Set Up DynamoDB Tables

If you plan to use approval workflows, break-glass access, or server mode with session tracking, create the required DynamoDB tables:

### Approval Workflows

```bash
# Preview what will be created
sentinel init approvals --plan --region us-east-1

# Create the approval requests table
sentinel init approvals --region us-east-1
```

### Break-Glass Emergency Access

```bash
sentinel init breakglass --region us-east-1
```

### Server Mode Session Tracking

```bash
sentinel init sessions --region us-east-1
```

### All Tables at Once

Use the unified bootstrap command with `--with-*` flags:

```bash
sentinel init bootstrap --profile dev \
  --with-approvals \
  --with-breakglass \
  --with-sessions \
  --region us-east-1
```

Or use `--all` to enable all optional infrastructure:

```bash
sentinel init bootstrap --profile dev --all --region us-east-1
```

### Generate IAM Policies

Each init command can generate the required IAM policy:

```bash
sentinel init approvals --generate-iam --region us-east-1
```

### Check Infrastructure Status

View the status of your Sentinel deployment including DynamoDB tables:

```bash
sentinel init status --check-tables --region us-east-1
```

## Verify Permissions

Check your IAM permissions are sufficient:

```bash
sentinel permissions check --auto-detect
```

## Daily Usage

For daily use, set the TVM URL once in your environment:

```bash
# Add to ~/.bashrc or ~/.zshrc:
export SENTINEL_TVM_URL="https://YOUR-API-ID.execute-api.us-east-1.amazonaws.com"
```

Then use sentinel exec for commands:

```bash
# Execute a single command
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws s3 ls

# Or start an interactive shell
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- bash
```

**Note:** Shell function generation for TVM mode is planned for a future release.

## Advanced Features

### Policy Signing (Optional)

For production environments, enable KMS-based policy signing to ensure policy integrity:

```bash
# Sign a policy with KMS
sentinel policy sign --kms-key-id alias/sentinel-policy-signing \
  --input policy.yaml --output policy.yaml.sig

# Verify signature before loading
sentinel policy verify --kms-key-id alias/sentinel-policy-signing \
  --input policy.yaml --signature policy.yaml.sig
```

See [Policy Signing Guide](POLICY_SIGNING.md) for KMS key setup and integration.

### Device Posture (Optional)

The Lambda TVM can verify device security state before issuing credentials. Configure MDM integration (Jamf Pro or Microsoft Intune) in the TVM deployment.

Device posture is automatically checked when the TVM is configured with an MDM provider and policies include device conditions.

See [Device Posture Guide](DEVICE_POSTURE.md) for MDM integration.

## What's Next

- [Getting Started Guide](guide/getting-started.md) - Full setup walkthrough
- [Policy Reference](guide/policy-reference.md) - YAML schema documentation
- [Permissions Reference](PERMISSIONS.md) - Complete IAM requirements
- [CLI Reference](guide/commands.md) - All commands and flags
