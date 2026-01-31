# Deployment Guide

Production setup for Sentinel including SSM, IAM, and multi-profile configuration.

## Overview

A production Sentinel deployment involves:

1. **SSM Parameter Store** - Policy storage
2. **IAM Policies** - Access control for Sentinel operations
3. **DynamoDB Tables** - Request and break-glass storage (optional)
4. **Trust Policies** - Enforcement (optional)
5. **Monitoring** - Logs and alerts

```
┌─────────────────────────────────────────────────────────────┐
│                        AWS Account                           │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌─────────────────┐    ┌─────────────────┐                 │
│  │  SSM Parameter  │    │   DynamoDB      │                 │
│  │  Store          │    │   Tables        │                 │
│  │                 │    │                 │                 │
│  │ /sentinel/      │    │ sentinel-       │                 │
│  │   policies/     │    │   requests      │                 │
│  │     dev         │    │ sentinel-       │                 │
│  │     staging     │    │   breakglass    │                 │
│  │     prod        │    │                 │                 │
│  └────────┬────────┘    └────────┬────────┘                 │
│           │                      │                           │
│           v                      v                           │
│  ┌─────────────────────────────────────────────┐            │
│  │              Sentinel CLI                    │            │
│  │                                              │            │
│  │  credentials | exec | request | breakglass  │            │
│  └─────────────────────────────────────────────┘            │
│                         │                                    │
│                         v                                    │
│  ┌─────────────────────────────────────────────┐            │
│  │              AWS STS                         │            │
│  │                                              │            │
│  │  AssumeRole with SourceIdentity             │            │
│  └─────────────────────────────────────────────┘            │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

## Lambda TVM Deployment

**Sentinel v1.22+ requires Lambda TVM for credential vending.**

### Deploy with Terraform

```bash
cd terraform/sentinel-tvm
terraform init
terraform apply -var="region=us-east-1"

export SENTINEL_TVM_URL=$(terraform output -raw api_endpoint)
```

See [Lambda TVM Deployment](../LAMBDA_TVM_DEPLOYMENT.md) for detailed setup.

### Required IAM Permissions

- **Lambda execution role** must assume protected roles
- **Clients** need `execute-api:Invoke` permission
- See deployment guide for complete IAM policies

## SSM Parameter Store Setup

### Bootstrap Command

Create SSM parameters for your profiles:

```bash
# Preview changes
sentinel init bootstrap \
  --profile dev \
  --profile staging \
  --profile prod \
  --plan

# Apply changes
sentinel init bootstrap \
  --profile dev \
  --profile staging \
  --profile prod \
  --yes

# Verify status
sentinel init status
```

### Parameter Structure

Bootstrap creates one SSM parameter per profile:

| Parameter Path | Content |
|---------------|---------|
| `/sentinel/policies/dev` | Access policy YAML for dev |
| `/sentinel/policies/staging` | Access policy YAML for staging |
| `/sentinel/policies/prod` | Access policy YAML for prod |

### Custom Policy Root

For multi-tenant or environment separation:

```bash
sentinel init bootstrap \
  --profile myapp \
  --policy-root /myorg/sentinel/policies
```

This creates `/myorg/sentinel/policies/myapp`.

### Updating Policies

Use the Sentinel CLI policy commands (v1.17+) for the recommended workflow:

```bash
# Download policy
sentinel policy pull prod -o policy.yaml

# Edit policy.yaml

# Validate locally (no AWS credentials needed)
sentinel policy validate policy.yaml

# Preview changes
sentinel policy diff prod policy.yaml

# Upload (with confirmation prompt)
sentinel policy push prod policy.yaml
```

For high-security deployments with policy signing (v1.18+):

```bash
# Push with KMS signature
sentinel policy push prod policy.yaml --sign --key-id alias/sentinel-signing
```

See [Policy Signing](../POLICY_SIGNING.md) for complete signing setup.

**Alternative: AWS CLI**

For environments without Sentinel installed:

```bash
# Download
aws ssm get-parameter \
  --name /sentinel/policies/prod \
  --query 'Parameter.Value' \
  --output text > policy.yaml

# Edit policy.yaml

# Upload
aws ssm put-parameter \
  --name /sentinel/policies/prod \
  --value file://policy.yaml \
  --type String \
  --overwrite
```

## IAM Policies

### SentinelPolicyReader

Attach to roles that read policies (Sentinel CLI users):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SentinelPolicyRead",
      "Effect": "Allow",
      "Action": [
        "ssm:GetParameter",
        "ssm:GetParameters",
        "ssm:GetParametersByPath"
      ],
      "Resource": [
        "arn:aws:ssm:*:*:parameter/sentinel/policies/*"
      ]
    }
  ]
}
```

### SentinelPolicyAdmin

Attach to roles that manage policies (CI/CD, admins):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SentinelPolicyAdmin",
      "Effect": "Allow",
      "Action": [
        "ssm:GetParameter",
        "ssm:GetParameters",
        "ssm:GetParametersByPath",
        "ssm:PutParameter",
        "ssm:DeleteParameter",
        "ssm:AddTagsToResource",
        "ssm:RemoveTagsFromResource"
      ],
      "Resource": [
        "arn:aws:ssm:*:*:parameter/sentinel/policies/*"
      ]
    }
  ]
}
```

### SentinelRequestsAccess

For approval workflow features:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SentinelRequestTable",
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:Query"
      ],
      "Resource": [
        "arn:aws:dynamodb:*:*:table/sentinel-requests",
        "arn:aws:dynamodb:*:*:table/sentinel-requests/index/*"
      ]
    }
  ]
}
```

### SentinelBreakGlassAccess

For break-glass features:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SentinelBreakGlassTable",
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:Query"
      ],
      "Resource": [
        "arn:aws:dynamodb:*:*:table/sentinel-breakglass",
        "arn:aws:dynamodb:*:*:table/sentinel-breakglass/index/*"
      ]
    }
  ]
}
```

### SentinelSessionsAccess

For server mode session tracking:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SentinelSessionsTable",
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:Query"
      ],
      "Resource": [
        "arn:aws:dynamodb:*:*:table/sentinel-sessions",
        "arn:aws:dynamodb:*:*:table/sentinel-sessions/index/*"
      ]
    }
  ]
}
```

### Restricting ARN Scope

For tighter security, specify region and account:

```json
"Resource": [
  "arn:aws:ssm:us-west-2:123456789012:parameter/sentinel/policies/*"
]
```

## DynamoDB Tables

### Requests Table

```bash
aws dynamodb create-table \
  --table-name sentinel-requests \
  --attribute-definitions \
    AttributeName=pk,AttributeType=S \
    AttributeName=sk,AttributeType=S \
    AttributeName=gsi1pk,AttributeType=S \
    AttributeName=gsi1sk,AttributeType=S \
  --key-schema \
    AttributeName=pk,KeyType=HASH \
    AttributeName=sk,KeyType=RANGE \
  --global-secondary-indexes \
    '[
      {
        "IndexName": "gsi1",
        "KeySchema": [
          {"AttributeName": "gsi1pk", "KeyType": "HASH"},
          {"AttributeName": "gsi1sk", "KeyType": "RANGE"}
        ],
        "Projection": {"ProjectionType": "ALL"}
      }
    ]' \
  --billing-mode PAY_PER_REQUEST \
  --sse-specification Enabled=true,SSEType=KMS
```

### Break-Glass Table

```bash
aws dynamodb create-table \
  --table-name sentinel-breakglass \
  --attribute-definitions \
    AttributeName=pk,AttributeType=S \
    AttributeName=sk,AttributeType=S \
    AttributeName=gsi1pk,AttributeType=S \
    AttributeName=gsi1sk,AttributeType=S \
  --key-schema \
    AttributeName=pk,KeyType=HASH \
    AttributeName=sk,KeyType=RANGE \
  --global-secondary-indexes \
    '[
      {
        "IndexName": "gsi1",
        "KeySchema": [
          {"AttributeName": "gsi1pk", "KeyType": "HASH"},
          {"AttributeName": "gsi1sk", "KeyType": "RANGE"}
        ],
        "Projection": {"ProjectionType": "ALL"}
      }
    ]' \
  --billing-mode PAY_PER_REQUEST \
  --sse-specification Enabled=true,SSEType=KMS
```

### Sessions Table (Server Mode)

For server mode with session tracking (`--session-table`):

```bash
aws dynamodb create-table \
  --table-name sentinel-sessions \
  --attribute-definitions \
    AttributeName=pk,AttributeType=S \
    AttributeName=sk,AttributeType=S \
    AttributeName=gsi1pk,AttributeType=S \
    AttributeName=gsi1sk,AttributeType=S \
  --key-schema \
    AttributeName=pk,KeyType=HASH \
    AttributeName=sk,KeyType=RANGE \
  --global-secondary-indexes \
    '[
      {
        "IndexName": "gsi1",
        "KeySchema": [
          {"AttributeName": "gsi1pk", "KeyType": "HASH"},
          {"AttributeName": "gsi1sk", "KeyType": "RANGE"}
        ],
        "Projection": {"ProjectionType": "ALL"}
      }
    ]' \
  --billing-mode PAY_PER_REQUEST \
  --sse-specification Enabled=true,SSEType=KMS
```

## Multi-Profile Configuration

> **Note:** In v1.22+, use `sentinel exec --remote-server` with Lambda TVM. The `credential_process` integration has been removed.

### Using sentinel exec

Set TVM URL once as an environment variable:

```bash
export SENTINEL_TVM_URL="https://YOUR-API-ID.execute-api.REGION.amazonaws.com"
```

Access each profile with the TVM:

```bash
# Development environment
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws s3 ls

# Staging environment
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile staging -- aws s3 ls

# Production environment
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile prod -- aws s3 ls
```

### Shell Aliases for Convenience

Add to `~/.bashrc` or `~/.zshrc`:

```bash
# Sentinel TVM URL
export SENTINEL_TVM_URL="https://YOUR-API-ID.execute-api.REGION.amazonaws.com"

# Profile aliases
alias sentinel-dev='sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev --'
alias sentinel-staging='sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile staging --'
alias sentinel-prod='sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile prod --'
```

Usage:

```bash
sentinel-dev aws s3 ls
sentinel-staging terraform plan
sentinel-prod kubectl get pods
```

### SDK Integration (No sentinel exec wrapper)

For direct SDK usage without the `sentinel exec` wrapper:

```bash
export AWS_CONTAINER_CREDENTIALS_FULL_URI="$SENTINEL_TVM_URL?profile=prod"

# AWS CLI auto-fetches from TVM
aws s3 ls

# boto3 auto-fetches from TVM
python app.py

# Terraform AWS provider auto-fetches from TVM
terraform apply
```

### Policy Configuration

TVM evaluates policies stored in SSM. The policy can contain rules for all profiles:

```yaml
version: "1"
rules:
  - name: dev-access
    effect: allow
    conditions:
      profiles: [dev]
      users: [alice, bob, charlie]

  - name: staging-access
    effect: allow
    conditions:
      profiles: [staging]
      users: [alice, bob]

  - name: prod-requires-approval
    effect: require_approval
    conditions:
      profiles: [prod]

  - name: default-deny
    effect: deny
    conditions: {}
```

## Trust Policy Enforcement

To make Sentinel mandatory (not just advisory), configure IAM trust policies.

### Generate Trust Policy

```bash
sentinel enforce generate trust-policy \
  --pattern=any-sentinel \
  --principal=arn:aws:iam::123456789012:root
```

### Apply to Role

```bash
aws iam update-assume-role-policy \
  --role-name ProductionRole \
  --policy-document file://trust-policy.json
```

### Verify Enforcement

```bash
sentinel enforce plan --role=arn:aws:iam::123456789012:role/ProductionRole
```

See [Enforcement Patterns](../ENFORCEMENT.md) for complete documentation.

## Production Checklist

### Infrastructure

- [ ] SSM parameters created for all profiles
- [ ] IAM policies attached to appropriate roles
- [ ] DynamoDB tables created (if using approval/break-glass/server mode)
- [ ] Logging directory exists and is writable

### Policies

- [ ] Access policies reviewed and tested
- [ ] Default deny rule present in all policies
- [ ] Approval policy configured (if using approval workflow)
- [ ] Break-glass policy configured (if using break-glass)
- [ ] Rate limit policy configured (if using break-glass)

### Security

- [ ] Trust policies enforced on sensitive roles
- [ ] SSM parameter access restricted to necessary roles
- [ ] DynamoDB access restricted to Sentinel operations
- [ ] Decision logs shipped to centralized logging

### Monitoring

- [ ] CloudWatch alarms on Sentinel errors
- [ ] Alert on break-glass invocations
- [ ] Dashboard for access request metrics
- [ ] Periodic audit of policy changes

### Documentation

- [ ] User guide distributed to team
- [ ] On-call runbook includes break-glass procedures
- [ ] Approver list documented and accessible

## Terraform Example

### SSM Parameters

```hcl
resource "aws_ssm_parameter" "sentinel_policy_dev" {
  name  = "/sentinel/policies/dev"
  type  = "String"
  value = file("${path.module}/policies/dev.yaml")
}

resource "aws_ssm_parameter" "sentinel_policy_prod" {
  name  = "/sentinel/policies/prod"
  type  = "String"
  value = file("${path.module}/policies/prod.yaml")
}
```

### IAM Policy

```hcl
resource "aws_iam_policy" "sentinel_reader" {
  name        = "SentinelPolicyReader"
  description = "Read access to Sentinel policies"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "SentinelPolicyRead"
        Effect = "Allow"
        Action = [
          "ssm:GetParameter",
          "ssm:GetParameters",
          "ssm:GetParametersByPath"
        ]
        Resource = [
          "arn:aws:ssm:*:*:parameter/sentinel/policies/*"
        ]
      }
    ]
  })
}
```

### DynamoDB Tables

```hcl
resource "aws_dynamodb_table" "sentinel_requests" {
  name         = "sentinel-requests"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  attribute {
    name = "gsi1pk"
    type = "S"
  }

  attribute {
    name = "gsi1sk"
    type = "S"
  }

  global_secondary_index {
    name            = "gsi1"
    hash_key        = "gsi1pk"
    range_key       = "gsi1sk"
    projection_type = "ALL"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.sentinel.arn  # Optional: use customer-managed CMK
  }
}

# For server mode session tracking
resource "aws_dynamodb_table" "sentinel_sessions" {
  name         = "sentinel-sessions"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  attribute {
    name = "gsi1pk"
    type = "S"
  }

  attribute {
    name = "gsi1sk"
    type = "S"
  }

  global_secondary_index {
    name            = "gsi1"
    hash_key        = "gsi1pk"
    range_key       = "gsi1sk"
    projection_type = "ALL"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.sentinel.arn  # Optional: use customer-managed CMK
  }
}
```

## Logging Setup

> **Note:** In v1.22+, credential vending happens through Lambda TVM. All decision logs are automatically sent to CloudWatch Logs.

### CloudWatch Logs (Lambda TVM)

Lambda TVM automatically logs all credential requests and policy decisions to CloudWatch Logs:

```bash
# View TVM logs
aws logs tail /aws/lambda/sentinel-tvm --follow

# Search for specific user
aws logs filter-log-events \
  --log-group-name /aws/lambda/sentinel-tvm \
  --filter-pattern "alice"

# Search for denials
aws logs filter-log-events \
  --log-group-name /aws/lambda/sentinel-tvm \
  --filter-pattern "DENY"
```

Log entries include:
- Timestamp
- Requester identity
- Profile requested
- Policy decision (ALLOW/DENY)
- Reason
- Source IP

### CloudWatch Logs

Ship logs to CloudWatch for centralized analysis:

```bash
# Install CloudWatch agent
# Configure to watch /var/log/sentinel/decisions.log
```

## Related Documentation

- [Assurance Guide](../ASSURANCE.md) - Verification and monitoring
- [Bootstrap Guide](../BOOTSTRAP.md) - Detailed SSM bootstrap documentation
- [CloudTrail Correlation](../CLOUDTRAIL.md) - Audit log integration
- [Commands Reference](commands.md) - CLI reference including policy commands
- [Device Posture](../DEVICE_POSTURE.md) - MDM integration for device trust
- [Enforcement Patterns](../ENFORCEMENT.md) - Trust policies and SCPs
- [Lambda TVM Deployment](../LAMBDA_TVM_DEPLOYMENT.md) - Server-side credential vending
- [Policy Signing](../POLICY_SIGNING.md) - KMS-based policy integrity
- [Security Hardening](../SECURITY_HARDENING.md) - v1.16+ security features
