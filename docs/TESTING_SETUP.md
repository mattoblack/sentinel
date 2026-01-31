# Sentinel v1.22 Testing Setup Guide

Quick reference for setting up your environment before testing Sentinel commands.

---

## ⚠️ Admin Testing Permissions

**WARNING: This is a full ADMIN policy for testing ALL Sentinel commands. Normal users should NOT have these permissions!**

### What This Policy Allows:
- ✅ Modify policies in SSM Parameter Store
- ✅ Create/delete DynamoDB tables
- ✅ Assume ANY role in the account
- ✅ Read CloudTrail events
- ✅ View IAM role trust policies
- ✅ Push/pull/modify Sentinel policies

### Why You Need This for Testing:
You're testing **administrative commands** like:
- `sentinel init bootstrap` (creates SSM parameters)
- `sentinel policy push` (modifies policies)
- `sentinel init approvals/breakglass/sessions` (creates DynamoDB tables)
- `sentinel enforce plan` (reads IAM roles)
- `sentinel audit verify` (reads CloudTrail)

### Admin Testing IAM Policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SentinelAdminSSM",
      "Effect": "Allow",
      "Action": [
        "ssm:GetParameter",
        "ssm:GetParameters",
        "ssm:GetParametersByPath",
        "ssm:PutParameter",
        "ssm:DeleteParameter",
        "ssm:AddTagsToResource",
        "ssm:RemoveTagsFromResource",
        "ssm:DescribeParameters"
      ],
      "Resource": "arn:aws:ssm:*:*:parameter/sentinel/*"
    },
    {
      "Sid": "SentinelAdminDynamoDB",
      "Effect": "Allow",
      "Action": [
        "dynamodb:CreateTable",
        "dynamodb:DescribeTable",
        "dynamodb:PutItem",
        "dynamodb:GetItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "dynamodb:DescribeTimeToLive",
        "dynamodb:UpdateTimeToLive"
      ],
      "Resource": [
        "arn:aws:dynamodb:*:*:table/sentinel-requests",
        "arn:aws:dynamodb:*:*:table/sentinel-requests/*",
        "arn:aws:dynamodb:*:*:table/sentinel-breakglass",
        "arn:aws:dynamodb:*:*:table/sentinel-breakglass/*",
        "arn:aws:dynamodb:*:*:table/sentinel-sessions",
        "arn:aws:dynamodb:*:*:table/sentinel-sessions/*"
      ]
    },
    {
      "Sid": "SentinelAdminSTSAssumeAnyRole",
      "Effect": "Allow",
      "Action": [
        "sts:AssumeRole",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:RequestedRegion": ["us-east-1", "us-west-2"]
        }
      }
    },
    {
      "Sid": "SentinelAdminAudit",
      "Effect": "Allow",
      "Action": [
        "cloudtrail:LookupEvents",
        "logs:FilterLogEvents",
        "logs:DescribeLogStreams",
        "logs:GetLogEvents",
        "logs:StartQuery",
        "logs:GetQueryResults"
      ],
      "Resource": "*"
    },
    {
      "Sid": "SentinelAdminIAMRead",
      "Effect": "Allow",
      "Action": [
        "iam:GetRole",
        "iam:ListRoles",
        "iam:GetUser",
        "iam:ListUsers"
      ],
      "Resource": "*"
    },
    {
      "Sid": "SentinelAdminTVMInvoke",
      "Effect": "Allow",
      "Action": "execute-api:Invoke",
      "Resource": "arn:aws:execute-api:*:*:*"
    },
    {
      "Sid": "SentinelAdminKMS",
      "Effect": "Allow",
      "Action": [
        "kms:Sign",
        "kms:Verify",
        "kms:DescribeKey"
      ],
      "Resource": "arn:aws:kms:*:*:key/*",
      "Condition": {
        "StringLike": {
          "kms:RequestAlias": "alias/sentinel*"
        }
      }
    }
  ]
}
```

### 🔒 Normal User Permissions (What Most Users Should Have)

Normal users accessing credentials via TVM only need:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SentinelTVMClientAccess",
      "Effect": "Allow",
      "Action": "execute-api:Invoke",
      "Resource": "arn:aws:execute-api:REGION:ACCOUNT:API_ID/*"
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

**That's it!** Normal users should NOT have:
- ❌ SSM permissions (policies managed by admins)
- ❌ DynamoDB write permissions (requests managed by system)
- ❌ Direct AssumeRole permissions (credentials vended by TVM)
- ❌ CloudTrail read permissions (auditing is admin function)

### 📋 Permission Scope Summary

| User Type | Commands They Can Run | What They CAN'T Do |
|-----------|----------------------|-------------------|
| **Normal User** | `sentinel exec`, `sentinel whoami`, `sentinel request` | Modify policies, bootstrap, create tables |
| **Admin/Tester** | ALL commands | Nothing - full access |

---

## 🔑 AWS SSO Setup (Choosing the Right Permission Set)

### Check Your Available SSO Profiles

```bash
# List all configured profiles
cat ~/.aws/config | grep "^\[profile"

# Or use AWS CLI
aws configure list-profiles
```

**Expected output:**
```
[profile sso-admin]
[profile sso-dev]
[profile sso-readonly]
```

### Understanding Your SSO Profiles

Each profile in `~/.aws/config` maps to an SSO permission set. Example:

```ini
[profile sso-admin]
sso_start_url = https://my-company.awsapps.com/start
sso_region = us-east-1
sso_account_id = 123456789012
sso_role_name = SentinelAdministrator    # <-- This is your permission set
region = us-east-1

[profile sso-dev]
sso_start_url = https://my-company.awsapps.com/start
sso_region = us-east-1
sso_account_id = 123456789012
sso_role_name = SentinelDeveloper        # <-- Different permission set
region = us-east-1
```

### For Testing: Use Admin Permission Set

```bash
# 1. Login to SSO with admin profile
aws sso login --profile sso-admin

# 2. Set as default for this session
export AWS_PROFILE=sso-admin

# 3. Verify you're using the right permission set
aws sts get-caller-identity
```

**Expected output should show:**
```json
{
  "UserId": "AROA...:your.email@company.com",
  "Account": "123456789012",
  "Arn": "arn:aws:sts::123456789012:assumed-role/SentinelAdministrator/your.email@company.com"
}
```

**Look for:** The role name should be `SentinelAdministrator` or similar admin role.

### Verify You Have Admin Permissions

```bash
# Test SSM write (admin only)
aws ssm put-parameter \
  --name /sentinel/test/permission-check \
  --value "testing" \
  --type String \
  --region us-east-1 2>&1 && echo "✅ Admin SSM write works" || echo "❌ No admin access"

# Clean up test
aws ssm delete-parameter \
  --name /sentinel/test/permission-check \
  --region us-east-1 2>/dev/null

# Test DynamoDB (admin only)
aws dynamodb describe-table \
  --table-name sentinel-requests \
  --region us-east-1 2>&1 | grep -q "TableName" && echo "✅ Admin DynamoDB read works" || echo "❌ No admin access"
```

### Switch Between Permission Sets

```bash
# For admin commands (policy management, bootstrap)
export AWS_PROFILE=sso-admin
sentinel init bootstrap --profile dev

# For normal user testing (credential access)
export AWS_PROFILE=sso-dev
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws s3 ls

# Or use --profile flag directly
aws sso login --profile sso-admin
sentinel --aws-profile sso-admin init status
```

### If You Don't Have an Admin Permission Set

Contact your AWS administrator to:

1. **Create a Sentinel Admin Permission Set** with the policy from this doc
2. **Assign it to your SSO user** for the testing account
3. **Add profile to your `~/.aws/config`:**

```bash
# Add this to ~/.aws/config
cat >> ~/.aws/config << 'EOF'

[profile sso-sentinel-admin]
sso_start_url = https://YOUR-COMPANY.awsapps.com/start
sso_region = us-east-1
sso_account_id = YOUR_ACCOUNT_ID
sso_role_name = SentinelAdministrator
region = us-east-1
EOF
```

4. **Login and test:**

```bash
aws sso login --profile sso-sentinel-admin
export AWS_PROFILE=sso-sentinel-admin
sentinel whoami
```

### Common SSO Issues

#### Issue: "Token has expired"

```bash
# Re-login to SSO
aws sso login --profile sso-admin

# Verify it worked
aws sts get-caller-identity
```

#### Issue: "Which profile should I use?"

Use this decision tree:

```
Are you running admin commands? (bootstrap, policy push, init approvals)
├─ YES → Use sso-admin (or equivalent admin permission set)
└─ NO → Use sso-dev (or regular user permission set)
```

#### Issue: "I have multiple accounts"

```bash
# Check which account you're in
aws sts get-caller-identity --query Account --output text

# Should match your testing account
# If wrong account, switch profiles:
export AWS_PROFILE=sso-admin-testing-account
```

### Environment Setup for SSO Testing

```bash
# Add to ~/.zshrc or ~/.bashrc
# SSO Admin profile (for Sentinel testing)
export AWS_PROFILE_SENTINEL_ADMIN="sso-admin"
export AWS_PROFILE_SENTINEL_USER="sso-dev"

# Helper functions
sentinel-admin() {
    AWS_PROFILE=$AWS_PROFILE_SENTINEL_ADMIN sentinel "$@"
}

sentinel-user() {
    AWS_PROFILE=$AWS_PROFILE_SENTINEL_USER sentinel "$@"
}

# Usage:
# sentinel-admin init bootstrap --profile dev
# sentinel-user exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws s3 ls
```

### Quick SSO Checklist

Before testing, verify:

- [ ] You have an admin permission set assigned in AWS SSO
- [ ] Your `~/.aws/config` has a profile for that permission set
- [ ] You've logged in: `aws sso login --profile sso-admin`
- [ ] You've set the profile: `export AWS_PROFILE=sso-admin`
- [ ] You can see the admin role: `aws sts get-caller-identity | grep SentinelAdministrator`
- [ ] Admin commands work: `aws ssm describe-parameters | grep sentinel`

---

## 🚀 Pre-Flight Checklist

### 1. Check Your AWS Identity

```bash
# Verify you have AWS credentials configured
aws sts get-caller-identity

# Check what Sentinel sees you as
sentinel whoami
```

**Expected output:**
- Your AWS account ID
- Your IAM username/role
- Policy username that will match policy rules

---

### 2. Check Existing Infrastructure

```bash
# Check if policies already exist in SSM
sentinel init status

# Expected: List of profiles with versions and timestamps
# If empty: You need to bootstrap
```

**If you see policies:**
```
Policy Parameters (/sentinel/policies):
  dev        v3  (2026-01-15 14:30:22)
  staging    v1  (2026-01-15 14:30:25)
  prod       v5  (2026-01-16 09:15:00)
```

---

### 3. Pull and Review Existing Policies

```bash
# Pull each policy to review
sentinel policy pull dev -o dev-policy.yaml
sentinel policy pull staging -o staging-policy.yaml
sentinel policy pull prod -o prod-policy.yaml

# Review the policies
cat dev-policy.yaml
```

**What to check:**
- Does your username appear in any rules?
- What profiles can you access?
- Are there time restrictions?
- What effects are used (allow, deny, require_approval)?

---

### 4. Set Up TVM URL (v1.22 Required)

```bash
# Check if TVM is deployed
echo $SENTINEL_TVM_URL

# If empty, check if TVM exists in AWS
aws apigatewayv2 get-apis --region us-east-1 --query "Items[?Name=='sentinel-tvm'].ApiEndpoint" --output text

# If you got a URL, use it:
export SENTINEL_TVM_URL="<url-from-above>"

# If no URL (TVM not deployed), deploy with Terraform:
cd terraform/sentinel-tvm
terraform init
terraform apply -var="region=us-east-1"

# After successful apply, get the URL:
export SENTINEL_TVM_URL=$(terraform output -raw api_endpoint)

# Add to your shell profile for persistence
echo "export SENTINEL_TVM_URL=\"$SENTINEL_TVM_URL\"" >> ~/.zshrc
```

---

### 5. Test Basic TVM Connectivity

```bash
# Test if TVM is reachable
curl -I "$SENTINEL_TVM_URL"

# Expected: HTTP 401 or 403 (needs auth, which is good)
# Bad: Connection refused, timeout, DNS errors

# Test actual credential request (should work if policy allows)
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws sts get-caller-identity
```

**Possible outcomes:**
- ✅ **Success** - Returns your identity, you're ready to test
- ❌ **IAM_AUTH_REQUIRED** - Your AWS credentials aren't valid
- ❌ **POLICY_DENY** - Policy doesn't allow you access to this profile
- ❌ **MISSING_PROFILE** - Profile doesn't exist in SSM

---

### 6. Check DynamoDB Tables (Optional Features)

```bash
# Check if approval workflow table exists
aws dynamodb describe-table --table-name sentinel-requests --region us-east-1 2>/dev/null && echo "✓ Approvals table exists"

# Check if break-glass table exists
aws dynamodb describe-table --table-name sentinel-breakglass --region us-east-1 2>/dev/null && echo "✓ Break-glass table exists"

# Check if session tracking table exists
aws dynamodb describe-table --table-name sentinel-sessions --region us-east-1 2>/dev/null && echo "✓ Sessions table exists"
```

**If missing, create them:**
```bash
sentinel init approvals --region us-east-1 --yes
sentinel init breakglass --region us-east-1 --yes
sentinel init sessions --region us-east-1 --yes
```

---

### 7. Verify Permissions

```bash
# Check what permissions you have
sentinel permissions check --auto-detect

# Expected: List of permissions with ✓ or ✗
# If failures: You need additional IAM permissions
```

---

## 🎯 Quick Start Testing Scenarios

### Scenario A: Fresh Install (No Policies Yet)

```bash
# 1. Bootstrap your first profile
sentinel init bootstrap --profile dev --yes

# 2. Pull the generated policy
sentinel policy pull dev -o dev-policy.yaml

# 3. Edit policy to allow yourself
cat > dev-policy.yaml << 'EOF'
version: "1"
rules:
  - name: allow-me
    effect: allow
    conditions:
      profiles: [dev]
      users: [YOUR_USERNAME]  # Replace with output from: sentinel whoami
    reason: Testing access
EOF

# 4. Push the policy back
sentinel policy push dev dev-policy.yaml

# 5. Test access
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws s3 ls
```

---

### Scenario B: Existing Policies (Production-like)

```bash
# 1. Review what you can access
sentinel init status

# 2. Pull all policies
for profile in $(sentinel init status --json | jq -r '.policies[].name'); do
  echo "Pulling $profile..."
  sentinel policy pull "$profile" -o "${profile}-policy.yaml"
done

# 3. Check which profiles allow you
for f in *-policy.yaml; do
  profile="${f%-policy.yaml}"
  echo "=== $profile ==="
  grep -A5 "users:" "$f" | head -6
done

# 4. Test allowed profiles
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- echo "Dev access works"
```

---

## 📋 Environment Variables Checklist

Create a `.envrc` or add to your shell profile:

```bash
# Required for v1.22
export SENTINEL_TVM_URL="https://YOUR-API-ID.execute-api.REGION.amazonaws.com"

# Optional convenience
export SENTINEL_REGION="us-east-1"
export SENTINEL_REQUEST_TABLE="sentinel-requests"
export SENTINEL_BREAKGLASS_TABLE="sentinel-breakglass"
export SENTINEL_SESSION_TABLE="sentinel-sessions"

# AWS Profile for Sentinel operations (bootstrapping, policy management)
export AWS_PROFILE="admin"  # Profile with Sentinel admin permissions
```

---

## 🔍 Troubleshooting Pre-Flight Issues

### Issue: "command not found: sentinel"

```bash
# Check if binary exists
ls -la ./sentinel-cli

# Run from current directory
./sentinel-cli whoami

# Or install to PATH
sudo cp ./sentinel-cli /usr/local/bin/sentinel
```

---

### Issue: "No credentials configured"

```bash
# Option 1: Use AWS SSO
aws sso login --profile YOUR_PROFILE
export AWS_PROFILE=YOUR_PROFILE

# Option 2: Use aws-vault
aws-vault exec YOUR_PROFILE -- sentinel whoami

# Option 3: Set environment variables
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."
```

---

### Issue: "Policy not found in SSM"

```bash
# List all SSM parameters
aws ssm describe-parameters --region us-east-1 | grep sentinel

# Check specific policy
aws ssm get-parameter --name /sentinel/policies/dev --region us-east-1

# If missing, bootstrap
sentinel init bootstrap --profile dev --region us-east-1
```

---

### Issue: "TVM returns 403 Forbidden"

```bash
# Check your IAM permissions
aws iam get-user

# You need execute-api:Invoke permission
# Example policy needed:
cat << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "execute-api:Invoke",
    "Resource": "arn:aws:execute-api:REGION:ACCOUNT:API_ID/*"
  }]
}
EOF
```

---

## ✅ Ready to Test Checklist

Before running the command walkthrough, verify:

- [ ] `sentinel whoami` works
- [ ] `sentinel init status` shows at least one policy
- [ ] `$SENTINEL_TVM_URL` is set
- [ ] `sentinel policy pull PROFILE -o test.yaml` works
- [ ] You can read at least one policy file and see your username
- [ ] Basic TVM test works: `sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- echo "hello"`

**If all ✅, you're ready to proceed with command testing!**

---

## 🔐 After Testing: Switch to Normal User Permissions

**IMPORTANT:** Once you've finished testing administrative commands:

### 1. Remove Admin Policy from Your User

```bash
# If using IAM user
aws iam detach-user-policy \
  --user-name YOUR_USERNAME \
  --policy-arn arn:aws:iam::ACCOUNT:policy/SentinelAdminTesting

# If using IAM role (assumed via aws-vault or similar)
aws iam detach-role-policy \
  --role-name YOUR_ROLE \
  --policy-arn arn:aws:iam::ACCOUNT:policy/SentinelAdminTesting
```

### 2. Attach Normal User Policy

```bash
# Attach the minimal TVM client policy
aws iam attach-user-policy \
  --user-name YOUR_USERNAME \
  --policy-arn arn:aws:iam::ACCOUNT:policy/SentinelTVMClient
```

### 3. Verify Reduced Permissions

```bash
# This should still work (normal user access)
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws s3 ls

# These should now fail (admin only)
sentinel policy push dev test-policy.yaml  # Should fail: Access Denied
sentinel init bootstrap --profile test     # Should fail: Access Denied
```

### 4. Day-to-Day Usage (Normal Users)

After setup, normal users only need:

```bash
# Set TVM URL once
export SENTINEL_TVM_URL="https://YOUR-API-ID.execute-api.REGION.amazonaws.com"

# Daily usage - just request credentials
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws s3 ls
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile prod -- terraform plan

# Request approval if needed
sentinel request --profile prod --justification "Deploy fix for #1234" --request-table sentinel-requests
```

**Policy modifications should only be done by designated Sentinel administrators.**

---

## 🎯 Role Separation Best Practices

| Role | IAM Policy | What They Do | Who Should Have It |
|------|-----------|--------------|-------------------|
| **Sentinel Admin** | Full admin policy above | Bootstrap, modify policies, create tables | 1-2 platform team members |
| **Sentinel Approver** | TVM client + DynamoDB write | Approve/deny access requests | Team leads, on-call engineers |
| **Normal User** | TVM client only | Request and use credentials | All developers |

**Principle of Least Privilege:** Most users should NEVER have SSM write or direct AssumeRole permissions!

---

## 📝 Quick Reference Commands

```bash
# Identity
sentinel whoami

# Infrastructure status
sentinel init status

# Pull all policies for review
for p in dev staging prod; do sentinel policy pull $p -o $p.yaml 2>/dev/null; done

# Test TVM access
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile dev -- aws sts get-caller-identity

# Check logs if something fails
aws logs tail /aws/lambda/sentinel-tvm --follow
```

---

**Next Step:** Once pre-flight is ✅, proceed to [Command Walkthrough Checklist](#) for systematic testing.
