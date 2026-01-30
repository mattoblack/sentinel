# Security

## Reporting Security Issues

If you discover a security vulnerability in Sentinel, please report it by:

1. **GitHub Security Advisory**: Open a private security advisory on [GitHub](https://github.com/byteness/aws-vault/security/advisories/new)
2. **Email**: Contact the maintainers directly at security@byteness.io

Please do not disclose security vulnerabilities publicly until they have been addressed.

## Security Advisories

### SENTINEL-2026-001: Policy Bypass via OS Username (Fixed in v1.7.1)

**Severity**: Critical
**Affected Versions**: v1.0.0 - v1.7.0
**Fixed Version**: v1.7.1

#### Summary

Sentinel versions prior to v1.7.1 used the local OS username (`os/user.Current()`) for policy evaluation instead of the AWS-authenticated identity. This allowed policy bypass through local user impersonation.

#### Impact

An attacker with local access could:
- Bypass user-based policy restrictions by running Sentinel as a different local user
- Invoke break-glass emergency access as unauthorized users
- Approve requests as unauthorized approvers
- Submit requests with spoofed requester identity

#### Root Cause

The credential issuance flow called `user.Current()` to get the username for policy evaluation. This returned the local OS username (e.g., from `/etc/passwd` on Linux) rather than the AWS-authenticated identity from STS GetCallerIdentity.

#### Fix

v1.7.1 replaces all `user.Current()` calls with `identity.GetAWSUsername()`, which:
1. Calls STS GetCallerIdentity to get the authenticated ARN
2. Parses the ARN to extract the username (IAM user name, assumed-role session name, etc.)
3. Sanitizes the username for policy matching

#### Affected Commands

- `sentinel credentials` - Policy evaluation for credential issuance
- `sentinel exec` - Policy evaluation for command execution
- `sentinel breakglass` - Authorization check for emergency access
- `sentinel breakglass-close` - Closer identity verification
- `sentinel breakglass-list` - User filtering
- `sentinel approve` - Approver identity verification
- `sentinel deny` - Denier identity verification
- `sentinel request` - Requester identity
- `sentinel list` - User filtering

#### Remediation

Upgrade to Sentinel v1.7.1 or later:

```bash
go install github.com/byteness/aws-vault/v7/cmd/sentinel@v1.7.1
```

#### Verification

After upgrading, verify the fix with:

```bash
# Should display your AWS identity, not OS username
sentinel whoami
```

The output should show your AWS ARN and the extracted policy username based on your AWS credentials.

#### Timeline

- 2026-01-18: Vulnerability identified during security review
- 2026-01-19: Fix developed and tested
- 2026-01-19: v1.7.1 released with fix

## v1.16 Security Hardening

Version 1.16 addresses findings from a comprehensive security audit with the following improvements:

### Timing Attack Mitigation (Phase 113)

Bearer token comparisons in credential servers now use `crypto/subtle.ConstantTimeCompare()` instead of direct string comparison, preventing timing-based oracle attacks.

**Affected Components:**
- Sentinel credential server (`sentinel/server.go`)
- ECS credential server (`server/ecsserver.go`)

### Secrets Management (Phase 114)

MDM API tokens migrated from environment variables to AWS Secrets Manager with client-side caching:

- **Cache TTL**: 1 hour (optimized for Lambda cold start patterns)
- **Backward Compatible**: Environment variable fallback with deprecation warning
- **Interface-based**: `SecretsLoader` interface enables testing and future extension

### CI/CD Security Scanning (Phase 115)

Automated security scanning integrated into CI/CD pipeline:

| Tool | Coverage | Schedule |
|------|----------|----------|
| govulncheck | Go vulnerability database | PR, Push, Weekly |
| gosec | Static application security testing | PR, Push, Weekly |
| Trivy | Container/filesystem scanning | PR, Push, Weekly |

### DynamoDB Encryption (Phase 116)

All DynamoDB tables use AWS-managed KMS encryption:

- Approval requests table
- Break-glass events table
- Server sessions table

### API Rate Limiting (Phase 117)

Rate limiting protects credential endpoints from abuse:

| Endpoint | Default Limit | Key |
|----------|---------------|-----|
| Lambda TVM | 100 req/min | IAM User ARN |
| Credential Server | 100 req/min | Remote Address |

Rate limit responses include RFC 7231 compliant `Retry-After` header.

### Error Sanitization (Phase 119)

All credential endpoints sanitize error responses to prevent information leakage:

- **Pattern**: Log detailed errors internally, return generic messages to clients
- **Preserved**: Rate limit retry-after and policy deny reasons (intentional user-facing)
- **Protected**: SSM paths, ARN parsing errors, MDM provider failures, credential retrieval errors

### Security Regression Tests

Comprehensive security regression tests validate:

- Timing-safe token comparison (AST verification)
- Rate limiter bypass resistance (concurrent access tests)
- Error message sanitization (no internal details leaked)
- Memory bounds on rate limiters

Run security tests locally:

```bash
go test ./... -run Security
```

## Threat Model

### The Core Security Principle

Sentinel's security model is built on a fundamental insight:

```
Local machine compromised?
├── Attacker can read env vars
├── Attacker can read process memory
├── Attacker can keylog your SSO
└── You're compromised for THAT session

BUT...

Lambda TVM checks things the client CAN'T fake:
├── SSO identity → AWS STS verified, not client
├── Device posture → Lambda calls MDM API directly
├── Time restrictions → Lambda's clock, not yours
├── IP/Geo restrictions → Lambda sees real source IP
├── Policy evaluation → SSM, locked by SCP
└── NONE OF THIS CAN BE FAKED BY CLIENT
```

**The Win:** Policy enforcement is server-side. An attacker can't bypass time windows, device compliance, or IP restrictions even if they compromise your machine.

### What Sentinel Protects Against

#### ✓ Malicious Admin (Insider Threat)

```
Without Sentinel:
├── Admin has IAM access
├── Creates long-lived access keys
├── Uses whenever, wherever
├── No audit trail of WHY
└── "I needed them for testing" 🤷

With Sentinel TVM:
├── Admin calls TVM
├── Lambda: "It's 3am, policy denies (time window)"
├── Lambda: "Your device isn't MDM-compliant"
├── Lambda: "Source IP is from Russia, blocked"
├── Admin: Can't fake any of these checks
└── Forced to follow policy or no credentials
```

**Defense:** Server-side policy evaluation prevents admins from bypassing time, device, or geo restrictions.

#### ✓ Stolen SSO Session

```
Without Sentinel:
├── Attacker has SSO session
├── Gets AWS creds directly via STS
├── Uses from any device, any time
└── You find out in CloudTrail... eventually

With Sentinel TVM:
├── Attacker has SSO session
├── Calls TVM
├── Lambda: "Device ID doesn't match enrolled devices"
├── Lambda: "MDM reports device not enrolled"
├── Lambda: "Geo anomaly: usual location US, now Russia"
├── DENIED
└── Attacker has session but can't get credentials
```

**Defense:** Device binding and posture verification prevent stolen sessions from being used on different devices.

#### ✓ Policy Bypass Attempts

```
Without Sentinel:
├── Developer wants prod access
├── Policy says "business hours only"
├── Developer: Creates IAM access key
├── Developer: Uses key at midnight
└── Policy bypassed

With Sentinel TVM:
├── Developer wants prod access at midnight
├── Calls TVM
├── Lambda: "Policy denies (outside business hours)"
├── Developer: Can't fake Lambda's clock
└── Policy enforced, no bypass possible
```

**Defense:** Lambda evaluates policy using its own clock and environment, not client-provided values.

#### ✓ Credential Theft Risk Reduction

```
Without Sentinel:
├── Long-lived IAM keys in ~/.aws/credentials
├── Malware on laptop
├── Reads credential file
├── Exfiltrates to attacker
├── Attacker uses from anywhere, indefinitely
└── Game over

With Sentinel TVM:
├── No stored credentials (TVM issues on-demand)
├── Malware on laptop
├── Reads... nothing (no static credentials)
├── Has to call TVM for each credential request
├── Lambda: "Device shows malware detected (MDM)"
├── Lambda: "Unusual access pattern detected"
├── DENIED + alert triggered
└── Malware can't get credentials to exfiltrate
```

**Defense:** No long-lived credentials to steal. Short-lived credentials (15 min) limit blast radius. Device posture can detect compromised machines.

### What Sentinel Does NOT Protect Against

#### ✗ Local Machine Compromise (Active Session)

If an attacker compromises your machine **while you have active credentials**, they can:
- Read credentials from process memory
- Read AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY environment variables
- Use credentials until they expire (max 15 minutes for TVM)

**Why this is acceptable:**
- Credentials expire quickly (15 min vs. years for IAM keys)
- SourceIdentity stamps every action with your identity for audit
- Device posture can detect compromise and block future requests
- This is the "you're compromised for THAT session" scenario

**Mitigation:**
- Short credential TTL limits window of exposure
- Device posture verification can detect malware
- Real-time session revocation (`sentinel server-sessions revoke`)
- CloudTrail + SourceIdentity provides audit trail

#### ✗ AWS Account Root Compromise

If an attacker gains AWS root account access, they can:
- Disable Sentinel Lambda TVM
- Modify SSM policies
- Remove SCP enforcement

**Mitigation:**
- Protect root account with MFA and limited access
- Use AWS Organizations SCP to restrict root actions
- Monitor root account usage with CloudTrail alarms

#### ✗ Lambda Function Compromise

If an attacker compromises the Lambda TVM function itself:
- They control the policy enforcement logic
- They can issue credentials bypassing policy

**Mitigation:**
- Lambda execution role follows least privilege
- Lambda code is immutable (deploy-only, not editable)
- CloudWatch Logs capture all TVM requests
- SCP can restrict Lambda function modifications

### The Honest Security Model

```
What client can fake:
├── Local files
├── Local env vars
├── Local processes
├── System clock
└── Anything on YOUR machine

What client CAN'T fake:
├── SSO identity (AWS STS verifies)
├── MDM compliance (Lambda asks Intune/Jamf directly)
├── Time (Lambda's clock)
├── IP/Geo (Lambda sees real source IP)
├── Policy (SSM, locked by SCP)
├── Device attestation (TPM signature verification)
└── Anything the LAMBDA checks
```

**The One-Liner:** "Yes, local machine security is imperfect. The win is: Lambda checks things the client can't fake. Policy is enforced server-side, not hoped-for client-side."

### Defense in Depth

Sentinel provides security through multiple layers:

```
Layer 1: Client-side (helpful but bypassable if machine compromised)
├── No stored credentials (TVM issues on-demand)
├── Short TTL (15 min max)
└── SourceIdentity stamping

Layer 2: Lambda TVM (unfakeable by client)
├── SSO identity verification via AWS STS
├── Device posture via MDM API
├── Time-based restrictions
├── IP/Geo restrictions
├── Policy evaluation from SSM
└── Real-time session tracking

Layer 3: AWS-native enforcement (organization-wide)
├── IAM trust policies require SourceIdentity
├── SCP blocks direct AssumeRole
├── SCP locks policy modifications
└── CloudTrail captures all actions

Layer 4: Detection & Response
├── CloudTrail correlation (SourceIdentity)
├── Session compliance auditing
├── Untracked session detection
└── Real-time revocation
```

**Key Insight:** We don't claim "unhackable." We claim "unfakeable at the policy layer." That's the win.

### Comparison: Traditional IAM Keys vs Sentinel TVM

| Threat | IAM Access Keys | Sentinel TVM |
|--------|----------------|--------------|
| Stolen credentials | ✗ Works indefinitely | ✓ Expires in 15 min, device-bound |
| Policy bypass | ✗ No enforcement | ✓ Server-side policy, unfakeable |
| After-hours access | ✗ Works 24/7 | ✓ Time windows enforced |
| Compromised device | ✗ Works from anywhere | ✓ MDM can block non-compliant device |
| Geo anomaly | ✗ No detection | ✓ IP restrictions enforced |
| Audit trail | Partial (CloudTrail only) | Complete (decision logs + CloudTrail) |
| Revocation | ✗ Manual key rotation | ✓ Real-time session revocation |

**Bottom Line:** Sentinel doesn't make machines unhackable. It makes policy enforcement unfakeable. That's 100x better than static IAM keys.

## Security Best Practices

### Trust Model

**Sentinel Access = Full Command Execution Trust**

Users with Sentinel access can execute any command with vended AWS credentials via `sentinel exec`. This is an intentional design - Sentinel controls **which credentials** users can obtain through policy evaluation, not **what commands** they run with those credentials.

```bash
# These are all permitted once policy grants credential access:
sentinel exec --profile prod -- aws s3 ls
sentinel exec --profile prod -- terraform apply
sentinel exec --profile prod -- bash dangerous-script.sh
sentinel exec --profile prod -- rm -rf /
```

**Security boundaries:**
- ✅ **Policy engine controls**: Which profiles users can access, when, and under what conditions
- ✅ **IAM permissions control**: What the vended credentials can do in AWS
- ❌ **Sentinel does NOT control**: Which local commands/tools users run with credentials

**Implication:** Grant Sentinel access only to users you trust with the full scope of the profile's IAM permissions. If you don't trust a user to run arbitrary commands, don't grant them Sentinel access to that profile.

**Alternative approaches for restricted environments:**
- Use IAM permission boundaries on the vended credentials themselves
- Deploy separate Sentinel instances with different policy scopes
- Use break-glass/approval workflows for sensitive profiles

### Policy Configuration

1. **Principle of Least Privilege**: Configure policies to grant minimum necessary access
2. **Time-bounded Access**: Use time windows to restrict access to business hours
3. **Approval Requirements**: Require approval for sensitive profiles
4. **Break-glass Controls**: Configure rate limits and notifications for emergency access

### IAM Trust Policies

Enforce SourceIdentity requirements on IAM roles to ensure all sessions are created through Sentinel:

```json
{
  "Condition": {
    "StringLike": {
      "sts:SourceIdentity": "sentinel:*"
    }
  }
}
```

See [ENFORCEMENT.md](ENFORCEMENT.md) for trust policy patterns.

### Audit and Monitoring

1. **Enable Decision Logging**: Configure `--log-file` for all Sentinel commands
2. **CloudTrail Integration**: Correlate Sentinel logs with CloudTrail events
3. **Session Verification**: Use `sentinel audit verify` to detect unmanaged sessions
4. **Drift Detection**: Enable `--require-sentinel` flag for compliance checks

### Deployment Security

1. **SSM Parameter Store**: Store policies in SSM with appropriate IAM permissions
2. **DynamoDB Encryption**: Enable encryption at rest for approval/break-glass tables
3. **SNS Notifications**: Configure immediate alerts for break-glass events
4. **IAM Boundaries**: Use permission boundaries to limit Sentinel's AWS access

### Security Scanning

Sentinel integrates with multiple security scanning tools for comprehensive coverage:

1. **CI/CD Integration**: All PRs are automatically scanned for vulnerabilities before merge
2. **Weekly Scheduled Scans**: Automated weekly scans catch newly disclosed vulnerabilities
3. **GitHub Security Tab**: View all security alerts at the [GitHub Security tab](https://github.com/byteness/aws-vault/security)
4. **Local Scanning**: Run `govulncheck ./...` to scan locally before committing

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.16.x  | :white_check_mark: |
| 1.15.x  | :x:                |
| 1.14.x  | :x:                |
| < 1.14  | :x:                |

Security updates are provided for the latest minor version only. Users are encouraged to upgrade to the latest version.

## Dependency Security

### Automated Scanning

Sentinel uses automated security scanning in CI/CD to continuously monitor for vulnerabilities:

| Tool | Trigger | Purpose |
|------|---------|---------|
| [govulncheck](.github/workflows/govulncheck.yml) | PR, Push, Weekly | Go vulnerability database scanning |
| [gosec](.github/workflows/goseccheck.yml) | PR, Push, Weekly | Static application security testing (SAST) |
| [Trivy](.github/workflows/trivy-scan.yml) | PR, Push, Weekly | Container and filesystem vulnerability scanning |

All security scan results are uploaded to GitHub Security tab for centralized vulnerability tracking.

### Last Audit

**Date**: 2026-01-26
**Result**: Clean - no vulnerabilities found
**govulncheck**: All dependencies at patched versions

### Dependency Sources

All direct dependencies in `go.mod` are:

- **Trusted Sources**: Official AWS SDK, established Go standard library extensions, and vetted community libraries
- **Actively Maintained**: All dependencies have commits within the last 12 months
- **Security Patched**: Free of known vulnerabilities as of the last audit date

Key security-relevant dependencies:

| Package | Current Version | Notes |
|---------|-----------------|-------|
| golang.org/x/crypto | v0.47.0 | Patched against SSH vulnerabilities (>= v0.45.0 required) |
| github.com/aws/aws-sdk-go-v2 | v1.41.x | Official AWS SDK, regularly updated |
| github.com/aws/aws-lambda-go | v1.47.0 | Official AWS Lambda runtime |

### Local Vulnerability Scanning

Developers can run local vulnerability scans:

```bash
# Install govulncheck
go install golang.org/x/vuln/cmd/govulncheck@latest

# Scan the codebase
govulncheck ./...
```

### Reporting Dependency Vulnerabilities

If you discover a vulnerability in a Sentinel dependency, please:

1. Check if the dependency has a newer patched version available
2. Report via [GitHub Security Advisory](https://github.com/byteness/aws-vault/security/advisories/new) if it affects Sentinel
3. For upstream vulnerabilities, also report to the dependency maintainer
