# Documentation Update Status (v1.22 TVM-Only)

This document tracks the migration of Sentinel documentation from v1.21 (classic mode) to v1.22 (TVM-only).

## ✅ Completed Updates

### 1. docs/QUICKSTART.md
- ✅ Added Step 1: Deploy Lambda TVM
- ✅ Updated Step 3 (now Step 4) to use `--remote-server`
- ✅ Removed `credential_process` section (not yet supported)
- ✅ Updated Daily Usage section with TVM URL pattern
- ✅ Updated Advanced Features (removed outdated exec examples)

### 2. docs/guide/getting-started.md
- ✅ Added Step 1: Deploy Lambda TVM with terraform instructions
- ✅ Updated Quick Start steps to use `--remote-server`
- ✅ Replaced "Using sentinel exec" section with TVM flow
- ✅ Updated "Using credential_process" to "SDK Integration"
- ✅ Updated decision logs section to reference CloudWatch
- ✅ Updated Multi-Profile Setup with shell aliases

## ⚠️ Needs Updating

### High Priority

#### docs/guide/commands.md
Status: **NOT UPDATED**
Issues:
- Still documents `sentinel credentials` command (removed in v1.22)
- Still shows `--policy-parameter` flag
- Still shows `--server` flag for CLI server mode
- Needs complete rewrite of exec command section

#### docs/guide/deployment.md
Status: **NOT UPDATED**
Issues:
- 12 references to `credential_process` with old syntax
- Multiple `--policy-parameter` examples
- Needs TVM deployment section

#### docs/guide/policy-reference.md
Status: **NOT UPDATED**
Issues:
- References `require_server` effect (classic server mode)
- Shows `sentinel credentials` in examples
- Needs clarification that server effects now mean "TVM mode"

### Medium Priority

#### docs/guide/approval-workflows.md
Status: **NOT UPDATED**
Issues:
- Uses `credential_process` with old syntax
- Needs update to show TVM integration

#### docs/guide/troubleshooting.md
Status: **NOT UPDATED**
Issues:
- Troubleshoots `--server` flag issues
- Needs TVM troubleshooting section

#### docs/PERMISSIONS.md
Status: **NOT UPDATED**
Issues:
- References removed `sentinel credentials` command
- Needs TVM-specific permission examples

### Low Priority

#### docs/ASSURANCE.md
Status: **NOT UPDATED**
Issues:
- One reference to old credential_process syntax

#### docs/SCP_REFERENCE.md
Status: **NOT UPDATED**
Issues:
- Example uses `sentinel credentials`

## 📚 Reference Documents (Already Correct)

These documents already reflect v1.22 TVM-only mode:

- ✅ **docs/TVM_MIGRATION.md** - Migration guide from v1.21 to v1.22
- ✅ **docs/LAMBDA_TVM_DEPLOYMENT.md** - TVM deployment instructions
- ✅ **docs/LAMBDA_TVM_TESTING.md** - TVM testing guide
- ✅ **docs/LAMBDA_TVM_SCP.md** - SCP patterns for TVM enforcement
- ✅ **docs/LAMBDA_TVM_COSTS.md** - Cost analysis
- ✅ **docs/CHANGELOG.md** - Documents the removal of credentials command
- ✅ **README.md** - Already updated for TVM-only mode (lines 79-80)

## Summary Statistics

| Category | Count |
|----------|-------|
| Files Updated | 2 |
| Files Needing Update | 8 |
| Total `sentinel credentials` references | ~20 |
| Total `--policy-parameter` references | ~35 |
| Total `--server` references | ~10 |

## Recommended Next Steps

1. **Update docs/guide/commands.md** - This is the CLI reference, most critical
2. **Update docs/guide/deployment.md** - Production deployment patterns
3. **Update docs/guide/policy-reference.md** - Policy syntax reference
4. **Update remaining guide docs** - Workflows and troubleshooting

## Migration Pattern

When updating docs, follow this pattern:

### Before (v1.21 - Classic Mode)
```bash
# Removed - no longer works
sentinel credentials --profile prod --policy-parameter /sentinel/policies/prod

# Removed - no longer works
sentinel exec --profile prod --policy-parameter /sentinel/policies/prod

# Removed - no longer works
sentinel exec --server --profile prod --policy-parameter /sentinel/policies/prod
```

### After (v1.22 - TVM Only)
```bash
# Required - TVM mode
sentinel exec --remote-server "$SENTINEL_TVM_URL" --profile prod -- aws s3 ls

# Or set container credentials directly
export AWS_CONTAINER_CREDENTIALS_FULL_URI="$SENTINEL_TVM_URL?profile=prod"
aws s3 ls
```

### credential_process Status

`credential_process` is **not yet implemented** in v1.22. Remove all references for now.

Planned for future: A TVM-aware credential_process that proxies to the Lambda TVM.

---

*Generated: 2026-01-28*
*Updated by: Claude Code*
