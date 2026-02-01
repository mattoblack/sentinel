package config

import (
	"strings"
	"testing"
)

// E2E tests for config validation across all 5 config types and template generation.
// These tests validate the full validate/generate workflows.

// ==================== TASK 1: Config validation tests for all 5 config types ====================

// TestValidate_ValidPolicy verifies validation accepts well-formed policy.
func TestValidate_ValidPolicy(t *testing.T) {
	content := []byte(`
version: "1"
rules:
  - name: allow-dev
    effect: allow
    conditions:
      profiles:
        - dev
        - staging
    reason: Allow access to dev and staging
`)

	result := Validate(ConfigTypePolicy, content, "test-policy.yaml")

	if !result.Valid {
		t.Errorf("Expected valid=true, got valid=false")
	}

	// Check for error-severity issues
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError {
			t.Errorf("Unexpected error issue: %s", issue.Message)
		}
	}
}

// TestValidate_ValidApproval verifies validation accepts well-formed approval policy.
func TestValidate_ValidApproval(t *testing.T) {
	content := []byte(`
version: "1"
rules:
  - name: approval-rule
    profiles:
      - production
    approvers:
      - alice@example.com
      - bob@example.com
    auto_approve:
      time:
        days: [monday, tuesday, wednesday, thursday, friday]
        hours:
          start: "09:00"
          end: "17:00"
        timezone: UTC
      max_duration: 1h
`)

	result := Validate(ConfigTypeApproval, content, "test-approval.yaml")

	if !result.Valid {
		t.Errorf("Expected valid=true, got valid=false")
		for _, issue := range result.Issues {
			t.Logf("Issue: %s - %s", issue.Severity, issue.Message)
		}
	}

	// Check for error-severity issues
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError {
			t.Errorf("Unexpected error issue: %s", issue.Message)
		}
	}
}

// TestValidate_ValidBreakGlass verifies validation accepts well-formed break-glass policy.
func TestValidate_ValidBreakGlass(t *testing.T) {
	content := []byte(`
version: "1"
rules:
  - name: emergency-access
    profiles:
      - production
    users:
      - oncall@example.com
    allowed_reason_codes:
      - incident
      - security
    max_duration: 1h
`)

	result := Validate(ConfigTypeBreakGlass, content, "test-breakglass.yaml")

	if !result.Valid {
		t.Errorf("Expected valid=true, got valid=false")
		for _, issue := range result.Issues {
			t.Logf("Issue: %s - %s", issue.Severity, issue.Message)
		}
	}

	// Check for error-severity issues
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError {
			t.Errorf("Unexpected error issue: %s", issue.Message)
		}
	}
}

// TestValidate_ValidRateLimit verifies validation accepts well-formed rate limit policy.
func TestValidate_ValidRateLimit(t *testing.T) {
	content := []byte(`
version: "1"
rules:
  - name: rate-limits
    profiles:
      - production
    cooldown: 30m
    max_per_user: 5
    max_per_profile: 20
    quota_window: 24h
`)

	result := Validate(ConfigTypeRateLimit, content, "test-ratelimit.yaml")

	if !result.Valid {
		t.Errorf("Expected valid=true, got valid=false")
		for _, issue := range result.Issues {
			t.Logf("Issue: %s - %s", issue.Severity, issue.Message)
		}
	}

	// Check for error-severity issues
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError {
			t.Errorf("Unexpected error issue: %s", issue.Message)
		}
	}
}

// TestValidate_ValidBootstrap verifies validation accepts well-formed bootstrap config.
func TestValidate_ValidBootstrap(t *testing.T) {
	content := []byte(`
policy_root: /sentinel/policies
profiles:
  - name: dev
  - name: staging
  - name: production
`)

	result := Validate(ConfigTypeBootstrap, content, "test-bootstrap.yaml")

	if !result.Valid {
		t.Errorf("Expected valid=true, got valid=false")
		for _, issue := range result.Issues {
			t.Logf("Issue: %s - %s", issue.Severity, issue.Message)
		}
	}

	// Check for error-severity issues
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError {
			t.Errorf("Unexpected error issue: %s", issue.Message)
		}
	}
}

// TestValidate_InvalidPolicy_EmptyRules verifies policy rejects empty rules.
func TestValidate_InvalidPolicy_EmptyRules(t *testing.T) {
	content := []byte(`
version: "1"
rules: []
`)

	result := Validate(ConfigTypePolicy, content, "test-policy.yaml")

	if result.Valid {
		t.Errorf("Expected valid=false for empty rules, got valid=true")
	}

	// Check for error about at least one rule
	foundError := false
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError && strings.Contains(issue.Message, "at least one rule") {
			foundError = true
			break
		}
	}
	if !foundError {
		t.Errorf("Expected error about 'at least one rule', got issues: %+v", result.Issues)
	}
}

// TestValidate_InvalidPolicy_MissingName verifies policy rejects rule without name.
func TestValidate_InvalidPolicy_MissingName(t *testing.T) {
	content := []byte(`
version: "1"
rules:
  - effect: allow
    conditions:
      profiles:
        - dev
`)

	result := Validate(ConfigTypePolicy, content, "test-policy.yaml")

	if result.Valid {
		t.Errorf("Expected valid=false for missing name, got valid=true")
	}

	// Check for error about name
	foundError := false
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError && strings.Contains(strings.ToLower(issue.Message), "name") {
			foundError = true
			break
		}
	}
	if !foundError {
		t.Errorf("Expected error mentioning 'name', got issues: %+v", result.Issues)
	}
}

// TestValidate_InvalidApproval_NoApprovers verifies approval rejects rule without approvers.
func TestValidate_InvalidApproval_NoApprovers(t *testing.T) {
	content := []byte(`
version: "1"
rules:
  - name: test-approval
    profiles:
      - production
    approvers: []
`)

	result := Validate(ConfigTypeApproval, content, "test-approval.yaml")

	if result.Valid {
		t.Errorf("Expected valid=false for no approvers, got valid=true")
	}

	// Check for error about approver
	foundError := false
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError && strings.Contains(strings.ToLower(issue.Message), "approver") {
			foundError = true
			break
		}
	}
	if !foundError {
		t.Errorf("Expected error mentioning 'approver', got issues: %+v", result.Issues)
	}
}

// TestValidate_InvalidBreakGlass_NoUsers verifies break-glass rejects rule without users.
func TestValidate_InvalidBreakGlass_NoUsers(t *testing.T) {
	content := []byte(`
version: "1"
rules:
  - name: test-breakglass
    profiles:
      - production
    users: []
    allowed_reason_codes:
      - incident
`)

	result := Validate(ConfigTypeBreakGlass, content, "test-breakglass.yaml")

	if result.Valid {
		t.Errorf("Expected valid=false for no users, got valid=true")
	}

	// Check for error about user
	foundError := false
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError && strings.Contains(strings.ToLower(issue.Message), "user") {
			foundError = true
			break
		}
	}
	if !foundError {
		t.Errorf("Expected error mentioning 'user', got issues: %+v", result.Issues)
	}
}

// TestValidate_InvalidRateLimit_NoLimits verifies rate limit rejects rule without any limit.
func TestValidate_InvalidRateLimit_NoLimits(t *testing.T) {
	content := []byte(`
version: "1"
rules:
  - name: test-ratelimit
    profiles:
      - production
`)

	result := Validate(ConfigTypeRateLimit, content, "test-ratelimit.yaml")

	if result.Valid {
		t.Errorf("Expected valid=false for no limits, got valid=true")
	}

	// Check for error about at least one limit
	foundError := false
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError && strings.Contains(strings.ToLower(issue.Message), "at least one limit") {
			foundError = true
			break
		}
	}
	if !foundError {
		t.Errorf("Expected error about 'at least one limit', got issues: %+v", result.Issues)
	}
}

// TestValidate_InvalidBootstrap_EmptyPolicyRoot verifies bootstrap rejects empty policy_root.
func TestValidate_InvalidBootstrap_EmptyPolicyRoot(t *testing.T) {
	content := []byte(`
policy_root: ""
profiles:
  - name: dev
`)

	result := Validate(ConfigTypeBootstrap, content, "test-bootstrap.yaml")

	if result.Valid {
		t.Errorf("Expected valid=false for empty policy_root, got valid=true")
	}

	// Check for error about policy_root
	foundError := false
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError && strings.Contains(strings.ToLower(issue.Message), "policy_root") {
			foundError = true
			break
		}
	}
	if !foundError {
		t.Errorf("Expected error about 'policy_root', got issues: %+v", result.Issues)
	}
}

// TestValidate_EmptyContent verifies validation rejects empty content.
func TestValidate_EmptyContent(t *testing.T) {
	configTypes := []ConfigType{
		ConfigTypePolicy,
		ConfigTypeApproval,
		ConfigTypeBreakGlass,
		ConfigTypeRateLimit,
		ConfigTypeBootstrap,
	}

	for _, ct := range configTypes {
		t.Run(string(ct), func(t *testing.T) {
			result := Validate(ct, []byte{}, "test.yaml")

			if result.Valid {
				t.Errorf("Expected valid=false for empty content, got valid=true")
			}

			// Check for error about empty configuration
			foundError := false
			for _, issue := range result.Issues {
				if issue.Severity == SeverityError && strings.Contains(strings.ToLower(issue.Message), "empty configuration") {
					foundError = true
					break
				}
			}
			if !foundError {
				t.Errorf("Expected error about 'empty configuration', got issues: %+v", result.Issues)
			}
		})
	}
}

// TestValidate_MalformedYAML verifies validation rejects malformed YAML.
func TestValidate_MalformedYAML(t *testing.T) {
	malformed := []byte(`{{{ not yaml`)

	configTypes := []ConfigType{
		ConfigTypePolicy,
		ConfigTypeApproval,
		ConfigTypeBreakGlass,
		ConfigTypeRateLimit,
		ConfigTypeBootstrap,
	}

	for _, ct := range configTypes {
		t.Run(string(ct), func(t *testing.T) {
			result := Validate(ct, malformed, "test.yaml")

			if result.Valid {
				t.Errorf("Expected valid=false for malformed YAML, got valid=true")
			}

			// Check for error about YAML parse error
			foundError := false
			for _, issue := range result.Issues {
				if issue.Severity == SeverityError && strings.Contains(strings.ToLower(issue.Message), "yaml parse error") {
					foundError = true
					break
				}
			}
			if !foundError {
				t.Errorf("Expected error about 'YAML parse error', got issues: %+v", result.Issues)
			}
		})
	}
}

// TestValidate_UnknownConfigType verifies validation rejects unknown config type.
func TestValidate_UnknownConfigType(t *testing.T) {
	content := []byte(`version: "1"`)

	result := Validate(ConfigType("invalid"), content, "test.yaml")

	if result.Valid {
		t.Errorf("Expected valid=false for unknown config type, got valid=true")
	}

	// Check for error about unknown config type with suggestion
	foundError := false
	foundSuggestion := false
	for _, issue := range result.Issues {
		if issue.Severity == SeverityError {
			if strings.Contains(strings.ToLower(issue.Message), "unknown config type") {
				foundError = true
			}
			if strings.Contains(strings.ToLower(issue.Suggestion), "use one of") {
				foundSuggestion = true
			}
		}
	}
	if !foundError {
		t.Errorf("Expected error about 'unknown config type', got issues: %+v", result.Issues)
	}
	if !foundSuggestion {
		t.Errorf("Expected suggestion listing valid types, got issues: %+v", result.Issues)
	}
}

// TestValidate_PolicyWarnings_EmptyProfiles verifies warning for policy with no profile conditions.
func TestValidate_PolicyWarnings_EmptyProfiles(t *testing.T) {
	// Note: A rule with completely empty conditions is a validation error.
	// We test a rule with time condition but no profiles/users (matches all identities in that time).
	content := []byte(`
version: "1"
rules:
  - name: allow-business-hours
    effect: allow
    conditions:
      time:
        days: [monday, tuesday, wednesday, thursday, friday]
        hours:
          start: "09:00"
          end: "17:00"
        timezone: UTC
`)

	result := Validate(ConfigTypePolicy, content, "test-policy.yaml")

	// Should be valid (time condition is present)
	if !result.Valid {
		t.Errorf("Expected valid=true, got valid=false")
	}

	// Check for warning about matching all requests
	foundWarning := false
	for _, issue := range result.Issues {
		if issue.Severity == SeverityWarning && strings.Contains(strings.ToLower(issue.Message), "matches all requests") {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Errorf("Expected warning about 'matches all requests', got issues: %+v", result.Issues)
	}
}

// TestValidate_ApprovalWarnings_WildcardProfiles verifies warning for approval with no profiles.
func TestValidate_ApprovalWarnings_WildcardProfiles(t *testing.T) {
	content := []byte(`
version: "1"
rules:
  - name: approval-all
    profiles: []
    approvers:
      - admin@example.com
`)

	result := Validate(ConfigTypeApproval, content, "test-approval.yaml")

	// Should be valid (approvers present)
	if !result.Valid {
		t.Errorf("Expected valid=true, got valid=false")
	}

	// Check for warning about applies to all profiles
	foundWarning := false
	for _, issue := range result.Issues {
		if issue.Severity == SeverityWarning && strings.Contains(strings.ToLower(issue.Message), "applies to all profiles") {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Errorf("Expected warning about 'applies to all profiles', got issues: %+v", result.Issues)
	}
}

// TestValidate_BreakGlassWarnings_NoReasonCodes verifies warning for break-glass with empty reason codes.
func TestValidate_BreakGlassWarnings_NoReasonCodes(t *testing.T) {
	content := []byte(`
version: "1"
rules:
  - name: emergency-all-reasons
    profiles:
      - production
    users:
      - oncall@example.com
    allowed_reason_codes: []
`)

	result := Validate(ConfigTypeBreakGlass, content, "test-breakglass.yaml")

	// Should be valid (users present, empty reason codes is documented wildcard)
	if !result.Valid {
		t.Errorf("Expected valid=true, got valid=false")
	}

	// Check for warning about accepts all reason codes
	foundWarning := false
	for _, issue := range result.Issues {
		if issue.Severity == SeverityWarning && strings.Contains(strings.ToLower(issue.Message), "accepts all reason codes") {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Errorf("Expected warning about 'accepts all reason codes', got issues: %+v", result.Issues)
	}
}

// Note: TestResultSummary_Compute already exists in types_test.go
