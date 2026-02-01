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

// ==================== TASK 2: Template generation and round-trip validation tests ====================

// TestDetectConfigType_AllTypes verifies auto-detection for all 5 config types.
func TestDetectConfigType_AllTypes(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		expected ConfigType
	}{
		{
			name: "policy",
			content: `
version: "1"
rules:
  - name: test
    effect: allow
    conditions:
      profiles: [dev]
`,
			expected: ConfigTypePolicy,
		},
		{
			name: "approval",
			content: `
version: "1"
rules:
  - name: test
    approvers: [alice@example.com]
    profiles: [dev]
`,
			expected: ConfigTypeApproval,
		},
		{
			name: "breakglass",
			content: `
version: "1"
rules:
  - name: test
    users: [admin@example.com]
    allowed_reason_codes: [incident]
    profiles: [prod]
`,
			expected: ConfigTypeBreakGlass,
		},
		{
			name: "ratelimit_cooldown",
			content: `
version: "1"
rules:
  - name: test
    cooldown: 5m
    profiles: [prod]
`,
			expected: ConfigTypeRateLimit,
		},
		{
			name: "ratelimit_max_per_user",
			content: `
version: "1"
rules:
  - name: test
    max_per_user: 5
    profiles: [prod]
`,
			expected: ConfigTypeRateLimit,
		},
		{
			name: "bootstrap_policy_root",
			content: `
policy_root: /sentinel/policies
profiles:
  - name: dev
`,
			expected: ConfigTypeBootstrap,
		},
		{
			name: "bootstrap_profiles_only",
			content: `
profiles:
  - name: dev
  - name: staging
`,
			expected: ConfigTypeBootstrap,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detected := DetectConfigType([]byte(tt.content))
			if detected != tt.expected {
				t.Errorf("Expected %s, got %s", tt.expected, detected)
			}
		})
	}
}

// TestDetectConfigType_DefaultsToPolicy verifies fallback behavior.
func TestDetectConfigType_DefaultsToPolicy(t *testing.T) {
	// Ambiguous YAML that doesn't match any type
	content := []byte(`
key: value
other: data
`)

	detected := DetectConfigType(content)
	if detected != ConfigTypePolicy {
		t.Errorf("Expected default ConfigTypePolicy, got %s", detected)
	}
}

// TestDetectConfigType_InvalidYAML verifies fallback for invalid YAML.
func TestDetectConfigType_InvalidYAML(t *testing.T) {
	content := []byte(`{{{ not valid yaml`)

	detected := DetectConfigType(content)
	if detected != ConfigTypePolicy {
		t.Errorf("Expected default ConfigTypePolicy for invalid YAML, got %s", detected)
	}
}

// TestGenerateTemplate_Basic_Profiles verifies basic template generation.
func TestGenerateTemplate_Basic_Profiles(t *testing.T) {
	profiles := []string{"dev", "staging", "production"}

	output, err := GenerateTemplate(TemplateBasic, profiles, nil)
	if err != nil {
		t.Fatalf("GenerateTemplate failed: %v", err)
	}

	// Verify Policy output is non-empty and contains all profile names
	if output.Policy == "" {
		t.Error("Expected non-empty Policy output")
	}
	for _, profile := range profiles {
		if !strings.Contains(output.Policy, profile) {
			t.Errorf("Policy output missing profile: %s", profile)
		}
	}
	if !strings.Contains(output.Policy, "allow") {
		t.Error("Policy output missing 'allow' effect")
	}

	// Verify other outputs are empty for basic template
	if output.Approval != "" {
		t.Error("Expected empty Approval output for basic template")
	}
	if output.BreakGlass != "" {
		t.Error("Expected empty BreakGlass output for basic template")
	}
	if output.RateLimit != "" {
		t.Error("Expected empty RateLimit output for basic template")
	}
}

// TestGenerateTemplate_Approvals_UsersAndProfiles verifies approvals template generation.
func TestGenerateTemplate_Approvals_UsersAndProfiles(t *testing.T) {
	profiles := []string{"dev", "production"}
	users := []string{"alice@example.com", "bob@example.com"}

	output, err := GenerateTemplate(TemplateApprovals, profiles, users)
	if err != nil {
		t.Fatalf("GenerateTemplate failed: %v", err)
	}

	// Verify Policy contains require_approval effect
	if !strings.Contains(output.Policy, "require_approval") {
		t.Error("Policy output missing 'require_approval' effect")
	}

	// Verify Approval contains both user names as approvers
	for _, user := range users {
		if !strings.Contains(output.Approval, user) {
			t.Errorf("Approval output missing user: %s", user)
		}
	}

	// Verify Approval contains business hours (09:00, 17:00)
	if !strings.Contains(output.Approval, "09:00") {
		t.Error("Approval output missing business hours start (09:00)")
	}
	if !strings.Contains(output.Approval, "17:00") {
		t.Error("Approval output missing business hours end (17:00)")
	}

	// Verify BreakGlass and RateLimit are empty for approvals template
	if output.BreakGlass != "" {
		t.Error("Expected empty BreakGlass output for approvals template")
	}
	if output.RateLimit != "" {
		t.Error("Expected empty RateLimit output for approvals template")
	}
}

// TestGenerateTemplate_Full_AllSections verifies full template generation.
func TestGenerateTemplate_Full_AllSections(t *testing.T) {
	profiles := []string{"dev", "production"}
	users := []string{"admin@example.com", "oncall@example.com"}

	output, err := GenerateTemplate(TemplateFull, profiles, users)
	if err != nil {
		t.Fatalf("GenerateTemplate failed: %v", err)
	}

	// Verify all 4 outputs are non-empty
	if output.Policy == "" {
		t.Error("Expected non-empty Policy output for full template")
	}
	if output.Approval == "" {
		t.Error("Expected non-empty Approval output for full template")
	}
	if output.BreakGlass == "" {
		t.Error("Expected non-empty BreakGlass output for full template")
	}
	if output.RateLimit == "" {
		t.Error("Expected non-empty RateLimit output for full template")
	}

	// Verify BreakGlass contains reason codes
	if !strings.Contains(output.BreakGlass, "incident") {
		t.Error("BreakGlass output missing reason code 'incident'")
	}

	// Verify RateLimit contains quota_window
	if !strings.Contains(output.RateLimit, "quota_window") {
		t.Error("RateLimit output missing 'quota_window' field")
	}
}

// TestGenerateTemplate_RoundTrip_Basic verifies basic template passes validation.
func TestGenerateTemplate_RoundTrip_Basic(t *testing.T) {
	profiles := []string{"dev", "staging"}

	output, err := GenerateTemplate(TemplateBasic, profiles, nil)
	if err != nil {
		t.Fatalf("GenerateTemplate failed: %v", err)
	}

	// Extract YAML content (skip comment lines)
	content := []byte(stripComments(output.Policy))

	// Validate
	result := Validate(ConfigTypePolicy, content, "generated")
	if !result.Valid {
		t.Errorf("Generated basic template failed validation")
		for _, issue := range result.Issues {
			t.Logf("Issue: %s - %s", issue.Severity, issue.Message)
		}
	}
}

// TestGenerateTemplate_RoundTrip_Approvals verifies approvals template passes validation.
func TestGenerateTemplate_RoundTrip_Approvals(t *testing.T) {
	profiles := []string{"dev", "production"}
	users := []string{"alice@example.com"}

	output, err := GenerateTemplate(TemplateApprovals, profiles, users)
	if err != nil {
		t.Fatalf("GenerateTemplate failed: %v", err)
	}

	// Validate Policy output
	policyContent := []byte(stripComments(output.Policy))
	policyResult := Validate(ConfigTypePolicy, policyContent, "generated-policy")
	if !policyResult.Valid {
		t.Errorf("Generated approvals policy failed validation")
		for _, issue := range policyResult.Issues {
			t.Logf("Policy Issue: %s - %s", issue.Severity, issue.Message)
		}
	}

	// Validate Approval output
	approvalContent := []byte(stripComments(output.Approval))
	approvalResult := Validate(ConfigTypeApproval, approvalContent, "generated-approval")
	if !approvalResult.Valid {
		t.Errorf("Generated approval policy failed validation")
		for _, issue := range approvalResult.Issues {
			t.Logf("Approval Issue: %s - %s", issue.Severity, issue.Message)
		}
	}
}

// TestGenerateTemplate_RoundTrip_Full verifies full template passes validation.
func TestGenerateTemplate_RoundTrip_Full(t *testing.T) {
	profiles := []string{"production"}
	users := []string{"admin@example.com"}

	output, err := GenerateTemplate(TemplateFull, profiles, users)
	if err != nil {
		t.Fatalf("GenerateTemplate failed: %v", err)
	}

	// Validate all 4 outputs
	tests := []struct {
		name       string
		configType ConfigType
		content    string
	}{
		{"policy", ConfigTypePolicy, output.Policy},
		{"approval", ConfigTypeApproval, output.Approval},
		{"breakglass", ConfigTypeBreakGlass, output.BreakGlass},
		{"ratelimit", ConfigTypeRateLimit, output.RateLimit},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content := []byte(stripComments(tt.content))
			result := Validate(tt.configType, content, "generated-"+tt.name)
			if !result.Valid {
				t.Errorf("Generated %s config failed validation", tt.name)
				for _, issue := range result.Issues {
					t.Logf("%s Issue: %s - %s", tt.name, issue.Severity, issue.Message)
				}
			}
		})
	}
}

// TestGenerateTemplate_InvalidTemplateID verifies error for invalid template ID.
func TestGenerateTemplate_InvalidTemplateID(t *testing.T) {
	_, err := GenerateTemplate(TemplateID("bad"), []string{"dev"}, nil)
	if err == nil {
		t.Error("Expected error for invalid template ID")
	}
	if !strings.Contains(err.Error(), "invalid template ID") {
		t.Errorf("Expected 'invalid template ID' error, got: %v", err)
	}
}

// TestGenerateTemplate_NoProfiles verifies error for empty profiles.
func TestGenerateTemplate_NoProfiles(t *testing.T) {
	_, err := GenerateTemplate(TemplateBasic, []string{}, nil)
	if err == nil {
		t.Error("Expected error for empty profiles")
	}
	if !strings.Contains(err.Error(), "at least one profile") {
		t.Errorf("Expected 'at least one profile' error, got: %v", err)
	}
}

// TestGenerateTemplate_ApprovalsWithoutUsers verifies error for approvals without users.
func TestGenerateTemplate_ApprovalsWithoutUsers(t *testing.T) {
	_, err := GenerateTemplate(TemplateApprovals, []string{"dev"}, []string{})
	if err == nil {
		t.Error("Expected error for approvals template without users")
	}
	if !strings.Contains(err.Error(), "at least one user") {
		t.Errorf("Expected 'at least one user' error, got: %v", err)
	}
}

// TestGenerateTemplate_FullWithoutUsers verifies error for full without users.
func TestGenerateTemplate_FullWithoutUsers(t *testing.T) {
	_, err := GenerateTemplate(TemplateFull, []string{"dev"}, []string{})
	if err == nil {
		t.Error("Expected error for full template without users")
	}
	if !strings.Contains(err.Error(), "at least one user") {
		t.Errorf("Expected 'at least one user' error, got: %v", err)
	}
}
