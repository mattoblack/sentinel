package enforce

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// ============================================================================
// Integration Tests for enforce plan (Advisor.AnalyzeRoles)
// ============================================================================

func TestIntegration_Plan_FullEnforcement(t *testing.T) {
	// Pattern A trust policy with sentinel:* requirement
	trustPolicy := `{
		"Version": "2012-10-17",
		"Statement": [{
			"Sid": "AllowSentinelAccess",
			"Effect": "Allow",
			"Principal": {"AWS": "arn:aws:iam::123456789012:root"},
			"Action": "sts:AssumeRole",
			"Condition": {
				"StringLike": {
					"sts:SourceIdentity": "sentinel:*"
				}
			}
		}]
	}`

	client := &mockIAMClient{
		getRoleFunc: func(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
			// Trust policy must be URL-encoded (matching real IAM API behavior)
			return &iam.GetRoleOutput{
				Role: &types.Role{
					RoleName:                 params.RoleName,
					Arn:                      aws.String("arn:aws:iam::123456789012:role/FullEnforcedRole"),
					AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy)),
				},
			}, nil
		},
	}

	advisor := NewAdvisorWithClient(client)
	results, err := advisor.AnalyzeRoles(context.Background(), []string{
		"arn:aws:iam::123456789012:role/FullEnforcedRole",
	})

	if err != nil {
		t.Fatalf("AnalyzeRoles failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	result := results[0]
	if result.Error != "" {
		t.Fatalf("unexpected error in result: %v", result.Error)
	}
	if result.RoleName != "FullEnforcedRole" {
		t.Errorf("RoleName = %q, want %q", result.RoleName, "FullEnforcedRole")
	}
	if result.Analysis == nil {
		t.Fatal("Analysis is nil")
	}
	if result.Analysis.Status != EnforcementStatusFull {
		t.Errorf("Status = %q, want %q", result.Analysis.Status, EnforcementStatusFull)
	}
	if result.Analysis.Level != EnforcementLevelTrustPolicy {
		t.Errorf("Level = %q, want %q", result.Analysis.Level, EnforcementLevelTrustPolicy)
	}
	if !result.Analysis.HasSourceIdentityCondition {
		t.Error("expected HasSourceIdentityCondition to be true")
	}
}

func TestIntegration_Plan_PartialEnforcement(t *testing.T) {
	// Pattern C trust policy (Sentinel + legacy principal)
	trustPolicy := `{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Sid": "AllowSentinelAccess",
				"Effect": "Allow",
				"Principal": {"AWS": "arn:aws:iam::123456789012:root"},
				"Action": "sts:AssumeRole",
				"Condition": {
					"StringLike": {
						"sts:SourceIdentity": "sentinel:*"
					}
				}
			},
			{
				"Sid": "AllowLegacyAccess",
				"Effect": "Allow",
				"Principal": {"AWS": "arn:aws:iam::123456789012:role/LegacyServiceRole"},
				"Action": "sts:AssumeRole"
			}
		]
	}`

	client := &mockIAMClient{
		getRoleFunc: func(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
			return &iam.GetRoleOutput{
				Role: &types.Role{
					RoleName:                 params.RoleName,
					Arn:                      aws.String("arn:aws:iam::123456789012:role/MigrationRole"),
					AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy)),
				},
			}, nil
		},
	}

	advisor := NewAdvisorWithClient(client)
	results, err := advisor.AnalyzeRoles(context.Background(), []string{
		"arn:aws:iam::123456789012:role/MigrationRole",
	})

	if err != nil {
		t.Fatalf("AnalyzeRoles failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	result := results[0]
	if result.Error != "" {
		t.Fatalf("unexpected error in result: %v", result.Error)
	}
	if result.Analysis == nil {
		t.Fatal("Analysis is nil")
	}
	if result.Analysis.Status != EnforcementStatusPartial {
		t.Errorf("Status = %q, want %q", result.Analysis.Status, EnforcementStatusPartial)
	}
	if !result.Analysis.HasSourceIdentityCondition {
		t.Error("expected HasSourceIdentityCondition to be true")
	}
	if len(result.Analysis.Issues) == 0 {
		t.Error("expected issues for partial enforcement (mixed statements)")
	}
	if len(result.Analysis.Recommendations) == 0 {
		t.Error("expected recommendations for partial enforcement")
	}
}

func TestIntegration_Plan_NoEnforcement(t *testing.T) {
	// Basic trust policy without SourceIdentity condition
	trustPolicy := `{
		"Version": "2012-10-17",
		"Statement": [{
			"Effect": "Allow",
			"Principal": {"AWS": "arn:aws:iam::123456789012:root"},
			"Action": "sts:AssumeRole"
		}]
	}`

	client := &mockIAMClient{
		getRoleFunc: func(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
			return &iam.GetRoleOutput{
				Role: &types.Role{
					RoleName:                 params.RoleName,
					Arn:                      aws.String("arn:aws:iam::123456789012:role/LegacyRole"),
					AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicy)),
				},
			}, nil
		},
	}

	advisor := NewAdvisorWithClient(client)
	results, err := advisor.AnalyzeRoles(context.Background(), []string{
		"arn:aws:iam::123456789012:role/LegacyRole",
	})

	if err != nil {
		t.Fatalf("AnalyzeRoles failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	result := results[0]
	if result.Error != "" {
		t.Fatalf("unexpected error in result: %v", result.Error)
	}
	if result.Analysis == nil {
		t.Fatal("Analysis is nil")
	}
	if result.Analysis.Status != EnforcementStatusNone {
		t.Errorf("Status = %q, want %q", result.Analysis.Status, EnforcementStatusNone)
	}
	if result.Analysis.Level != EnforcementLevelAdvisory {
		t.Errorf("Level = %q, want %q", result.Analysis.Level, EnforcementLevelAdvisory)
	}
	if result.Analysis.HasSourceIdentityCondition {
		t.Error("expected HasSourceIdentityCondition to be false")
	}
	if len(result.Analysis.Issues) == 0 {
		t.Error("expected issues for no enforcement")
	}
	if len(result.Analysis.Recommendations) == 0 {
		t.Error("expected recommendations for no enforcement")
	}
}

func TestIntegration_Plan_MultipleRoles(t *testing.T) {
	// Mock IAM returns different trust policies for different roles
	trustPolicyFull := `{
		"Version": "2012-10-17",
		"Statement": [{
			"Effect": "Allow",
			"Principal": {"AWS": "arn:aws:iam::123456789012:root"},
			"Action": "sts:AssumeRole",
			"Condition": {
				"StringLike": {
					"sts:SourceIdentity": "sentinel:*"
				}
			}
		}]
	}`

	trustPolicyNone := `{
		"Version": "2012-10-17",
		"Statement": [{
			"Effect": "Allow",
			"Principal": {"AWS": "arn:aws:iam::123456789012:root"},
			"Action": "sts:AssumeRole"
		}]
	}`

	client := &mockIAMClient{
		getRoleFunc: func(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
			switch *params.RoleName {
			case "EnforcedRole":
				return &iam.GetRoleOutput{
					Role: &types.Role{
						RoleName:                 params.RoleName,
						Arn:                      aws.String("arn:aws:iam::123456789012:role/EnforcedRole"),
						AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicyFull)),
					},
				}, nil
			case "LegacyRole":
				return &iam.GetRoleOutput{
					Role: &types.Role{
						RoleName:                 params.RoleName,
						Arn:                      aws.String("arn:aws:iam::123456789012:role/LegacyRole"),
						AssumeRolePolicyDocument: aws.String(url.QueryEscape(trustPolicyNone)),
					},
				}, nil
			default:
				return nil, &types.NoSuchEntityException{
					Message: aws.String("Role not found"),
				}
			}
		},
	}

	advisor := NewAdvisorWithClient(client)
	results, err := advisor.AnalyzeRoles(context.Background(), []string{
		"arn:aws:iam::123456789012:role/EnforcedRole",
		"arn:aws:iam::123456789012:role/LegacyRole",
	})

	if err != nil {
		t.Fatalf("AnalyzeRoles failed: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	// Check first role (Full enforcement)
	if results[0].RoleName != "EnforcedRole" {
		t.Errorf("results[0].RoleName = %q, want %q", results[0].RoleName, "EnforcedRole")
	}
	if results[0].Error != "" {
		t.Errorf("results[0] unexpected error: %v", results[0].Error)
	}
	if results[0].Analysis == nil || results[0].Analysis.Status != EnforcementStatusFull {
		t.Error("results[0] should have Full enforcement status")
	}

	// Check second role (No enforcement)
	if results[1].RoleName != "LegacyRole" {
		t.Errorf("results[1].RoleName = %q, want %q", results[1].RoleName, "LegacyRole")
	}
	if results[1].Error != "" {
		t.Errorf("results[1] unexpected error: %v", results[1].Error)
	}
	if results[1].Analysis == nil || results[1].Analysis.Status != EnforcementStatusNone {
		t.Error("results[1] should have None enforcement status")
	}
}

func TestIntegration_Plan_RoleNotFound(t *testing.T) {
	client := &mockIAMClient{
		getRoleFunc: func(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
			return nil, &types.NoSuchEntityException{
				Message: aws.String("The role with name NonExistentRole cannot be found."),
			}
		},
	}

	advisor := NewAdvisorWithClient(client)
	results, err := advisor.AnalyzeRoles(context.Background(), []string{
		"arn:aws:iam::123456789012:role/NonExistentRole",
	})

	// AnalyzeRoles should not return error (errors captured in RoleAnalysis.Error)
	if err != nil {
		t.Fatalf("unexpected error from AnalyzeRoles: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	result := results[0]
	if result.Error == "" {
		t.Error("expected Error field to be set for role not found")
	}
	if result.Analysis != nil {
		t.Error("expected Analysis to be nil when error occurs")
	}
	if result.RoleName != "NonExistentRole" {
		t.Errorf("RoleName = %q, want %q", result.RoleName, "NonExistentRole")
	}
}

func TestIntegration_Plan_MalformedTrustPolicy(t *testing.T) {
	// Mock returns garbage JSON as trust policy
	client := &mockIAMClient{
		getRoleFunc: func(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
			return &iam.GetRoleOutput{
				Role: &types.Role{
					RoleName: params.RoleName,
					Arn:      aws.String("arn:aws:iam::123456789012:role/BrokenRole"),
					// URL-encode malformed JSON
					AssumeRolePolicyDocument: aws.String(url.QueryEscape("not valid json{{{}")),
				},
			}, nil
		},
	}

	advisor := NewAdvisorWithClient(client)
	results, err := advisor.AnalyzeRoles(context.Background(), []string{
		"arn:aws:iam::123456789012:role/BrokenRole",
	})

	// Should not panic - error should be captured gracefully
	if err != nil {
		t.Fatalf("unexpected error from AnalyzeRoles: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	result := results[0]
	if result.Error == "" {
		t.Error("expected Error field to be set for malformed trust policy")
	}
	if result.Analysis != nil {
		t.Error("expected Analysis to be nil when parse error occurs")
	}
}

// ============================================================================
// Integration Tests for enforce generate trust-policy (GenerateTrustPolicy)
// ============================================================================

func TestIntegration_Generate_PatternA(t *testing.T) {
	// Pattern A: any-sentinel
	input := GenerateInput{
		Pattern:      PatternA,
		PrincipalARN: "arn:aws:iam::123456789012:root",
	}

	output, err := GenerateTrustPolicy(input)
	if err != nil {
		t.Fatalf("GenerateTrustPolicy failed: %v", err)
	}

	if output.Pattern != PatternA {
		t.Errorf("Pattern = %q, want %q", output.Pattern, PatternA)
	}
	if output.Policy == nil {
		t.Fatal("Policy is nil")
	}

	// Verify structure
	if output.Policy.Version != "2012-10-17" {
		t.Errorf("Version = %q, want %q", output.Policy.Version, "2012-10-17")
	}
	if len(output.Policy.Statement) != 1 {
		t.Fatalf("expected 1 statement, got %d", len(output.Policy.Statement))
	}

	stmt := output.Policy.Statement[0]
	if stmt.Effect != "Allow" {
		t.Errorf("Effect = %q, want %q", stmt.Effect, "Allow")
	}
	if !stmt.Action.Contains("sts:AssumeRole") {
		t.Error("Action should contain sts:AssumeRole")
	}
	if !stmt.Principal.AWS.Contains("arn:aws:iam::123456789012:root") {
		t.Error("Principal.AWS should contain the provided ARN")
	}

	// Verify Condition
	stringLike, ok := stmt.Condition["StringLike"]
	if !ok {
		t.Fatal("expected StringLike condition operator")
	}
	sourceIdentity, ok := stringLike["sts:SourceIdentity"]
	if !ok {
		t.Fatal("expected sts:SourceIdentity condition key")
	}
	if !sourceIdentity.Contains("sentinel:*") {
		t.Error("sts:SourceIdentity should contain sentinel:* pattern")
	}

	// Verify JSON marshaling produces valid output
	jsonData, err := json.Marshal(output.Policy)
	if err != nil {
		t.Fatalf("failed to marshal policy to JSON: %v", err)
	}
	if len(jsonData) == 0 {
		t.Error("marshaled JSON should not be empty")
	}
}

func TestIntegration_Generate_PatternB(t *testing.T) {
	// Pattern B: specific-users
	input := GenerateInput{
		Pattern:      PatternB,
		PrincipalARN: "arn:aws:iam::123456789012:root",
		Users:        []string{"alice", "bob"},
	}

	output, err := GenerateTrustPolicy(input)
	if err != nil {
		t.Fatalf("GenerateTrustPolicy failed: %v", err)
	}

	if output.Pattern != PatternB {
		t.Errorf("Pattern = %q, want %q", output.Pattern, PatternB)
	}
	if output.Policy == nil {
		t.Fatal("Policy is nil")
	}

	// Verify structure
	if len(output.Policy.Statement) != 1 {
		t.Fatalf("expected 1 statement, got %d", len(output.Policy.Statement))
	}

	stmt := output.Policy.Statement[0]
	stringLike, ok := stmt.Condition["StringLike"]
	if !ok {
		t.Fatal("expected StringLike condition operator")
	}
	sourceIdentity, ok := stringLike["sts:SourceIdentity"]
	if !ok {
		t.Fatal("expected sts:SourceIdentity condition key")
	}

	// Verify user-specific patterns
	if !sourceIdentity.Contains("sentinel:alice:*") {
		t.Error("sts:SourceIdentity should contain sentinel:alice:* pattern")
	}
	if !sourceIdentity.Contains("sentinel:bob:*") {
		t.Error("sts:SourceIdentity should contain sentinel:bob:* pattern")
	}

	// Verify JSON marshaling
	jsonData, err := json.Marshal(output.Policy)
	if err != nil {
		t.Fatalf("failed to marshal policy to JSON: %v", err)
	}
	if len(jsonData) == 0 {
		t.Error("marshaled JSON should not be empty")
	}
}

func TestIntegration_Generate_PatternC(t *testing.T) {
	// Pattern C: migration
	input := GenerateInput{
		Pattern:         PatternC,
		PrincipalARN:    "arn:aws:iam::123456789012:root",
		LegacyPrincipal: "arn:aws:iam::123456789012:role/LegacyServiceRole",
	}

	output, err := GenerateTrustPolicy(input)
	if err != nil {
		t.Fatalf("GenerateTrustPolicy failed: %v", err)
	}

	if output.Pattern != PatternC {
		t.Errorf("Pattern = %q, want %q", output.Pattern, PatternC)
	}
	if output.Policy == nil {
		t.Fatal("Policy is nil")
	}

	// Verify TWO statements (Sentinel + Legacy)
	if len(output.Policy.Statement) != 2 {
		t.Fatalf("expected 2 statements for Pattern C, got %d", len(output.Policy.Statement))
	}

	// First statement: Sentinel with condition
	stmt1 := output.Policy.Statement[0]
	if stmt1.Sid != "AllowSentinelAccess" {
		t.Errorf("statement[0].Sid = %q, want %q", stmt1.Sid, "AllowSentinelAccess")
	}
	stringLike, ok := stmt1.Condition["StringLike"]
	if !ok {
		t.Error("statement[0] should have StringLike condition")
	}
	sourceIdentity, ok := stringLike["sts:SourceIdentity"]
	if !ok {
		t.Error("statement[0] should have sts:SourceIdentity condition key")
	}
	if !sourceIdentity.Contains("sentinel:*") {
		t.Error("statement[0] should have sentinel:* pattern")
	}

	// Second statement: Legacy without condition
	stmt2 := output.Policy.Statement[1]
	if stmt2.Sid != "AllowLegacyAccess" {
		t.Errorf("statement[1].Sid = %q, want %q", stmt2.Sid, "AllowLegacyAccess")
	}
	if !stmt2.Principal.AWS.Contains("arn:aws:iam::123456789012:role/LegacyServiceRole") {
		t.Error("statement[1] should have legacy principal ARN")
	}
	if len(stmt2.Condition) != 0 {
		t.Error("statement[1] should NOT have condition (legacy access)")
	}

	// Verify JSON marshaling
	jsonData, err := json.Marshal(output.Policy)
	if err != nil {
		t.Fatalf("failed to marshal policy to JSON: %v", err)
	}
	if len(jsonData) == 0 {
		t.Error("marshaled JSON should not be empty")
	}
}

func TestIntegration_Generate_InvalidPattern(t *testing.T) {
	// Invalid pattern string
	input := GenerateInput{
		Pattern:      TrustPolicyPattern("invalid-pattern"),
		PrincipalARN: "arn:aws:iam::123456789012:root",
	}

	_, err := GenerateTrustPolicy(input)
	if err == nil {
		t.Error("expected error for invalid pattern")
	}
}

func TestIntegration_Generate_RoundTrip(t *testing.T) {
	// Generate a Pattern A policy, then analyze it - should be Full enforcement
	input := GenerateInput{
		Pattern:      PatternA,
		PrincipalARN: "arn:aws:iam::123456789012:root",
	}

	output, err := GenerateTrustPolicy(input)
	if err != nil {
		t.Fatalf("GenerateTrustPolicy failed: %v", err)
	}

	// Analyze the generated policy
	analysis := AnalyzeTrustPolicy(output.Policy)
	if analysis == nil {
		t.Fatal("Analysis is nil")
	}
	if analysis.Status != EnforcementStatusFull {
		t.Errorf("generated policy should analyze as Full enforcement, got %q", analysis.Status)
	}
	if analysis.Level != EnforcementLevelTrustPolicy {
		t.Errorf("generated policy should have TrustPolicy level, got %q", analysis.Level)
	}
	if !analysis.HasSourceIdentityCondition {
		t.Error("generated policy should have SourceIdentity condition")
	}
	if len(analysis.Issues) > 0 {
		t.Errorf("generated policy should have no issues, got: %v", analysis.Issues)
	}
	if len(analysis.Recommendations) > 0 {
		t.Errorf("generated policy should have no recommendations, got: %v", analysis.Recommendations)
	}
}
