package cli

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/byteness/aws-vault/v7/permissions"
)

// Integration tests for permissions CLI commands
// These tests exercise full command flows from CLI input to formatted output

// TestPermissionsCommand_Integration_AllFormatsWithSubsystem tests the subsystem→registry→format pipeline end-to-end
// for all 5 output formats with the approvals subsystem.
func TestPermissionsCommand_Integration_AllFormatsWithSubsystem(t *testing.T) {
	formats := []string{"human", "json", "terraform", "cloudformation", "cf"}

	for _, format := range formats {
		t.Run(format, func(t *testing.T) {
			stdout, _ := os.CreateTemp("", "stdout")
			stderr, _ := os.CreateTemp("", "stderr")
			defer os.Remove(stdout.Name())
			defer os.Remove(stderr.Name())

			input := PermissionsCommandInput{
				Format:    format,
				Subsystem: "approvals",
				Stdout:    stdout,
				Stderr:    stderr,
			}

			err := PermissionsCommand(input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			// Read output
			stdout.Seek(0, 0)
			output, _ := os.ReadFile(stdout.Name())
			result := string(output)

			// Verify non-empty output
			if len(result) == 0 {
				t.Errorf("expected non-empty output for format %s", format)
			}

			// Verify approval_workflow feature permissions are present
			// approval_workflow uses DynamoDB for the requests table
			if !strings.Contains(result, "dynamodb:PutItem") {
				t.Errorf("expected dynamodb:PutItem in output for approvals subsystem (format %s)", format)
			}
			if !strings.Contains(result, "dynamodb:GetItem") {
				t.Errorf("expected dynamodb:GetItem in output for approvals subsystem (format %s)", format)
			}
		})
	}
}

// TestPermissionsCommand_Integration_DetectWithRequiredOnly tests auto-detection with required-only filter.
// Verifies that optional features (FeatureNotifySNS) are filtered out after detection.
func TestPermissionsCommand_Integration_DetectWithRequiredOnly(t *testing.T) {
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	// Mock detector returns all features including optional ones
	detector := &mockDetector{
		DetectFunc: func(ctx context.Context) (*permissions.DetectionResult, error) {
			return &permissions.DetectionResult{
				Features: []permissions.Feature{
					permissions.FeatureCredentialIssue,
					permissions.FeaturePolicyLoad,
					permissions.FeatureNotifySNS, // Optional feature
				},
				FeatureDetails: map[permissions.Feature]string{
					permissions.FeatureCredentialIssue: "base feature",
					permissions.FeaturePolicyLoad:      "SSM parameter exists",
					permissions.FeatureNotifySNS:       "SNS topic configured",
				},
				Errors: []permissions.DetectionError{},
			}, nil
		},
	}

	input := PermissionsCommandInput{
		Format:       "json",
		Detect:       true,
		RequiredOnly: true,
		Detector:     detector,
		Stdout:       stdout,
		Stderr:       stderr,
	}

	err := PermissionsCommand(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Read JSON output
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())

	// Parse as IAM policy document
	var doc permissions.IAMPolicyDocument
	if err := json.Unmarshal(output, &doc); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}

	// Verify sns:Publish is NOT present (optional feature filtered out)
	outputStr := string(output)
	if strings.Contains(outputStr, "sns:Publish") {
		t.Error("expected sns:Publish to be filtered out (optional feature with RequiredOnly=true)")
	}

	// Verify required features are present
	if !strings.Contains(outputStr, "sts:AssumeRole") {
		t.Error("expected sts:AssumeRole for credential_issue (required feature)")
	}
	if !strings.Contains(outputStr, "ssm:GetParameter") {
		t.Error("expected ssm:GetParameter for policy_load (required feature)")
	}
}

// TestPermissionsCommand_Integration_FeatureFilterJSON tests feature filtering with JSON output.
// Verifies that only the specified feature's permissions appear in the output.
func TestPermissionsCommand_Integration_FeatureFilterJSON(t *testing.T) {
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := PermissionsCommandInput{
		Format:  "json",
		Feature: "breakglass",
		Stdout:  stdout,
		Stderr:  stderr,
	}

	err := PermissionsCommand(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Read JSON output
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())

	// Parse as IAM policy document
	var doc permissions.IAMPolicyDocument
	if err := json.Unmarshal(output, &doc); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}

	// Verify all statements reference DynamoDB resources matching sentinel-breakglass pattern
	foundBreakglassResource := false
	for _, stmt := range doc.Statement {
		for _, resource := range stmt.Resource {
			if strings.Contains(resource, "sentinel-breakglass") {
				foundBreakglassResource = true
			}
			// Verify no other service resources (except DynamoDB for breakglass)
			if !strings.Contains(resource, "dynamodb") && !strings.Contains(resource, "*") {
				t.Errorf("expected only DynamoDB resources for breakglass, found: %s", resource)
			}
		}
	}

	if !foundBreakglassResource {
		t.Error("expected at least one statement with sentinel-breakglass resource")
	}
}

// TestPermissionsCommand_Integration_DetectPartialWithWarnings tests detection with partial results and errors.
// Verifies that detected features produce output and detection errors appear on stderr.
func TestPermissionsCommand_Integration_DetectPartialWithWarnings(t *testing.T) {
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	detector := &mockDetector{
		DetectFunc: func(ctx context.Context) (*permissions.DetectionResult, error) {
			return &permissions.DetectionResult{
				Features: []permissions.Feature{
					permissions.FeatureCredentialIssue,
					permissions.FeaturePolicyLoad,
				},
				FeatureDetails: map[permissions.Feature]string{
					permissions.FeatureCredentialIssue: "base feature",
					permissions.FeaturePolicyLoad:      "SSM parameter exists",
				},
				Errors: []permissions.DetectionError{
					{Feature: permissions.FeatureApprovalWorkflow, Message: "access denied to DynamoDB"},
					{Feature: permissions.FeatureBreakGlass, Message: "network timeout"},
				},
			}, nil
		},
	}

	input := PermissionsCommandInput{
		Format:   "human",
		Detect:   true,
		Detector: detector,
		Stdout:   stdout,
		Stderr:   stderr,
	}

	err := PermissionsCommand(input)
	if err != nil {
		t.Fatalf("unexpected error (should not return fatal error for detection warnings): %v", err)
	}

	// Read stdout - should have permissions for detected features
	stdout.Seek(0, 0)
	stdoutOutput, _ := os.ReadFile(stdout.Name())
	stdoutStr := string(stdoutOutput)

	if !strings.Contains(stdoutStr, "credential_issue") {
		t.Error("expected credential_issue in stdout")
	}
	if !strings.Contains(stdoutStr, "policy_load") {
		t.Error("expected policy_load in stdout")
	}

	// Read stderr - should show detection warnings
	stderr.Seek(0, 0)
	stderrOutput, _ := os.ReadFile(stderr.Name())
	stderrStr := string(stderrOutput)

	if !strings.Contains(stderrStr, "Detection warnings:") {
		t.Error("expected 'Detection warnings:' in stderr")
	}
	if !strings.Contains(stderrStr, "access denied to DynamoDB") {
		t.Error("expected warning message in stderr")
	}
	if !strings.Contains(stderrStr, "network timeout") {
		t.Error("expected second warning message in stderr")
	}
}

// TestPermissionsCheckCommand_Integration_AllPassedJSON tests check command with all permissions allowed.
// Verifies JSON output structure and exit code 0.
func TestPermissionsCheckCommand_Integration_AllPassedJSON(t *testing.T) {
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	checker := &mockChecker{
		CheckFunc: func(ctx context.Context, features []permissions.Feature) (*permissions.CheckSummary, error) {
			// Return all-allowed results for 3 features
			results := []permissions.CheckResult{
				{
					Feature:  permissions.FeaturePolicyLoad,
					Action:   "ssm:GetParameter",
					Resource: "arn:aws:ssm:*:*:parameter/sentinel/policies/*",
					Status:   permissions.StatusAllowed,
					Message:  "allowed",
				},
				{
					Feature:  permissions.FeatureCredentialIssue,
					Action:   "sts:AssumeRole",
					Resource: "arn:aws:iam::*:role/*",
					Status:   permissions.StatusAllowed,
					Message:  "allowed",
				},
				{
					Feature:  permissions.FeatureAuditVerify,
					Action:   "cloudtrail:LookupEvents",
					Resource: "*",
					Status:   permissions.StatusAllowed,
					Message:  "allowed",
				},
			}
			return &permissions.CheckSummary{
				Results:    results,
				PassCount:  3,
				FailCount:  0,
				ErrorCount: 0,
			}, nil
		},
	}

	input := PermissionsCheckCommandInput{
		Format:   "json",
		Features: "policy_load,credential_issue,audit_verify",
		Checker:  checker,
		Stdout:   stdout,
		Stderr:   stderr,
	}

	exitCode, err := PermissionsCheckCommand(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Errorf("expected exit code 0 (all passed), got %d", exitCode)
	}

	// Read JSON output
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())

	// Parse as PermissionsCheckOutput
	var checkOutput PermissionsCheckOutput
	if err := json.Unmarshal(output, &checkOutput); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}

	// Verify summary
	if checkOutput.Summary.Passed != 3 {
		t.Errorf("expected passed=3, got %d", checkOutput.Summary.Passed)
	}
	if checkOutput.Summary.Failed != 0 {
		t.Errorf("expected failed=0, got %d", checkOutput.Summary.Failed)
	}
	if checkOutput.Summary.Errors != 0 {
		t.Errorf("expected errors=0, got %d", checkOutput.Summary.Errors)
	}

	// Verify results count
	if len(checkOutput.Results) != 3 {
		t.Errorf("expected 3 results, got %d", len(checkOutput.Results))
	}
}

// TestPermissionsCheckCommand_Integration_MixedResultsHuman tests check command with mixed results.
// Verifies human output contains all 3 marker types and exit code 1.
func TestPermissionsCheckCommand_Integration_MixedResultsHuman(t *testing.T) {
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	checker := &mockChecker{
		CheckFunc: func(ctx context.Context, features []permissions.Feature) (*permissions.CheckSummary, error) {
			return &permissions.CheckSummary{
				Results: []permissions.CheckResult{
					{
						Feature:  permissions.FeaturePolicyLoad,
						Action:   "ssm:GetParameter",
						Resource: "arn:aws:ssm:*:*:parameter/sentinel/policies/*",
						Status:   permissions.StatusAllowed,
						Message:  "allowed",
					},
					{
						Feature:  permissions.FeatureCredentialIssue,
						Action:   "sts:AssumeRole",
						Resource: "arn:aws:iam::*:role/*",
						Status:   permissions.StatusDenied,
						Message:  "implicitly denied",
					},
					{
						Feature:  permissions.FeatureAuditVerify,
						Action:   "cloudtrail:LookupEvents",
						Resource: "*",
						Status:   permissions.StatusError,
						Message:  "SimulatePrincipalPolicy API error",
					},
				},
				PassCount:  1,
				FailCount:  1,
				ErrorCount: 1,
			}, nil
		},
	}

	input := PermissionsCheckCommandInput{
		Format:   "human",
		Features: "policy_load,credential_issue,audit_verify",
		Checker:  checker,
		Stdout:   stdout,
		Stderr:   stderr,
	}

	exitCode, err := PermissionsCheckCommand(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1 (has failures), got %d", exitCode)
	}

	// Read human output
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())
	result := string(output)

	// Verify all 3 marker types are present
	if !strings.Contains(result, "# ") {
		t.Error("expected '# ' marker for passed feature")
	}
	if !strings.Contains(result, "X ") {
		t.Error("expected 'X ' marker for failed feature")
	}
	if !strings.Contains(result, "? ") {
		t.Error("expected '? ' marker for error feature")
	}

	// Verify summary line contains non-zero counts
	if !strings.Contains(result, "1 passed") {
		t.Error("expected '1 passed' in summary")
	}
	if !strings.Contains(result, "1 failed") {
		t.Error("expected '1 failed' in summary")
	}
	if !strings.Contains(result, "1 error") {
		t.Error("expected '1 error' in summary")
	}
}

// TestPermissionsCheckCommand_Integration_DetectThenCheck tests auto-detection before checking.
// Verifies checker receives exactly the detected features.
func TestPermissionsCheckCommand_Integration_DetectThenCheck(t *testing.T) {
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	detector := &mockDetector{
		DetectFunc: func(ctx context.Context) (*permissions.DetectionResult, error) {
			return &permissions.DetectionResult{
				Features: []permissions.Feature{
					permissions.FeatureCredentialIssue,
					permissions.FeaturePolicyLoad,
				},
				FeatureDetails: map[permissions.Feature]string{
					permissions.FeatureCredentialIssue: "base feature",
					permissions.FeaturePolicyLoad:      "SSM parameter exists",
				},
				Errors: []permissions.DetectionError{},
			}, nil
		},
	}

	var receivedFeatures []permissions.Feature
	checker := &mockChecker{
		CheckFunc: func(ctx context.Context, features []permissions.Feature) (*permissions.CheckSummary, error) {
			receivedFeatures = features
			// Return results for the features
			results := []permissions.CheckResult{}
			for _, f := range features {
				results = append(results, permissions.CheckResult{
					Feature:  f,
					Action:   "test:Action",
					Resource: "*",
					Status:   permissions.StatusAllowed,
					Message:  "allowed",
				})
			}
			return &permissions.CheckSummary{
				Results:   results,
				PassCount: len(results),
				FailCount: 0,
			}, nil
		},
	}

	input := PermissionsCheckCommandInput{
		Format:   "human",
		Detect:   true,
		Detector: detector,
		Checker:  checker,
		Stdout:   stdout,
		Stderr:   stderr,
	}

	exitCode, err := PermissionsCheckCommand(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify checker received exactly 2 features (the detected ones)
	if len(receivedFeatures) != 2 {
		t.Errorf("expected checker to receive 2 features, got %d", len(receivedFeatures))
	}

	// Verify the features match what detector returned
	expectedFeatures := map[permissions.Feature]bool{
		permissions.FeatureCredentialIssue: true,
		permissions.FeaturePolicyLoad:      true,
	}
	for _, f := range receivedFeatures {
		if !expectedFeatures[f] {
			t.Errorf("unexpected feature passed to checker: %s", f)
		}
	}

	// Verify exit code matches checker results (all passed)
	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}
}

// TestPermissionsCheckCommand_Integration_AllFeaturesDefault tests default behavior with no feature flags.
// Verifies checker receives all features when no filters specified.
func TestPermissionsCheckCommand_Integration_AllFeaturesDefault(t *testing.T) {
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	var receivedFeatures []permissions.Feature
	checker := &mockChecker{
		CheckFunc: func(ctx context.Context, features []permissions.Feature) (*permissions.CheckSummary, error) {
			receivedFeatures = features
			// Return minimal results
			return &permissions.CheckSummary{
				Results:   []permissions.CheckResult{},
				PassCount: 0,
				FailCount: 0,
			}, nil
		},
	}

	input := PermissionsCheckCommandInput{
		Format:  "human",
		Checker: checker,
		Stdout:  stdout,
		Stderr:  stderr,
		// No Features, no Detect - should check all features
	}

	_, err := PermissionsCheckCommand(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify checker received all features
	allFeaturesCount := len(permissions.AllFeatures())
	if len(receivedFeatures) != allFeaturesCount {
		t.Errorf("expected checker to receive all %d features, got %d", allFeaturesCount, len(receivedFeatures))
	}

	// Verify it's actually the AllFeatures() set
	allFeaturesMap := make(map[permissions.Feature]bool)
	for _, f := range permissions.AllFeatures() {
		allFeaturesMap[f] = true
	}
	for _, f := range receivedFeatures {
		if !allFeaturesMap[f] {
			t.Errorf("received feature %s is not in AllFeatures()", f)
		}
	}
}
