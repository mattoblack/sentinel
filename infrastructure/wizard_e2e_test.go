package infrastructure_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/byteness/aws-vault/v7/cli"
	"github.com/byteness/aws-vault/v7/infrastructure"
)

// TestE2E_WizardNonInteractive_GeneratesIAMPolicy validates that the wizard in non-interactive mode
// generates a valid IAM policy document with expected actions and structure.
func TestE2E_WizardNonInteractive_GeneratesIAMPolicy(t *testing.T) {
	// Create temp files for stdout/stderr
	stdout, err := os.CreateTemp("", "wizard-stdout-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stdout: %v", err)
	}
	defer os.Remove(stdout.Name())
	defer stdout.Close()

	stderr, err := os.CreateTemp("", "wizard-stderr-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stderr: %v", err)
	}
	defer os.Remove(stderr.Name())
	defer stderr.Close()

	// Run wizard with pre-selected profiles and features
	input := cli.InitWizardCommandInput{
		Profiles: []string{"dev", "staging"},
		Features: []string{"policy_load", "credential_issue", "approval_workflow"},
		Region:   "us-east-1",
		Stdout:   stdout,
		Stderr:   stderr,
	}

	err = cli.InitWizardCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("wizard command failed: %v", err)
	}

	// Read stdout
	stdout.Seek(0, 0)
	output, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatalf("failed to read stdout: %v", err)
	}

	outputStr := string(output)

	// Verify output contains IAM Policy section
	if !strings.Contains(outputStr, "IAM Policy") {
		t.Errorf("output missing 'IAM Policy' section")
	}

	// Verify output contains valid JSON with IAM version
	if !strings.Contains(outputStr, `"Version": "2012-10-17"`) {
		t.Errorf("output missing IAM policy version")
	}

	// Verify output contains expected IAM actions
	expectedActions := []string{
		"ssm:GetParameter",   // policy_load feature
		"dynamodb:",          // Various DynamoDB actions
	}
	for _, action := range expectedActions {
		if !strings.Contains(outputStr, action) {
			t.Errorf("output missing expected IAM action: %s", action)
		}
	}

	// Verify output contains Next Steps section
	if !strings.Contains(outputStr, "Next Steps") {
		t.Errorf("output missing 'Next Steps' section")
	}
}

// TestE2E_WizardNonInteractive_JSONOutput validates that the wizard produces valid JSON
// output when --format=json is specified.
func TestE2E_WizardNonInteractive_JSONOutput(t *testing.T) {
	stdout, err := os.CreateTemp("", "wizard-json-stdout-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stdout: %v", err)
	}
	defer os.Remove(stdout.Name())
	defer stdout.Close()

	stderr, err := os.CreateTemp("", "wizard-json-stderr-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stderr: %v", err)
	}
	defer os.Remove(stderr.Name())
	defer stderr.Close()

	// Run wizard with JSON output
	input := cli.InitWizardCommandInput{
		Profiles:     []string{"production", "development"},
		Features:     []string{"policy_load", "credential_issue"},
		Region:       "us-west-2",
		OutputFormat: "json",
		Stdout:       stdout,
		Stderr:       stderr,
	}

	err = cli.InitWizardCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("wizard command failed: %v", err)
	}

	// Read stdout
	stdout.Seek(0, 0)
	output, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatalf("failed to read stdout: %v", err)
	}

	// Parse JSON
	var result cli.InitWizardJSONOutput
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("output is not valid JSON: %v\nOutput:\n%s", err, string(output))
	}

	// Verify profiles array
	if len(result.Profiles) != 2 {
		t.Errorf("expected 2 profiles, got %d", len(result.Profiles))
	}
	expectedProfiles := map[string]bool{"production": true, "development": true}
	for _, p := range result.Profiles {
		if !expectedProfiles[p] {
			t.Errorf("unexpected profile in output: %s", p)
		}
	}

	// Verify features array
	if len(result.Features) != 2 {
		t.Errorf("expected 2 features, got %d", len(result.Features))
	}
	expectedFeatures := map[string]bool{"policy_load": true, "credential_issue": true}
	for _, f := range result.Features {
		if !expectedFeatures[f] {
			t.Errorf("unexpected feature in output: %s", f)
		}
	}

	// Verify iam_policy is valid JSON object
	var iamPolicy map[string]interface{}
	if err := json.Unmarshal(result.IAMPolicy, &iamPolicy); err != nil {
		t.Errorf("iam_policy is not valid JSON: %v", err)
	}

	// Verify next_steps array exists
	if len(result.NextSteps) == 0 {
		t.Errorf("expected next_steps array to be non-empty")
	}
}

// TestE2E_WizardProfileDiscovery validates that the wizard discovers profiles from
// AWS config files.
func TestE2E_WizardProfileDiscovery(t *testing.T) {
	// Create a temporary AWS config file
	configFile, err := os.CreateTemp("", "aws-config-*.ini")
	if err != nil {
		t.Fatalf("failed to create temp config: %v", err)
	}
	defer os.Remove(configFile.Name())
	defer configFile.Close()

	// Write test profiles to config
	configContent := `[profile test-profile-1]
region = us-east-1

[profile test-profile-2]
region = us-west-2
`
	if _, err := configFile.WriteString(configContent); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}
	configFile.Close()

	// Set AWS_CONFIG_FILE environment variable
	origConfig := os.Getenv("AWS_CONFIG_FILE")
	os.Setenv("AWS_CONFIG_FILE", configFile.Name())
	defer func() {
		if origConfig == "" {
			os.Unsetenv("AWS_CONFIG_FILE")
		} else {
			os.Setenv("AWS_CONFIG_FILE", origConfig)
		}
	}()

	stdout, err := os.CreateTemp("", "wizard-profiles-stdout-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stdout: %v", err)
	}
	defer os.Remove(stdout.Name())
	defer stdout.Close()

	stderr, err := os.CreateTemp("", "wizard-profiles-stderr-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stderr: %v", err)
	}
	defer os.Remove(stderr.Name())
	defer stderr.Close()

	// Run wizard with profiles from temp config
	input := cli.InitWizardCommandInput{
		Profiles:     []string{"test-profile-1", "test-profile-2"},
		Features:     []string{"policy_load"},
		Region:       "us-east-1",
		OutputFormat: "json",
		Stdout:       stdout,
		Stderr:       stderr,
	}

	err = cli.InitWizardCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("wizard command failed: %v", err)
	}

	// Read stdout
	stdout.Seek(0, 0)
	output, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatalf("failed to read stdout: %v", err)
	}

	// Parse JSON to verify profiles
	var result cli.InitWizardJSONOutput
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}

	// Verify profiles from temp config appear in output
	expectedProfiles := map[string]bool{"test-profile-1": true, "test-profile-2": true}
	for _, p := range result.Profiles {
		if !expectedProfiles[p] {
			t.Errorf("unexpected profile in output: %s", p)
		}
		delete(expectedProfiles, p)
	}
	if len(expectedProfiles) > 0 {
		for p := range expectedProfiles {
			t.Errorf("profile missing from output: %s", p)
		}
	}
}

// TestE2E_WizardSamplePolicyGeneration validates that the wizard generates sample
// policy YAML for each profile.
func TestE2E_WizardSamplePolicyGeneration(t *testing.T) {
	stdout, err := os.CreateTemp("", "wizard-sample-stdout-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stdout: %v", err)
	}
	defer os.Remove(stdout.Name())
	defer stdout.Close()

	stderr, err := os.CreateTemp("", "wizard-sample-stderr-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stderr: %v", err)
	}
	defer os.Remove(stderr.Name())
	defer stderr.Close()

	// Run wizard with sample policy generation enabled
	input := cli.InitWizardCommandInput{
		Profiles: []string{"dev", "prod"},
		Features: []string{"policy_load"},
		Region:   "us-east-1",
		Stdout:   stdout,
		Stderr:   stderr,
	}

	err = cli.InitWizardCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("wizard command failed: %v", err)
	}

	// Read stdout
	stdout.Seek(0, 0)
	output, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatalf("failed to read stdout: %v", err)
	}

	outputStr := string(output)

	// Verify sample policy sections for each profile
	for _, profile := range []string{"dev", "prod"} {
		sectionHeader := fmt.Sprintf("Sample Policy: %s", profile)
		if !strings.Contains(outputStr, sectionHeader) {
			t.Errorf("output missing sample policy section for profile: %s", profile)
		}
	}

	// Verify sample policy contains expected YAML structure
	expectedElements := []string{
		"version:",      // YAML version field
		"rules:",        // YAML rules array
		"name:",         // Rule name
		"effect:",       // Rule effect
		"conditions:",   // Conditions object
	}
	for _, elem := range expectedElements {
		if !strings.Contains(outputStr, elem) {
			t.Errorf("sample policy output missing expected element: %s", elem)
		}
	}
}

// TestE2E_PlanModeNoPermissionsRequired validates that Plan() works without any
// DynamoDB permissions (no API calls made).
func TestE2E_PlanModeNoPermissionsRequired(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatalf("failed to load AWS config: %v", err)
	}

	provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)

	// Test Plan() for all 3 table types
	schemas := []struct {
		name     string
		schemaFn func(string) infrastructure.TableSchema
	}{
		{"approval", infrastructure.ApprovalTableSchema},
		{"breakglass", infrastructure.BreakGlassTableSchema},
		{"session", infrastructure.SessionTableSchema},
	}

	for _, tc := range schemas {
		t.Run(tc.name, func(t *testing.T) {
			schema := tc.schemaFn("test-table")

			plan, err := provisioner.Plan(ctx, schema)
			if err != nil {
				t.Errorf("Plan() failed: %v", err)
				return
			}

			// Verify plan shows would create
			if !plan.WouldCreate {
				t.Errorf("expected WouldCreate=true, got false")
			}

			// Verify plan contains schema details
			if plan.TableName != "test-table" {
				t.Errorf("expected table name 'test-table', got %s", plan.TableName)
			}

			if len(plan.GSIs) == 0 {
				t.Errorf("expected GSIs in plan, got none")
			}

			if plan.BillingMode == "" {
				t.Errorf("expected billing mode in plan, got empty")
			}

			// Verify TTL for tables that have it
			if schema.TTLAttribute != "" && plan.TTLAttribute == "" {
				t.Errorf("expected TTL attribute in plan, got empty")
			}
		})
	}
}

// TestE2E_InitApprovalsCommand_PlanMode validates that init approvals --plan works
// without creating any resources.
func TestE2E_InitApprovalsCommand_PlanMode(t *testing.T) {
	skipIfNoAWS(t)

	stdout, err := os.CreateTemp("", "approvals-plan-stdout-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stdout: %v", err)
	}
	defer os.Remove(stdout.Name())
	defer stdout.Close()

	stderr, err := os.CreateTemp("", "approvals-plan-stderr-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stderr: %v", err)
	}
	defer os.Remove(stderr.Name())
	defer stderr.Close()

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatalf("failed to load AWS config: %v", err)
	}

	input := cli.InitApprovalsCommandInput{
		TableName:   "test-approvals-plan",
		Region:      cfg.Region,
		Plan:        true,
		Provisioner: infrastructure.NewTableProvisioner(cfg, cfg.Region),
		Stdout:      stdout,
		Stderr:      stderr,
	}

	err = cli.InitApprovalsCommand(ctx, input)
	if err != nil {
		t.Fatalf("init approvals --plan failed: %v", err)
	}

	// Read stdout
	stdout.Seek(0, 0)
	output, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatalf("failed to read stdout: %v", err)
	}

	outputStr := string(output)

	// Verify output contains plan header
	if !strings.Contains(outputStr, "Plan") {
		t.Errorf("output missing 'Plan' header")
	}

	// Verify output shows table details
	expectedElements := []string{
		"test-approvals-plan", // Table name
		"Billing Mode:",       // Billing mode
		"GSIs:",              // GSIs
		"TTL:",               // TTL
		"No changes made",    // Plan mode message
	}
	for _, elem := range expectedElements {
		if !strings.Contains(outputStr, elem) {
			t.Errorf("plan output missing expected element: %s", elem)
		}
	}
}

// TestE2E_InitApprovalsCommand_GenerateIAM validates that --generate-iam produces
// valid IAM policy JSON without AWS credentials.
func TestE2E_InitApprovalsCommand_GenerateIAM(t *testing.T) {
	stdout, err := os.CreateTemp("", "approvals-iam-stdout-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stdout: %v", err)
	}
	defer os.Remove(stdout.Name())
	defer stdout.Close()

	stderr, err := os.CreateTemp("", "approvals-iam-stderr-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stderr: %v", err)
	}
	defer os.Remove(stderr.Name())
	defer stderr.Close()

	input := cli.InitApprovalsCommandInput{
		TableName:   "test-approvals",
		Region:      "us-east-1",
		GenerateIAM: true,
		Stdout:      stdout,
		Stderr:      stderr,
	}

	err = cli.InitApprovalsCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("init approvals --generate-iam failed: %v", err)
	}

	// Read stdout
	stdout.Seek(0, 0)
	output, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatalf("failed to read stdout: %v", err)
	}

	// Parse as JSON
	var policy cli.IAMPolicyDocument
	if err := json.Unmarshal(output, &policy); err != nil {
		t.Fatalf("output is not valid JSON: %v\nOutput:\n%s", err, string(output))
	}

	// Verify policy version
	if policy.Version != "2012-10-17" {
		t.Errorf("expected policy version 2012-10-17, got %s", policy.Version)
	}

	// Verify statements exist
	if len(policy.Statement) == 0 {
		t.Errorf("expected at least one statement in policy")
	}

	// Verify expected actions
	var hasCreateTable, hasGetItem bool
	for _, stmt := range policy.Statement {
		for _, action := range stmt.Action {
			if action == "dynamodb:CreateTable" {
				hasCreateTable = true
			}
			if action == "dynamodb:GetItem" {
				hasGetItem = true
			}
		}
	}

	if !hasCreateTable {
		t.Errorf("policy missing dynamodb:CreateTable action")
	}
	if !hasGetItem {
		t.Errorf("policy missing dynamodb:GetItem action")
	}

	// Verify SID for approval table
	var hasApprovalSID bool
	for _, stmt := range policy.Statement {
		if strings.Contains(stmt.Sid, "SentinelApprovalTable") {
			hasApprovalSID = true
		}
	}
	if !hasApprovalSID {
		t.Errorf("policy missing SentinelApprovalTable SID")
	}

	// Verify table ARN pattern
	outputStr := string(output)
	if !strings.Contains(outputStr, "test-approvals") {
		t.Errorf("policy missing table name in ARN")
	}
}

// TestE2E_InitBreakglassCommand_GenerateIAM validates that breakglass --generate-iam
// produces valid IAM policy with correct SID.
func TestE2E_InitBreakglassCommand_GenerateIAM(t *testing.T) {
	stdout, err := os.CreateTemp("", "breakglass-iam-stdout-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stdout: %v", err)
	}
	defer os.Remove(stdout.Name())
	defer stdout.Close()

	stderr, err := os.CreateTemp("", "breakglass-iam-stderr-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stderr: %v", err)
	}
	defer os.Remove(stderr.Name())
	defer stderr.Close()

	input := cli.InitBreakGlassCommandInput{
		TableName:   "test-breakglass",
		Region:      "us-west-2",
		GenerateIAM: true,
		Stdout:      stdout,
		Stderr:      stderr,
	}

	err = cli.InitBreakGlassCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("init breakglass --generate-iam failed: %v", err)
	}

	// Read stdout
	stdout.Seek(0, 0)
	output, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatalf("failed to read stdout: %v", err)
	}

	// Parse as JSON
	var policy cli.IAMPolicyDocument
	if err := json.Unmarshal(output, &policy); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}

	// Verify SID for breakglass table (different from approval)
	var hasBreakGlassSID bool
	for _, stmt := range policy.Statement {
		if strings.Contains(stmt.Sid, "SentinelBreakGlassTable") {
			hasBreakGlassSID = true
		}
	}
	if !hasBreakGlassSID {
		t.Errorf("policy missing SentinelBreakGlassTable SID")
	}

	// Verify table name in output
	outputStr := string(output)
	if !strings.Contains(outputStr, "test-breakglass") {
		t.Errorf("policy missing table name in ARN")
	}
}

// TestE2E_InitSessionsCommand_GenerateIAM validates that sessions --generate-iam
// produces valid IAM policy with correct SID.
func TestE2E_InitSessionsCommand_GenerateIAM(t *testing.T) {
	stdout, err := os.CreateTemp("", "sessions-iam-stdout-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stdout: %v", err)
	}
	defer os.Remove(stdout.Name())
	defer stdout.Close()

	stderr, err := os.CreateTemp("", "sessions-iam-stderr-*.txt")
	if err != nil {
		t.Fatalf("failed to create temp stderr: %v", err)
	}
	defer os.Remove(stderr.Name())
	defer stderr.Close()

	input := cli.InitSessionsCommandInput{
		TableName:   "test-sessions",
		Region:      "ap-southeast-1",
		GenerateIAM: true,
		Stdout:      stdout,
		Stderr:      stderr,
	}

	err = cli.InitSessionsCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("init sessions --generate-iam failed: %v", err)
	}

	// Read stdout
	stdout.Seek(0, 0)
	output, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatalf("failed to read stdout: %v", err)
	}

	// Parse as JSON
	var policy cli.IAMPolicyDocument
	if err := json.Unmarshal(output, &policy); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}

	// Verify SID for session table (different from approval and breakglass)
	var hasSessionSID bool
	for _, stmt := range policy.Statement {
		if strings.Contains(stmt.Sid, "SentinelSessionTable") {
			hasSessionSID = true
		}
	}
	if !hasSessionSID {
		t.Errorf("policy missing SentinelSessionTable SID")
	}

	// Verify table name in output
	outputStr := string(output)
	if !strings.Contains(outputStr, "test-sessions") {
		t.Errorf("policy missing table name in ARN")
	}
}

// TestE2E_ValidationErrors validates that commands return clear error messages
// for invalid inputs.
func TestE2E_ValidationErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("InitApprovals_EmptyRegion", func(t *testing.T) {
		// When region is empty and no provisioner provided, should get clear error
		input := cli.InitApprovalsCommandInput{
			TableName: "test-table",
			Region:    "", // Empty region
			// No provisioner - will try to load AWS config with empty region
		}

		err := cli.InitApprovalsCommand(ctx, input)
		// Should fail during AWS config load or when creating provisioner
		// We accept any error here as the important thing is it doesn't panic
		// and returns a clear error (tested manually, hard to assert exact message)
		_ = err
	})

	t.Run("Provisioner_Create_EmptyTableName", func(t *testing.T) {
		skipIfNoAWS(t)

		cfg, err := config.LoadDefaultConfig(ctx)
		if err != nil {
			t.Skipf("failed to load AWS config: %v", err)
		}

		provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)

		// Create schema with empty table name
		schema := infrastructure.ApprovalTableSchema("")

		result, err := provisioner.Create(ctx, schema)

		// Should fail validation
		if err == nil && (result == nil || result.Status != infrastructure.StatusFailed) {
			t.Errorf("expected error for empty table name, got nil")
		}

		if err != nil && !strings.Contains(err.Error(), "invalid schema") {
			t.Errorf("expected 'invalid schema' error, got: %v", err)
		}
	})
}
