package cli

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/byteness/aws-vault/v7/deploy"
	"github.com/byteness/aws-vault/v7/discover"
)

// ============================================================================
// Mock Clients for Discovery Tests
// ============================================================================

type mockDiscoverIAMClient struct {
	ListRolesFunc func(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error)
}

func (m *mockDiscoverIAMClient) ListRoles(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	if m.ListRolesFunc != nil {
		return m.ListRolesFunc(ctx, params, optFns...)
	}
	return &iam.ListRolesOutput{}, nil
}

type mockDiscoverOrgsClient struct {
	ListPoliciesFunc         func(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error)
	DescribePolicyFunc       func(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error)
	DescribeOrganizationFunc func(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error)
	ListTargetsForPolicyFunc func(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error)
}

func (m *mockDiscoverOrgsClient) ListPolicies(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
	if m.ListPoliciesFunc != nil {
		return m.ListPoliciesFunc(ctx, params, optFns...)
	}
	return &organizations.ListPoliciesOutput{}, nil
}

func (m *mockDiscoverOrgsClient) DescribePolicy(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
	if m.DescribePolicyFunc != nil {
		return m.DescribePolicyFunc(ctx, params, optFns...)
	}
	return &organizations.DescribePolicyOutput{}, nil
}

func (m *mockDiscoverOrgsClient) DescribeOrganization(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	if m.DescribeOrganizationFunc != nil {
		return m.DescribeOrganizationFunc(ctx, params, optFns...)
	}
	return &organizations.DescribeOrganizationOutput{}, nil
}

func (m *mockDiscoverOrgsClient) ListTargetsForPolicy(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error) {
	if m.ListTargetsForPolicyFunc != nil {
		return m.ListTargetsForPolicyFunc(ctx, params, optFns...)
	}
	return &organizations.ListTargetsForPolicyOutput{}, nil
}

type mockDiscoverSTSClient struct {
	GetCallerIdentityFunc func(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

func (m *mockDiscoverSTSClient) GetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if m.GetCallerIdentityFunc != nil {
		return m.GetCallerIdentityFunc(ctx, params, optFns...)
	}
	return &sts.GetCallerIdentityOutput{
		Account: aws.String("123456789012"),
	}, nil
}

// ============================================================================
// Tests for outputDiscoverHuman
// ============================================================================

func TestOutputDiscoverHuman_CleanDeployment(t *testing.T) {
	result := &discover.DiscoveryResult{
		AccountID: "123456789012",
		SCPStatus: discover.SCPDeploymentStatus{
			Deployed:       true,
			PolicyName:     "SentinelConsoleAccessDeny",
			ContentMatches: true,
			HasConsoleDeny: true,
		},
		CustomRoles: []discover.RoleInfo{
			{Name: "CustomRole1", ARN: "arn:aws:iam::123456789012:role/CustomRole1", Path: "/"},
			{Name: "Sntl-Admin", ARN: "arn:aws:iam::123456789012:role/Sntl-Admin", Path: "/", IsSentinelManaged: true},
		},
		SentinelRoles: []discover.RoleInfo{
			{Name: "Sntl-Admin", ARN: "arn:aws:iam::123456789012:role/Sntl-Admin", Path: "/", IsSentinelManaged: true},
		},
		Findings:            []deploy.DeploymentFinding{},
		IsManagementAccount: false,
	}

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	exitCode := outputDiscoverHuman(stdout, result)

	if exitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify key sections are present
	if !strings.Contains(output, "SCP Console Access Enforcement Audit") {
		t.Error("Missing audit header")
	}
	if !strings.Contains(output, "Account ID: 123456789012") {
		t.Error("Missing account ID")
	}
	if !strings.Contains(output, "DEPLOYED - Console-deny SCP active") {
		t.Error("Missing SCP deployment status")
	}
	if !strings.Contains(output, "Custom roles found: 2") {
		t.Error("Missing custom roles count")
	}
	if !strings.Contains(output, "Sentinel-managed roles (Sntl-*): 1") {
		t.Error("Missing Sentinel roles count")
	}
	if !strings.Contains(output, "Sntl-Admin") {
		t.Error("Missing Sentinel role details")
	}
	if !strings.Contains(output, "No issues found") {
		t.Error("Should indicate no issues")
	}
}

func TestOutputDiscoverHuman_NotDeployed(t *testing.T) {
	result := &discover.DiscoveryResult{
		AccountID: "123456789012",
		SCPStatus: discover.SCPDeploymentStatus{
			Deployed: false,
		},
		CustomRoles: []discover.RoleInfo{
			{Name: "Sntl-Admin", ARN: "arn:aws:iam::123456789012:role/Sntl-Admin", Path: "/", IsSentinelManaged: true},
		},
		SentinelRoles: []discover.RoleInfo{
			{Name: "Sntl-Admin", ARN: "arn:aws:iam::123456789012:role/Sntl-Admin", Path: "/", IsSentinelManaged: true},
		},
		Findings: []deploy.DeploymentFinding{
			{
				CheckID:     "ENV-02",
				Category:    "IAM",
				RiskLevel:   deploy.RiskLevelHigh,
				Resource:    "arn:aws:iam::123456789012:role/Sntl-Admin",
				Message:     "Sentinel role Sntl-Admin not protected by console-deny SCP",
				Remediation: "Deploy console-deny SCP using: sentinel scp generate",
			},
		},
		IsManagementAccount: false,
	}

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	exitCode := outputDiscoverHuman(stdout, result)

	if exitCode != 1 {
		t.Errorf("Expected exit code 1 (HIGH finding), got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify NOT DEPLOYED message
	if !strings.Contains(output, "NOT DEPLOYED - No console-deny SCP found") {
		t.Error("Missing NOT DEPLOYED message")
	}
	if !strings.Contains(output, "sentinel scp generate") {
		t.Error("Missing remediation guidance")
	}

	// Verify finding is shown
	if !strings.Contains(output, "[HIGH] ENV-02") {
		t.Error("Missing HIGH finding")
	}
	if !strings.Contains(output, "Sentinel role Sntl-Admin not protected") {
		t.Error("Missing finding message")
	}
}

func TestOutputDiscoverHuman_ContentMismatch(t *testing.T) {
	result := &discover.DiscoveryResult{
		AccountID: "123456789012",
		SCPStatus: discover.SCPDeploymentStatus{
			Deployed:       true,
			PolicyName:     "SomeOtherSCP",
			ContentMatches: false,
			HasConsoleDeny: true,
		},
		CustomRoles:         []discover.RoleInfo{},
		SentinelRoles:       []discover.RoleInfo{},
		Findings:            []deploy.DeploymentFinding{},
		IsManagementAccount: false,
	}

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	exitCode := outputDiscoverHuman(stdout, result)

	if exitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify content mismatch message
	if !strings.Contains(output, "DEPLOYED - Content mismatch detected") {
		t.Error("Missing content mismatch message")
	}
	if !strings.Contains(output, "SCP exists but may not match expected format") {
		t.Error("Missing content mismatch note")
	}
}

func TestOutputDiscoverHuman_ManagementAccount(t *testing.T) {
	result := &discover.DiscoveryResult{
		AccountID:           "123456789012",
		SCPStatus:           discover.SCPDeploymentStatus{Deployed: false},
		CustomRoles:         []discover.RoleInfo{},
		SentinelRoles:       []discover.RoleInfo{},
		Findings:            []deploy.DeploymentFinding{},
		IsManagementAccount: true,
	}

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	exitCode := outputDiscoverHuman(stdout, result)

	if exitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify management account warning
	if !strings.Contains(output, "WARNING: Management Account Detected") {
		t.Error("Missing management account warning")
	}
	if !strings.Contains(output, "SCPs do not apply to management accounts") {
		t.Error("Missing management account explanation")
	}
}

func TestOutputDiscoverHuman_MultipleSentinelRoles(t *testing.T) {
	result := &discover.DiscoveryResult{
		AccountID: "123456789012",
		SCPStatus: discover.SCPDeploymentStatus{Deployed: false},
		CustomRoles: []discover.RoleInfo{
			{Name: "Sntl-Admin", ARN: "arn:aws:iam::123456789012:role/Sntl-Admin", Path: "/", IsSentinelManaged: true},
			{Name: "Sntl-Developer", ARN: "arn:aws:iam::123456789012:role/Sntl-Developer", Path: "/", IsSentinelManaged: true},
			{Name: "Sntl-ReadOnly", ARN: "arn:aws:iam::123456789012:role/Sntl-ReadOnly", Path: "/", IsSentinelManaged: true},
		},
		SentinelRoles: []discover.RoleInfo{
			{Name: "Sntl-Admin", ARN: "arn:aws:iam::123456789012:role/Sntl-Admin", Path: "/", IsSentinelManaged: true},
			{Name: "Sntl-Developer", ARN: "arn:aws:iam::123456789012:role/Sntl-Developer", Path: "/", IsSentinelManaged: true},
			{Name: "Sntl-ReadOnly", ARN: "arn:aws:iam::123456789012:role/Sntl-ReadOnly", Path: "/", IsSentinelManaged: true},
		},
		Findings:            []deploy.DeploymentFinding{},
		IsManagementAccount: false,
	}

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	exitCode := outputDiscoverHuman(stdout, result)

	if exitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify all roles are listed
	if !strings.Contains(output, "Sentinel-managed roles (Sntl-*): 3") {
		t.Error("Missing Sentinel roles count")
	}
	if !strings.Contains(output, "Sntl-Admin") || !strings.Contains(output, "Sntl-Developer") || !strings.Contains(output, "Sntl-ReadOnly") {
		t.Error("Missing some Sentinel role listings")
	}
}

// ============================================================================
// Tests for outputDiscoverJSON
// ============================================================================

func TestOutputDiscoverJSON_ValidStructure(t *testing.T) {
	result := &discover.DiscoveryResult{
		AccountID: "123456789012",
		SCPStatus: discover.SCPDeploymentStatus{
			Deployed:       true,
			PolicyName:     "SentinelConsoleAccessDeny",
			ContentMatches: true,
		},
		CustomRoles: []discover.RoleInfo{
			{Name: "CustomRole1", ARN: "arn:aws:iam::123456789012:role/CustomRole1", Path: "/"},
		},
		SentinelRoles: []discover.RoleInfo{
			{Name: "Sntl-Admin", ARN: "arn:aws:iam::123456789012:role/Sntl-Admin", Path: "/", IsSentinelManaged: true},
		},
		Findings:            []deploy.DeploymentFinding{},
		IsManagementAccount: false,
	}

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	exitCode := outputDiscoverJSON(stdout, stderr, result)

	if exitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify valid JSON
	var jsonOutput DiscoverJSONOutput
	if err := json.Unmarshal([]byte(output), &jsonOutput); err != nil {
		t.Fatalf("Invalid JSON output: %v", err)
	}

	// Verify fields
	if jsonOutput.AccountID != "123456789012" {
		t.Errorf("Expected account ID 123456789012, got %s", jsonOutput.AccountID)
	}
	if jsonOutput.CustomRolesCount != 1 {
		t.Errorf("Expected 1 custom role, got %d", jsonOutput.CustomRolesCount)
	}
	if jsonOutput.SentinelRolesCount != 1 {
		t.Errorf("Expected 1 Sentinel role, got %d", jsonOutput.SentinelRolesCount)
	}
	if !jsonOutput.SCPStatus.Deployed {
		t.Error("Expected SCP to be deployed")
	}
	if jsonOutput.HasCriticalIssues {
		t.Error("Expected no critical issues")
	}
}

func TestOutputDiscoverJSON_WithFindings(t *testing.T) {
	result := &discover.DiscoveryResult{
		AccountID: "123456789012",
		SCPStatus: discover.SCPDeploymentStatus{Deployed: false},
		CustomRoles: []discover.RoleInfo{},
		SentinelRoles: []discover.RoleInfo{
			{Name: "Sntl-Admin", ARN: "arn:aws:iam::123456789012:role/Sntl-Admin", Path: "/", IsSentinelManaged: true},
		},
		Findings: []deploy.DeploymentFinding{
			{
				CheckID:     "ENV-02",
				Category:    "IAM",
				RiskLevel:   deploy.RiskLevelHigh,
				Resource:    "arn:aws:iam::123456789012:role/Sntl-Admin",
				Message:     "Sentinel role not protected",
				Remediation: "Deploy SCP",
			},
		},
		IsManagementAccount: false,
	}

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	exitCode := outputDiscoverJSON(stdout, stderr, result)

	if exitCode != 1 {
		t.Errorf("Expected exit code 1 (HIGH finding), got %d", exitCode)
	}

	output := readFile(t, stdout)

	var jsonOutput DiscoverJSONOutput
	if err := json.Unmarshal([]byte(output), &jsonOutput); err != nil {
		t.Fatalf("Invalid JSON output: %v", err)
	}

	if !jsonOutput.HasCriticalIssues {
		t.Error("Expected critical issues flag to be true")
	}
	if len(jsonOutput.Findings) != 1 {
		t.Errorf("Expected 1 finding, got %d", len(jsonOutput.Findings))
	}
	if jsonOutput.RiskSummary[deploy.RiskLevelHigh] != 1 {
		t.Errorf("Expected 1 HIGH risk finding, got %d", jsonOutput.RiskSummary[deploy.RiskLevelHigh])
	}
}

// ============================================================================
// Tests for SCPDiscoverCommand with mock Discoverer
// ============================================================================

func TestSCPDiscoverCommand_Success(t *testing.T) {
	iamClient := &mockDiscoverIAMClient{
		ListRolesFunc: func(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
			return &iam.ListRolesOutput{
				Roles: []iamtypes.Role{
					{
						RoleName: aws.String("Sntl-Admin"),
						Arn:      aws.String("arn:aws:iam::123456789012:role/Sntl-Admin"),
						Path:     aws.String("/"),
					},
				},
			}, nil
		},
	}

	orgsClient := &mockDiscoverOrgsClient{
		ListPoliciesFunc: func(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
			return &organizations.ListPoliciesOutput{
				Policies: []orgtypes.PolicySummary{},
			}, nil
		},
	}

	stsClient := &mockDiscoverSTSClient{
		GetCallerIdentityFunc: func(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
			return &sts.GetCallerIdentityOutput{
				Account: aws.String("123456789012"),
			}, nil
		},
	}

	discoverer := discover.NewDiscovererWithClients(iamClient, orgsClient, stsClient)

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPDiscoverCommandInput{
		Discoverer: discoverer,
		Stdout:     stdout,
		Stderr:     stderr,
	}

	exitCode := SCPDiscoverCommand(context.Background(), input)

	// Exit code 1 because SCP not deployed and Sentinel role exists
	if exitCode != 1 {
		t.Errorf("Expected exit code 1, got %d", exitCode)
	}

	output := readFile(t, stdout)
	if !strings.Contains(output, "SCP Console Access Enforcement Audit") {
		t.Error("Missing audit header in output")
	}
}

func TestSCPDiscoverCommand_JSONOutput(t *testing.T) {
	iamClient := &mockDiscoverIAMClient{
		ListRolesFunc: func(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
			return &iam.ListRolesOutput{
				Roles: []iamtypes.Role{},
			}, nil
		},
	}

	orgsClient := &mockDiscoverOrgsClient{
		ListPoliciesFunc: func(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
			// Return a console-deny SCP so we don't get HIGH findings
			return &organizations.ListPoliciesOutput{
				Policies: []orgtypes.PolicySummary{
					{
						Id:   aws.String("p-12345678"),
						Name: aws.String("SentinelConsoleAccessDeny"),
						Type: "SERVICE_CONTROL_POLICY",
					},
				},
			}, nil
		},
		DescribePolicyFunc: func(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
			// Return SCP content with console-deny pattern
			content := `{
				"Version": "2012-10-17",
				"Statement": [{
					"Effect": "Deny",
					"Action": "*",
					"Resource": "*",
					"Condition": {
						"StringLike": {
							"aws:PrincipalArn": "arn:aws:iam::*:role/Sntl-*"
						}
					}
				}]
			}`
			return &organizations.DescribePolicyOutput{
				Policy: &orgtypes.Policy{
					PolicySummary: &orgtypes.PolicySummary{
						Id:   aws.String("p-12345678"),
						Name: aws.String("SentinelConsoleAccessDeny"),
						Type: "SERVICE_CONTROL_POLICY",
					},
					Content: aws.String(content),
				},
			}, nil
		},
	}

	stsClient := &mockDiscoverSTSClient{}

	discoverer := discover.NewDiscovererWithClients(iamClient, orgsClient, stsClient)

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPDiscoverCommandInput{
		Discoverer: discoverer,
		JSONOutput: true,
		Stdout:     stdout,
		Stderr:     stderr,
	}

	exitCode := SCPDiscoverCommand(context.Background(), input)

	// Exit code 0 because SCP is deployed and no Sentinel roles exist
	if exitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify valid JSON
	var jsonOutput DiscoverJSONOutput
	if err := json.Unmarshal([]byte(output), &jsonOutput); err != nil {
		t.Fatalf("Invalid JSON output: %v", err)
	}
}

// ============================================================================
// Tests for exit code logic
// ============================================================================

func TestCalculateDiscoverExitCode(t *testing.T) {
	tests := []struct {
		name        string
		riskSummary map[deploy.RiskLevel]int
		expected    int
	}{
		{
			name:        "no findings",
			riskSummary: map[deploy.RiskLevel]int{},
			expected:    0,
		},
		{
			name: "only LOW findings",
			riskSummary: map[deploy.RiskLevel]int{
				deploy.RiskLevelLow: 2,
			},
			expected: 0,
		},
		{
			name: "only MEDIUM findings",
			riskSummary: map[deploy.RiskLevel]int{
				deploy.RiskLevelMedium: 1,
			},
			expected: 0,
		},
		{
			name: "HIGH findings",
			riskSummary: map[deploy.RiskLevel]int{
				deploy.RiskLevelHigh: 1,
			},
			expected: 1,
		},
		{
			name: "mixed findings with HIGH",
			riskSummary: map[deploy.RiskLevel]int{
				deploy.RiskLevelHigh:   1,
				deploy.RiskLevelMedium: 2,
				deploy.RiskLevelLow:    3,
			},
			expected: 1,
		},
		{
			name: "UNKNOWN findings",
			riskSummary: map[deploy.RiskLevel]int{
				deploy.RiskLevelUnknown: 1,
			},
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := calculateDiscoverExitCode(tt.riskSummary)
			if result != tt.expected {
				t.Errorf("Expected exit code %d, got %d", tt.expected, result)
			}
		})
	}
}

// ============================================================================
// Test Helpers
// ============================================================================

func createTempFiles(t *testing.T) (*os.File, *os.File) {
	stdout, err := os.CreateTemp("", "stdout-*")
	if err != nil {
		t.Fatalf("Failed to create temp stdout: %v", err)
	}
	stderr, err := os.CreateTemp("", "stderr-*")
	if err != nil {
		t.Fatalf("Failed to create temp stderr: %v", err)
	}
	return stdout, stderr
}

// Note: readFile helper is defined in bootstrap_test.go and shared across test files
