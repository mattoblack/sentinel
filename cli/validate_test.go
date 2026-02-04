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
	"github.com/byteness/aws-vault/v7/discover"
	"github.com/byteness/aws-vault/v7/scpgen"
)

// ============================================================================
// Mock Clients for Validation Tests
// ============================================================================

type mockValidateIAMClient struct {
	ListRolesFunc func(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error)
}

func (m *mockValidateIAMClient) ListRoles(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	if m.ListRolesFunc != nil {
		return m.ListRolesFunc(ctx, params, optFns...)
	}
	return &iam.ListRolesOutput{}, nil
}

type mockValidateOrgsClient struct {
	ListPoliciesFunc         func(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error)
	DescribePolicyFunc       func(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error)
	DescribeOrganizationFunc func(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error)
	ListTargetsForPolicyFunc func(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error)
}

func (m *mockValidateOrgsClient) ListPolicies(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
	if m.ListPoliciesFunc != nil {
		return m.ListPoliciesFunc(ctx, params, optFns...)
	}
	return &organizations.ListPoliciesOutput{}, nil
}

func (m *mockValidateOrgsClient) DescribePolicy(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
	if m.DescribePolicyFunc != nil {
		return m.DescribePolicyFunc(ctx, params, optFns...)
	}
	return &organizations.DescribePolicyOutput{}, nil
}

func (m *mockValidateOrgsClient) DescribeOrganization(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	if m.DescribeOrganizationFunc != nil {
		return m.DescribeOrganizationFunc(ctx, params, optFns...)
	}
	return &organizations.DescribeOrganizationOutput{}, nil
}

func (m *mockValidateOrgsClient) ListTargetsForPolicy(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error) {
	if m.ListTargetsForPolicyFunc != nil {
		return m.ListTargetsForPolicyFunc(ctx, params, optFns...)
	}
	return &organizations.ListTargetsForPolicyOutput{}, nil
}

type mockValidateSTSClient struct {
	GetCallerIdentityFunc func(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

func (m *mockValidateSTSClient) GetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if m.GetCallerIdentityFunc != nil {
		return m.GetCallerIdentityFunc(ctx, params, optFns...)
	}
	return &sts.GetCallerIdentityOutput{
		Account: aws.String("123456789012"),
	}, nil
}

// ============================================================================
// Test: Human Output - Validation Passed
// ============================================================================

func TestSCPValidateCommand_HumanOutput_ValidationPassed(t *testing.T) {
	// Generate canonical SCP content
	scpOutput, err := scpgen.Generate(scpgen.GenerateInput{TVMLambdaRoleName: "SentinelTvmLambdaRole"})
	if err != nil {
		t.Fatalf("Failed to generate SCP: %v", err)
	}
	scpContent := scpOutput.PolicyJSON

	iamClient := &mockValidateIAMClient{
		ListRolesFunc: func(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
			return &iam.ListRolesOutput{
				Roles: []iamtypes.Role{
					{
						RoleName: aws.String("Sntl-Admin"),
						Arn:      aws.String("arn:aws:iam::123456789012:role/Sntl-Admin"),
						Path:     aws.String("/"),
					},
					{
						RoleName: aws.String("BreakGlass-Emergency"),
						Arn:      aws.String("arn:aws:iam::123456789012:role/BreakGlass-Emergency"),
						Path:     aws.String("/"),
					},
				},
			}, nil
		},
	}

	orgsClient := &mockValidateOrgsClient{
		ListPoliciesFunc: func(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
			return &organizations.ListPoliciesOutput{
				Policies: []orgtypes.PolicySummary{
					{
						Id:   aws.String("p-12345678"),
						Name: aws.String("SentinelConsoleDeny"),
						Type: "SERVICE_CONTROL_POLICY",
					},
				},
			}, nil
		},
		DescribePolicyFunc: func(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
			return &organizations.DescribePolicyOutput{
				Policy: &orgtypes.Policy{
					PolicySummary: &orgtypes.PolicySummary{
						Id:   aws.String("p-12345678"),
						Name: aws.String("SentinelConsoleDeny"),
						Type: "SERVICE_CONTROL_POLICY",
					},
					Content: aws.String(scpContent),
				},
			}, nil
		},
		DescribeOrganizationFunc: func(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
			return &organizations.DescribeOrganizationOutput{
				Organization: &orgtypes.Organization{
					MasterAccountId: aws.String("999999999999"), // Different from caller
				},
			}, nil
		},
		ListTargetsForPolicyFunc: func(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error) {
			return &organizations.ListTargetsForPolicyOutput{
				Targets: []orgtypes.PolicyTargetSummary{
					{
						TargetId: aws.String("r-xxxx"),
						Name:     aws.String("Root"),
						Type:     "ROOT",
						Arn:      aws.String("arn:aws:organizations::999999999999:root/o-xxxxxxxxxx/r-xxxx"),
					},
				},
			}, nil
		},
	}

	stsClient := &mockValidateSTSClient{
		GetCallerIdentityFunc: func(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
			return &sts.GetCallerIdentityOutput{
				Account: aws.String("123456789012"),
			}, nil
		},
	}

	validator := discover.NewSCPValidatorWithClients(orgsClient, stsClient, iamClient)

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPValidateCommandInput{
		Validator: validator,
		Stdout:    stdout,
		Stderr:    stderr,
	}

	exitCode := SCPValidateCommand(context.Background(), input)

	if exitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify key output sections
	if !strings.Contains(output, "SCP Validation Results") {
		t.Error("Missing validation results header")
	}
	if !strings.Contains(output, "Status: DEPLOYED") {
		t.Error("Missing DEPLOYED status")
	}
	if !strings.Contains(output, "EXEMPTED") {
		t.Error("Missing EXEMPTED status for BreakGlass")
	}
	if !strings.Contains(output, "Validation: PASSED") {
		t.Error("Missing PASSED validation status")
	}
}

// ============================================================================
// Test: Human Output - Validation Failed
// ============================================================================

func TestSCPValidateCommand_HumanOutput_ValidationFailed(t *testing.T) {
	iamClient := &mockValidateIAMClient{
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

	orgsClient := &mockValidateOrgsClient{
		ListPoliciesFunc: func(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
			// Return no SCP policies
			return &organizations.ListPoliciesOutput{
				Policies: []orgtypes.PolicySummary{},
			}, nil
		},
		DescribeOrganizationFunc: func(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
			return &organizations.DescribeOrganizationOutput{
				Organization: &orgtypes.Organization{
					MasterAccountId: aws.String("999999999999"), // Different from caller
				},
			}, nil
		},
	}

	stsClient := &mockValidateSTSClient{
		GetCallerIdentityFunc: func(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
			return &sts.GetCallerIdentityOutput{
				Account: aws.String("123456789012"),
			}, nil
		},
	}

	validator := discover.NewSCPValidatorWithClients(orgsClient, stsClient, iamClient)

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPValidateCommandInput{
		Validator: validator,
		Stdout:    stdout,
		Stderr:    stderr,
	}

	exitCode := SCPValidateCommand(context.Background(), input)

	if exitCode != 1 {
		t.Errorf("Expected exit code 1, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify key output sections
	if !strings.Contains(output, "Status: NOT DEPLOYED") {
		t.Error("Missing NOT DEPLOYED status")
	}
	if !strings.Contains(output, "[HIGH]") {
		t.Error("Missing HIGH finding")
	}
	if !strings.Contains(output, "Validation: FAILED") {
		t.Error("Missing FAILED validation status")
	}
}

// ============================================================================
// Test: Human Output - Management Account
// ============================================================================

func TestSCPValidateCommand_HumanOutput_ManagementAccount(t *testing.T) {
	iamClient := &mockValidateIAMClient{}

	orgsClient := &mockValidateOrgsClient{
		DescribeOrganizationFunc: func(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
			return &organizations.DescribeOrganizationOutput{
				Organization: &orgtypes.Organization{
					MasterAccountId: aws.String("123456789012"), // Same as caller
				},
			}, nil
		},
	}

	stsClient := &mockValidateSTSClient{
		GetCallerIdentityFunc: func(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
			return &sts.GetCallerIdentityOutput{
				Account: aws.String("123456789012"),
			}, nil
		},
	}

	validator := discover.NewSCPValidatorWithClients(orgsClient, stsClient, iamClient)

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPValidateCommandInput{
		Validator: validator,
		Stdout:    stdout,
		Stderr:    stderr,
	}

	exitCode := SCPValidateCommand(context.Background(), input)

	if exitCode != 1 {
		t.Errorf("Expected exit code 1, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify management account error
	if !strings.Contains(output, "ERROR: Management Account Detected") {
		t.Error("Missing management account error")
	}
	if !strings.Contains(output, "SCPs do not apply to management account") {
		t.Error("Missing management account explanation")
	}
}

// ============================================================================
// Test: JSON Output - Validation Passed
// ============================================================================

func TestSCPValidateCommand_JSONOutput_ValidationPassed(t *testing.T) {
	// Generate canonical SCP content
	scpOutput, err := scpgen.Generate(scpgen.GenerateInput{TVMLambdaRoleName: "SentinelTvmLambdaRole"})
	if err != nil {
		t.Fatalf("Failed to generate SCP: %v", err)
	}
	scpContent := scpOutput.PolicyJSON

	iamClient := &mockValidateIAMClient{
		ListRolesFunc: func(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
			return &iam.ListRolesOutput{
				Roles: []iamtypes.Role{
					{
						RoleName: aws.String("Sntl-Admin"),
						Arn:      aws.String("arn:aws:iam::123456789012:role/Sntl-Admin"),
						Path:     aws.String("/"),
					},
					{
						RoleName: aws.String("BreakGlass-Emergency"),
						Arn:      aws.String("arn:aws:iam::123456789012:role/BreakGlass-Emergency"),
						Path:     aws.String("/"),
					},
				},
			}, nil
		},
	}

	orgsClient := &mockValidateOrgsClient{
		ListPoliciesFunc: func(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
			return &organizations.ListPoliciesOutput{
				Policies: []orgtypes.PolicySummary{
					{
						Id:   aws.String("p-12345678"),
						Name: aws.String("SentinelConsoleDeny"),
						Type: "SERVICE_CONTROL_POLICY",
					},
				},
			}, nil
		},
		DescribePolicyFunc: func(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
			return &organizations.DescribePolicyOutput{
				Policy: &orgtypes.Policy{
					PolicySummary: &orgtypes.PolicySummary{
						Id:   aws.String("p-12345678"),
						Name: aws.String("SentinelConsoleDeny"),
						Type: "SERVICE_CONTROL_POLICY",
					},
					Content: aws.String(scpContent),
				},
			}, nil
		},
		DescribeOrganizationFunc: func(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
			return &organizations.DescribeOrganizationOutput{
				Organization: &orgtypes.Organization{
					MasterAccountId: aws.String("999999999999"), // Different from caller
				},
			}, nil
		},
		ListTargetsForPolicyFunc: func(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error) {
			return &organizations.ListTargetsForPolicyOutput{
				Targets: []orgtypes.PolicyTargetSummary{
					{
						TargetId: aws.String("r-xxxx"),
						Name:     aws.String("Root"),
						Type:     "ROOT",
						Arn:      aws.String("arn:aws:organizations::999999999999:root/o-xxxxxxxxxx/r-xxxx"),
					},
				},
			}, nil
		},
	}

	stsClient := &mockValidateSTSClient{
		GetCallerIdentityFunc: func(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
			return &sts.GetCallerIdentityOutput{
				Account: aws.String("123456789012"),
			}, nil
		},
	}

	validator := discover.NewSCPValidatorWithClients(orgsClient, stsClient, iamClient)

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPValidateCommandInput{
		Validator:  validator,
		JSONOutput: true,
		Stdout:     stdout,
		Stderr:     stderr,
	}

	exitCode := SCPValidateCommand(context.Background(), input)

	if exitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify valid JSON
	var jsonOutput SCPValidationJSONOutput
	if err := json.Unmarshal([]byte(output), &jsonOutput); err != nil {
		t.Fatalf("Invalid JSON output: %v", err)
	}

	// Verify fields
	if jsonOutput.AccountID != "123456789012" {
		t.Errorf("Expected account ID 123456789012, got %s", jsonOutput.AccountID)
	}
	if !jsonOutput.SCPDeployed {
		t.Error("Expected SCP to be deployed")
	}
	if !jsonOutput.ValidationPassed {
		t.Error("Expected validation to pass")
	}
	if !jsonOutput.BreakGlassExempted {
		t.Error("Expected BreakGlass to be exempted")
	}
}

// ============================================================================
// Test: JSON Output - Validation Failed
// ============================================================================

func TestSCPValidateCommand_JSONOutput_ValidationFailed(t *testing.T) {
	iamClient := &mockValidateIAMClient{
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

	orgsClient := &mockValidateOrgsClient{
		ListPoliciesFunc: func(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
			// Return no SCP policies
			return &organizations.ListPoliciesOutput{
				Policies: []orgtypes.PolicySummary{},
			}, nil
		},
		DescribeOrganizationFunc: func(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
			return &organizations.DescribeOrganizationOutput{
				Organization: &orgtypes.Organization{
					MasterAccountId: aws.String("999999999999"), // Different from caller
				},
			}, nil
		},
	}

	stsClient := &mockValidateSTSClient{
		GetCallerIdentityFunc: func(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
			return &sts.GetCallerIdentityOutput{
				Account: aws.String("123456789012"),
			}, nil
		},
	}

	validator := discover.NewSCPValidatorWithClients(orgsClient, stsClient, iamClient)

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPValidateCommandInput{
		Validator:  validator,
		JSONOutput: true,
		Stdout:     stdout,
		Stderr:     stderr,
	}

	exitCode := SCPValidateCommand(context.Background(), input)

	if exitCode != 1 {
		t.Errorf("Expected exit code 1, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify valid JSON
	var jsonOutput SCPValidationJSONOutput
	if err := json.Unmarshal([]byte(output), &jsonOutput); err != nil {
		t.Fatalf("Invalid JSON output: %v", err)
	}

	// Verify fields
	if jsonOutput.SCPDeployed {
		t.Error("Expected SCP to not be deployed")
	}
	if jsonOutput.ValidationPassed {
		t.Error("Expected validation to fail")
	}
	if jsonOutput.RiskSummary["HIGH"] < 1 {
		t.Error("Expected at least one HIGH finding")
	}
}

// ============================================================================
// Test: JSON Output - BreakGlass Not Exempted
// ============================================================================

func TestSCPValidateCommand_JSONOutput_BreakGlassNotExempted(t *testing.T) {
	// SCP content without BreakGlass exemption
	scpContentNoBreakGlass := `{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Sid": "DenyConsoleSntlRoles",
				"Effect": "Deny",
				"Action": "sts:AssumeRole",
				"Resource": ["arn:aws:iam::*:role/Sntl-*", "arn:aws:iam::*:role/sntl-*", "arn:aws:iam::*:role/SNTL-*"],
				"Condition": {
					"Null": {
						"sts:SourceIdentity": "true"
					}
				}
			}
		]
	}`

	iamClient := &mockValidateIAMClient{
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

	orgsClient := &mockValidateOrgsClient{
		ListPoliciesFunc: func(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
			return &organizations.ListPoliciesOutput{
				Policies: []orgtypes.PolicySummary{
					{
						Id:   aws.String("p-12345678"),
						Name: aws.String("SentinelConsoleDeny"),
						Type: "SERVICE_CONTROL_POLICY",
					},
				},
			}, nil
		},
		DescribePolicyFunc: func(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
			return &organizations.DescribePolicyOutput{
				Policy: &orgtypes.Policy{
					PolicySummary: &orgtypes.PolicySummary{
						Id:   aws.String("p-12345678"),
						Name: aws.String("SentinelConsoleDeny"),
						Type: "SERVICE_CONTROL_POLICY",
					},
					Content: aws.String(scpContentNoBreakGlass),
				},
			}, nil
		},
		DescribeOrganizationFunc: func(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
			return &organizations.DescribeOrganizationOutput{
				Organization: &orgtypes.Organization{
					MasterAccountId: aws.String("999999999999"), // Different from caller
				},
			}, nil
		},
		ListTargetsForPolicyFunc: func(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error) {
			return &organizations.ListTargetsForPolicyOutput{
				Targets: []orgtypes.PolicyTargetSummary{},
			}, nil
		},
	}

	stsClient := &mockValidateSTSClient{
		GetCallerIdentityFunc: func(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
			return &sts.GetCallerIdentityOutput{
				Account: aws.String("123456789012"),
			}, nil
		},
	}

	validator := discover.NewSCPValidatorWithClients(orgsClient, stsClient, iamClient)

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPValidateCommandInput{
		Validator:  validator,
		JSONOutput: true,
		Stdout:     stdout,
		Stderr:     stderr,
	}

	exitCode := SCPValidateCommand(context.Background(), input)

	if exitCode != 1 {
		t.Errorf("Expected exit code 1, got %d", exitCode)
	}

	output := readFile(t, stdout)

	// Verify valid JSON
	var jsonOutput SCPValidationJSONOutput
	if err := json.Unmarshal([]byte(output), &jsonOutput); err != nil {
		t.Fatalf("Invalid JSON output: %v", err)
	}

	// Verify fields
	if jsonOutput.BreakGlassExempted {
		t.Error("Expected BreakGlass to not be exempted")
	}
	if jsonOutput.ValidationPassed {
		t.Error("Expected validation to fail")
	}
	if jsonOutput.RiskSummary["HIGH"] < 1 {
		t.Error("Expected at least one HIGH finding for missing BreakGlass exemption")
	}
}

// ============================================================================
// Test: Skip Warning Flag
// ============================================================================

func TestSCPValidateCommand_SkipWarningFlag(t *testing.T) {
	// Generate canonical SCP content
	scpOutput, err := scpgen.Generate(scpgen.GenerateInput{TVMLambdaRoleName: "SentinelTvmLambdaRole"})
	if err != nil {
		t.Fatalf("Failed to generate SCP: %v", err)
	}
	scpContent := scpOutput.PolicyJSON

	iamClient := &mockValidateIAMClient{
		ListRolesFunc: func(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
			return &iam.ListRolesOutput{
				Roles: []iamtypes.Role{
					{
						RoleName: aws.String("Sntl-Admin"),
						Arn:      aws.String("arn:aws:iam::123456789012:role/Sntl-Admin"),
						Path:     aws.String("/"),
					},
					{
						RoleName: aws.String("BreakGlass-Emergency"),
						Arn:      aws.String("arn:aws:iam::123456789012:role/BreakGlass-Emergency"),
						Path:     aws.String("/"),
					},
				},
			}, nil
		},
	}

	orgsClient := &mockValidateOrgsClient{
		ListPoliciesFunc: func(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
			return &organizations.ListPoliciesOutput{
				Policies: []orgtypes.PolicySummary{
					{
						Id:   aws.String("p-12345678"),
						Name: aws.String("SentinelConsoleDeny"),
						Type: "SERVICE_CONTROL_POLICY",
					},
				},
			}, nil
		},
		DescribePolicyFunc: func(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
			return &organizations.DescribePolicyOutput{
				Policy: &orgtypes.Policy{
					PolicySummary: &orgtypes.PolicySummary{
						Id:   aws.String("p-12345678"),
						Name: aws.String("SentinelConsoleDeny"),
						Type: "SERVICE_CONTROL_POLICY",
					},
					Content: aws.String(scpContent),
				},
			}, nil
		},
		DescribeOrganizationFunc: func(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
			return &organizations.DescribeOrganizationOutput{
				Organization: &orgtypes.Organization{
					MasterAccountId: aws.String("999999999999"), // Different from caller
				},
			}, nil
		},
		ListTargetsForPolicyFunc: func(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error) {
			return &organizations.ListTargetsForPolicyOutput{
				Targets: []orgtypes.PolicyTargetSummary{
					{
						TargetId: aws.String("r-xxxx"),
						Name:     aws.String("Root"),
						Type:     "ROOT",
						Arn:      aws.String("arn:aws:organizations::999999999999:root/o-xxxxxxxxxx/r-xxxx"),
					},
				},
			}, nil
		},
	}

	stsClient := &mockValidateSTSClient{
		GetCallerIdentityFunc: func(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
			return &sts.GetCallerIdentityOutput{
				Account: aws.String("123456789012"),
			}, nil
		},
	}

	validator := discover.NewSCPValidatorWithClients(orgsClient, stsClient, iamClient)

	stdout, stderr := createTempFiles(t)
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPValidateCommandInput{
		Validator:   validator,
		SkipWarning: true, // Skip 5-second countdown
		Stdout:      stdout,
		Stderr:      stderr,
	}

	exitCode := SCPValidateCommand(context.Background(), input)

	if exitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", exitCode)
	}

	// Verify command completes quickly (no 5-second countdown)
	// Note: In tests, warnings are auto-skipped because test files aren't TTYs
	// This test verifies the flag is accepted and doesn't break anything
}
