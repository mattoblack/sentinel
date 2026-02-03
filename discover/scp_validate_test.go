package discover

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgstypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/byteness/aws-vault/v7/deploy"
	"github.com/byteness/aws-vault/v7/scpgen"
)

// ============================================================================
// Test: Management Account Blocked
// ============================================================================

func TestSCPValidator_ManagementAccountBlocked(t *testing.T) {
	mgmtAccountID := "111111111111"

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(mgmtAccountID),
		},
	}

	mockIAM := &mockIAMClient{}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if !result.IsManagementAccount {
		t.Error("Expected IsManagementAccount=true")
	}

	if result.ValidationPassed {
		t.Error("Expected ValidationPassed=false for management account")
	}

	// Should have exactly one HIGH finding for VAL-01
	if len(result.Findings) != 1 {
		t.Fatalf("Expected 1 finding, got %d", len(result.Findings))
	}

	if result.Findings[0].CheckID != "VAL-01" {
		t.Errorf("Expected CheckID VAL-01, got %s", result.Findings[0].CheckID)
	}

	if result.Findings[0].RiskLevel != deploy.RiskLevelHigh {
		t.Errorf("Expected HIGH risk, got %s", result.Findings[0].RiskLevel)
	}
}

// ============================================================================
// Test: No SCP Deployed
// ============================================================================

func TestSCPValidator_NoSCPDeployed(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{
				{
					Id:   aws.String("p-FullAWSAccess"),
					Name: aws.String("FullAWSAccess"),
				},
			},
		},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{
				{
					RoleName: aws.String("Sntl-Developer"),
					Arn:      aws.String("arn:aws:iam::222222222222:role/Sntl-Developer"),
					Path:     aws.String("/"),
				},
			},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if result.IsManagementAccount {
		t.Error("Expected IsManagementAccount=false")
	}

	if result.SCPDeployed {
		t.Error("Expected SCPDeployed=false")
	}

	if result.ValidationPassed {
		t.Error("Expected ValidationPassed=false when no SCP deployed")
	}

	// Should have HIGH finding for VAL-02 (no SCP) and VAL-06 (role not protected)
	hasVAL02 := false
	hasVAL06 := false
	for _, finding := range result.Findings {
		if finding.CheckID == "VAL-02" && finding.RiskLevel == deploy.RiskLevelHigh {
			hasVAL02 = true
		}
		if finding.CheckID == "VAL-06" && finding.RiskLevel == deploy.RiskLevelHigh {
			hasVAL06 = true
		}
	}

	if !hasVAL02 {
		t.Error("Expected VAL-02 HIGH finding for no SCP deployed")
	}
	if !hasVAL06 {
		t.Error("Expected VAL-06 HIGH finding for role not protected")
	}
}

// ============================================================================
// Test: SCP Deployed - Exact Match
// ============================================================================

func TestSCPValidator_SCPDeployed_ExactMatch(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	// Generate canonical SCP
	output, err := scpgen.Generate(scpgen.GenerateInput{})
	if err != nil {
		t.Fatalf("Failed to generate canonical SCP: %v", err)
	}

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{
				{
					Id:   aws.String("p-12345678"),
					Name: aws.String("ConsoleDenySntlRoles"),
				},
			},
		},
		describePolicyOutputs: map[string]*organizations.DescribePolicyOutput{
			"p-12345678": {
				Policy: &orgstypes.Policy{
					Content: aws.String(output.PolicyJSON),
				},
			},
		},
		listTargetsForPolicyOut: &organizations.ListTargetsForPolicyOutput{
			Targets: []orgstypes.PolicyTargetSummary{
				{
					TargetId: aws.String("r-abcd"),
					Name:     aws.String("Root"),
					Type:     orgstypes.TargetTypeRoot,
					Arn:      aws.String("arn:aws:organizations::111111111111:root/o-exampleorgid/r-abcd"),
				},
			},
		},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{
				{
					RoleName: aws.String("Sntl-Developer"),
					Arn:      aws.String("arn:aws:iam::222222222222:role/Sntl-Developer"),
					Path:     aws.String("/"),
				},
			},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if !result.SCPDeployed {
		t.Error("Expected SCPDeployed=true")
	}

	if !result.SCPContentMatches {
		t.Error("Expected SCPContentMatches=true")
	}

	if !result.BreakGlassExempted {
		t.Error("Expected BreakGlassExempted=true")
	}

	if len(result.AttachmentTargets) != 1 {
		t.Errorf("Expected 1 attachment target, got %d", len(result.AttachmentTargets))
	}

	if !result.ValidationPassed {
		t.Error("Expected ValidationPassed=true for exact match deployment")
	}

	// Should have INFO findings for VAL-04 (BreakGlass exempted) and VAL-05 (attached to root)
	hasVAL04Info := false
	hasVAL05Info := false
	for _, finding := range result.Findings {
		if finding.CheckID == "VAL-04" && finding.RiskLevel == deploy.RiskLevelInfo {
			hasVAL04Info = true
		}
		if finding.CheckID == "VAL-05" && finding.RiskLevel == deploy.RiskLevelInfo {
			hasVAL05Info = true
		}
	}

	if !hasVAL04Info {
		t.Error("Expected VAL-04 INFO finding for BreakGlass exempted")
	}
	if !hasVAL05Info {
		t.Error("Expected VAL-05 INFO finding for SCP attached to root")
	}
}

// ============================================================================
// Test: SCP Deployed - Heuristic Match (Modified Content)
// ============================================================================

func TestSCPValidator_SCPDeployed_HeuristicMatch(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	// Modified SCP that matches heuristically but not exactly
	modifiedSCP := `{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Sid": "CustomDenyConsole",
				"Effect": "Deny",
				"Action": "sts:AssumeRole",
				"Resource": "arn:aws:iam::*:role/Sntl-*",
				"Condition": {
					"Null": {
						"sts:SourceIdentity": "true"
					}
				}
			}
		]
	}`

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{
				{
					Id:   aws.String("p-modified"),
					Name: aws.String("ModifiedConsoleDeny"),
				},
			},
		},
		describePolicyOutputs: map[string]*organizations.DescribePolicyOutput{
			"p-modified": {
				Policy: &orgstypes.Policy{
					Content: aws.String(modifiedSCP),
				},
			},
		},
		listTargetsForPolicyOut: &organizations.ListTargetsForPolicyOutput{
			Targets: []orgstypes.PolicyTargetSummary{
				{
					TargetId: aws.String("r-abcd"),
					Name:     aws.String("Root"),
					Type:     orgstypes.TargetTypeRoot,
					Arn:      aws.String("arn:aws:organizations::111111111111:root/o-exampleorgid/r-abcd"),
				},
			},
		},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if !result.SCPDeployed {
		t.Error("Expected SCPDeployed=true")
	}

	if result.SCPContentMatches {
		t.Error("Expected SCPContentMatches=false for modified SCP")
	}

	// Should have MEDIUM finding for VAL-03 (content doesn't match)
	hasVAL03Medium := false
	for _, finding := range result.Findings {
		if finding.CheckID == "VAL-03" && finding.RiskLevel == deploy.RiskLevelMedium {
			hasVAL03Medium = true
		}
	}

	if !hasVAL03Medium {
		t.Error("Expected VAL-03 MEDIUM finding for content mismatch")
	}
}

// ============================================================================
// Test: BreakGlass Exempted
// ============================================================================

func TestSCPValidator_BreakGlassExempted(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	output, err := scpgen.Generate(scpgen.GenerateInput{})
	if err != nil {
		t.Fatalf("Failed to generate canonical SCP: %v", err)
	}

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{
				{
					Id:   aws.String("p-12345678"),
					Name: aws.String("ConsoleDenySntlRoles"),
				},
			},
		},
		describePolicyOutputs: map[string]*organizations.DescribePolicyOutput{
			"p-12345678": {
				Policy: &orgstypes.Policy{
					Content: aws.String(output.PolicyJSON),
				},
			},
		},
		listTargetsForPolicyOut: &organizations.ListTargetsForPolicyOutput{},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if !result.BreakGlassExempted {
		t.Error("Expected BreakGlassExempted=true for canonical SCP")
	}

	// Should have INFO finding for VAL-04 (BreakGlass properly exempted)
	hasVAL04Info := false
	for _, finding := range result.Findings {
		if finding.CheckID == "VAL-04" && finding.RiskLevel == deploy.RiskLevelInfo {
			hasVAL04Info = true
		}
	}

	if !hasVAL04Info {
		t.Error("Expected VAL-04 INFO finding for BreakGlass exempted")
	}
}

// ============================================================================
// Test: BreakGlass Not Exempted
// ============================================================================

func TestSCPValidator_BreakGlassNotExempted(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	// SCP without BreakGlass exemption
	scpWithoutBreakGlass := `{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Sid": "DenyConsoleSntlRoles",
				"Effect": "Deny",
				"Action": "sts:AssumeRole",
				"Resource": "arn:aws:iam::*:role/Sntl-*",
				"Condition": {
					"Null": {
						"sts:SourceIdentity": "true"
					}
				}
			}
		]
	}`

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{
				{
					Id:   aws.String("p-nobg"),
					Name: aws.String("ConsoleDenyNoBreakGlass"),
				},
			},
		},
		describePolicyOutputs: map[string]*organizations.DescribePolicyOutput{
			"p-nobg": {
				Policy: &orgstypes.Policy{
					Content: aws.String(scpWithoutBreakGlass),
				},
			},
		},
		listTargetsForPolicyOut: &organizations.ListTargetsForPolicyOutput{},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if result.BreakGlassExempted {
		t.Error("Expected BreakGlassExempted=false")
	}

	if result.ValidationPassed {
		t.Error("Expected ValidationPassed=false when BreakGlass not exempted")
	}

	// Should have HIGH finding for VAL-04 (BreakGlass not exempted)
	hasVAL04High := false
	for _, finding := range result.Findings {
		if finding.CheckID == "VAL-04" && finding.RiskLevel == deploy.RiskLevelHigh {
			hasVAL04High = true
		}
	}

	if !hasVAL04High {
		t.Error("Expected VAL-04 HIGH finding for BreakGlass not exempted")
	}
}

// ============================================================================
// Test: SCP Attached to Root
// ============================================================================

func TestSCPValidator_SCPAttachedToRoot(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	output, err := scpgen.Generate(scpgen.GenerateInput{})
	if err != nil {
		t.Fatalf("Failed to generate canonical SCP: %v", err)
	}

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{
				{
					Id:   aws.String("p-12345678"),
					Name: aws.String("ConsoleDenySntlRoles"),
				},
			},
		},
		describePolicyOutputs: map[string]*organizations.DescribePolicyOutput{
			"p-12345678": {
				Policy: &orgstypes.Policy{
					Content: aws.String(output.PolicyJSON),
				},
			},
		},
		listTargetsForPolicyOut: &organizations.ListTargetsForPolicyOutput{
			Targets: []orgstypes.PolicyTargetSummary{
				{
					TargetId: aws.String("r-abcd"),
					Name:     aws.String("Root"),
					Type:     orgstypes.TargetTypeRoot,
					Arn:      aws.String("arn:aws:organizations::111111111111:root/o-exampleorgid/r-abcd"),
				},
			},
		},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if len(result.AttachmentTargets) != 1 {
		t.Fatalf("Expected 1 attachment target, got %d", len(result.AttachmentTargets))
	}

	if result.AttachmentTargets[0].Type != "ROOT" {
		t.Errorf("Expected ROOT type, got %s", result.AttachmentTargets[0].Type)
	}

	// Should have INFO finding for VAL-05 (attached to root)
	hasVAL05Info := false
	for _, finding := range result.Findings {
		if finding.CheckID == "VAL-05" && finding.RiskLevel == deploy.RiskLevelInfo {
			hasVAL05Info = true
		}
	}

	if !hasVAL05Info {
		t.Error("Expected VAL-05 INFO finding for SCP attached to root")
	}
}

// ============================================================================
// Test: SCP Not Attached
// ============================================================================

func TestSCPValidator_SCPNotAttached(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	output, err := scpgen.Generate(scpgen.GenerateInput{})
	if err != nil {
		t.Fatalf("Failed to generate canonical SCP: %v", err)
	}

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{
				{
					Id:   aws.String("p-12345678"),
					Name: aws.String("ConsoleDenySntlRoles"),
				},
			},
		},
		describePolicyOutputs: map[string]*organizations.DescribePolicyOutput{
			"p-12345678": {
				Policy: &orgstypes.Policy{
					Content: aws.String(output.PolicyJSON),
				},
			},
		},
		listTargetsForPolicyOut: &organizations.ListTargetsForPolicyOutput{
			Targets: []orgstypes.PolicyTargetSummary{},
		},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if len(result.AttachmentTargets) != 0 {
		t.Errorf("Expected 0 attachment targets, got %d", len(result.AttachmentTargets))
	}

	if result.ValidationPassed {
		t.Error("Expected ValidationPassed=false when SCP not attached")
	}

	// Should have HIGH finding for VAL-05 (not attached)
	hasVAL05High := false
	for _, finding := range result.Findings {
		if finding.CheckID == "VAL-05" && finding.RiskLevel == deploy.RiskLevelHigh {
			hasVAL05High = true
		}
	}

	if !hasVAL05High {
		t.Error("Expected VAL-05 HIGH finding for SCP not attached")
	}
}

// ============================================================================
// Test: Role Enforcement - Protected
// ============================================================================

func TestSCPValidator_RoleEnforcement_Protected(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	output, err := scpgen.Generate(scpgen.GenerateInput{})
	if err != nil {
		t.Fatalf("Failed to generate canonical SCP: %v", err)
	}

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{
				{
					Id:   aws.String("p-12345678"),
					Name: aws.String("ConsoleDenySntlRoles"),
				},
			},
		},
		describePolicyOutputs: map[string]*organizations.DescribePolicyOutput{
			"p-12345678": {
				Policy: &orgstypes.Policy{
					Content: aws.String(output.PolicyJSON),
				},
			},
		},
		listTargetsForPolicyOut: &organizations.ListTargetsForPolicyOutput{
			Targets: []orgstypes.PolicyTargetSummary{
				{
					TargetId: aws.String("r-abcd"),
					Name:     aws.String("Root"),
					Type:     orgstypes.TargetTypeRoot,
					Arn:      aws.String("arn:aws:organizations::111111111111:root/o-exampleorgid/r-abcd"),
				},
			},
		},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{
				{
					RoleName: aws.String("Sntl-Developer"),
					Arn:      aws.String("arn:aws:iam::222222222222:role/Sntl-Developer"),
					Path:     aws.String("/"),
				},
			},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if len(result.RoleResults) != 1 {
		t.Fatalf("Expected 1 role result, got %d", len(result.RoleResults))
	}

	roleResult := result.RoleResults[0]
	if roleResult.Status != "PROTECTED" {
		t.Errorf("Expected status PROTECTED, got %s", roleResult.Status)
	}

	if roleResult.Severity != deploy.RiskLevelInfo {
		t.Errorf("Expected INFO severity, got %s", roleResult.Severity)
	}
}

// ============================================================================
// Test: Role Enforcement - Not Protected
// ============================================================================

func TestSCPValidator_RoleEnforcement_NotProtected(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{},
		},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{
				{
					RoleName: aws.String("Sntl-Admin"),
					Arn:      aws.String("arn:aws:iam::222222222222:role/Sntl-Admin"),
					Path:     aws.String("/"),
				},
			},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if len(result.RoleResults) != 1 {
		t.Fatalf("Expected 1 role result, got %d", len(result.RoleResults))
	}

	roleResult := result.RoleResults[0]
	if roleResult.Status != "NOT_PROTECTED" {
		t.Errorf("Expected status NOT_PROTECTED, got %s", roleResult.Status)
	}

	if roleResult.Severity != deploy.RiskLevelHigh {
		t.Errorf("Expected HIGH severity, got %s", roleResult.Severity)
	}

	if result.ValidationPassed {
		t.Error("Expected ValidationPassed=false when role not protected")
	}
}

// ============================================================================
// Test: Access Denied
// ============================================================================

func TestSCPValidator_AccessDenied(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesError: errors.New("AccessDeniedException: not authorized"),
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	// Should have UNKNOWN finding for access denied (not error return)
	hasUnknownFinding := false
	for _, finding := range result.Findings {
		if finding.RiskLevel == deploy.RiskLevelUnknown {
			hasUnknownFinding = true
		}
	}

	if !hasUnknownFinding {
		t.Error("Expected UNKNOWN finding for access denied")
	}
}

// ============================================================================
// Test: Validation Passed
// ============================================================================

func TestSCPValidator_ValidationPassed(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	output, err := scpgen.Generate(scpgen.GenerateInput{})
	if err != nil {
		t.Fatalf("Failed to generate canonical SCP: %v", err)
	}

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{
				{
					Id:   aws.String("p-12345678"),
					Name: aws.String("ConsoleDenySntlRoles"),
				},
			},
		},
		describePolicyOutputs: map[string]*organizations.DescribePolicyOutput{
			"p-12345678": {
				Policy: &orgstypes.Policy{
					Content: aws.String(output.PolicyJSON),
				},
			},
		},
		listTargetsForPolicyOut: &organizations.ListTargetsForPolicyOutput{
			Targets: []orgstypes.PolicyTargetSummary{
				{
					TargetId: aws.String("r-abcd"),
					Name:     aws.String("Root"),
					Type:     orgstypes.TargetTypeRoot,
					Arn:      aws.String("arn:aws:organizations::111111111111:root/o-exampleorgid/r-abcd"),
				},
			},
		},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{
				{
					RoleName: aws.String("Sntl-Developer"),
					Arn:      aws.String("arn:aws:iam::222222222222:role/Sntl-Developer"),
					Path:     aws.String("/"),
				},
				{
					RoleName: aws.String("BreakGlass-Emergency"),
					Arn:      aws.String("arn:aws:iam::222222222222:role/BreakGlass-Emergency"),
					Path:     aws.String("/"),
				},
			},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if !result.ValidationPassed {
		t.Error("Expected ValidationPassed=true for fully compliant deployment")
	}

	// Should have 2 role results: Sntl-Developer (PROTECTED) and BreakGlass-Emergency (EXEMPTED)
	if len(result.RoleResults) != 2 {
		t.Fatalf("Expected 2 role results, got %d", len(result.RoleResults))
	}

	hasProtected := false
	hasExempted := false
	for _, roleResult := range result.RoleResults {
		if roleResult.Status == "PROTECTED" && roleResult.RoleName == "Sntl-Developer" {
			hasProtected = true
		}
		if roleResult.Status == "EXEMPTED" && roleResult.RoleName == "BreakGlass-Emergency" {
			hasExempted = true
		}
	}

	if !hasProtected {
		t.Error("Expected PROTECTED status for Sntl-Developer role")
	}
	if !hasExempted {
		t.Error("Expected EXEMPTED status for BreakGlass-Emergency role")
	}
}

// ============================================================================
// Test: Validation Failed
// ============================================================================

func TestSCPValidator_ValidationFailed(t *testing.T) {
	memberAccountID := "222222222222"
	mgmtAccountID := "111111111111"

	mockOrgs := &mockOrganizationsClient{
		describeOrganizationOut: &organizations.DescribeOrganizationOutput{
			Organization: &orgstypes.Organization{
				MasterAccountId: aws.String(mgmtAccountID),
			},
		},
		listPoliciesOutput: &organizations.ListPoliciesOutput{
			Policies: []orgstypes.PolicySummary{},
		},
	}

	mockSTS := &mockSTSClient{
		getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
			Account: aws.String(memberAccountID),
		},
	}

	mockIAM := &mockIAMClient{
		listRolesOutput: &iam.ListRolesOutput{
			Roles: []iamtypes.Role{
				{
					RoleName: aws.String("Sntl-Developer"),
					Arn:      aws.String("arn:aws:iam::222222222222:role/Sntl-Developer"),
					Path:     aws.String("/"),
				},
			},
		},
	}

	validator := NewSCPValidatorWithClients(mockOrgs, mockSTS, mockIAM)
	result, err := validator.RunValidation(context.Background())

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if result.ValidationPassed {
		t.Error("Expected ValidationPassed=false when no SCP deployed")
	}

	// Should have at least one HIGH finding
	hasHighFinding := false
	for _, finding := range result.Findings {
		if finding.RiskLevel == deploy.RiskLevelHigh {
			hasHighFinding = true
			break
		}
	}

	if !hasHighFinding {
		t.Error("Expected at least one HIGH finding when validation fails")
	}
}
