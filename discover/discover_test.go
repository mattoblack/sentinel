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
// Mock IAM Client
// ============================================================================

type mockIAMClient struct {
	listRolesOutput *iam.ListRolesOutput
	listRolesPages  []*iam.ListRolesOutput
	listRolesError  error
	pageIndex       int
}

func (m *mockIAMClient) ListRoles(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	if m.listRolesError != nil {
		return nil, m.listRolesError
	}

	// Handle multi-page pagination
	if len(m.listRolesPages) > 0 {
		if m.pageIndex >= len(m.listRolesPages) {
			return &iam.ListRolesOutput{}, nil
		}
		output := m.listRolesPages[m.pageIndex]
		m.pageIndex++
		return output, nil
	}

	return m.listRolesOutput, nil
}

// ============================================================================
// Mock Organizations Client
// ============================================================================

type mockOrganizationsClient struct {
	listPoliciesOutput       *organizations.ListPoliciesOutput
	listPoliciesError        error
	describePolicyOutputs    map[string]*organizations.DescribePolicyOutput
	describePolicyError      error
	describeOrganizationOut  *organizations.DescribeOrganizationOutput
	describeOrganizationErr  error
	listTargetsForPolicyOut  *organizations.ListTargetsForPolicyOutput
	listTargetsForPolicyErr  error
}

func (m *mockOrganizationsClient) ListPolicies(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
	if m.listPoliciesError != nil {
		return nil, m.listPoliciesError
	}
	return m.listPoliciesOutput, nil
}

func (m *mockOrganizationsClient) DescribePolicy(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
	if m.describePolicyError != nil {
		return nil, m.describePolicyError
	}
	if m.describePolicyOutputs != nil && params.PolicyId != nil {
		if output, ok := m.describePolicyOutputs[*params.PolicyId]; ok {
			return output, nil
		}
	}
	return &organizations.DescribePolicyOutput{}, nil
}

func (m *mockOrganizationsClient) DescribeOrganization(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	if m.describeOrganizationErr != nil {
		return nil, m.describeOrganizationErr
	}
	if m.describeOrganizationOut != nil {
		return m.describeOrganizationOut, nil
	}
	return &organizations.DescribeOrganizationOutput{}, nil
}

func (m *mockOrganizationsClient) ListTargetsForPolicy(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error) {
	if m.listTargetsForPolicyErr != nil {
		return nil, m.listTargetsForPolicyErr
	}
	if m.listTargetsForPolicyOut != nil {
		return m.listTargetsForPolicyOut, nil
	}
	return &organizations.ListTargetsForPolicyOutput{}, nil
}

// ============================================================================
// Mock STS Client
// ============================================================================

type mockSTSClient struct {
	getCallerIdentityOutput *sts.GetCallerIdentityOutput
	getCallerIdentityError  error
}

func (m *mockSTSClient) GetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if m.getCallerIdentityError != nil {
		return nil, m.getCallerIdentityError
	}
	return m.getCallerIdentityOutput, nil
}

// ============================================================================
// Tests: isCustomRole
// ============================================================================

func TestIsCustomRole(t *testing.T) {
	tests := []struct {
		name     string
		role     iamtypes.Role
		expected bool
	}{
		{
			name: "custom role with default path",
			role: iamtypes.Role{
				RoleName: aws.String("MyCustomRole"),
				Path:     aws.String("/"),
			},
			expected: true,
		},
		{
			name: "service-linked role with exact path",
			role: iamtypes.Role{
				RoleName: aws.String("AWSServiceRoleForSupport"),
				Path:     aws.String("/aws-service-role/"),
			},
			expected: false,
		},
		{
			name: "service-linked role with sub-path",
			role: iamtypes.Role{
				RoleName: aws.String("AWSServiceRoleForTrustedAdvisor"),
				Path:     aws.String("/aws-service-role/trustedadvisor.amazonaws.com/"),
			},
			expected: false,
		},
		{
			name: "identity center reserved role",
			role: iamtypes.Role{
				RoleName: aws.String("AWSReservedSSO_AdministratorAccess_abc123"),
				Path:     aws.String("/aws-reserved/sso.amazonaws.com/"),
			},
			expected: false,
		},
		{
			name: "sentinel managed role",
			role: iamtypes.Role{
				RoleName: aws.String("Sntl-DevTeam"),
				Path:     aws.String("/"),
			},
			expected: true,
		},
		{
			name: "role with aws-reserved path but non-SSO name",
			role: iamtypes.Role{
				RoleName: aws.String("MyCustomRole"),
				Path:     aws.String("/aws-reserved/custom/"),
			},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isCustomRole(tt.role)
			if result != tt.expected {
				t.Errorf("isCustomRole() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// ============================================================================
// Tests: FilterSentinelRoles
// ============================================================================

func TestFilterSentinelRoles(t *testing.T) {
	tests := []struct {
		name     string
		roles    []RoleInfo
		expected int
	}{
		{
			name:     "empty input",
			roles:    []RoleInfo{},
			expected: 0,
		},
		{
			name: "mix of sentinel and non-sentinel roles",
			roles: []RoleInfo{
				{Name: "Sntl-DevTeam", IsSentinelManaged: true},
				{Name: "MyCustomRole", IsSentinelManaged: false},
				{Name: "Sntl-ProdAccess", IsSentinelManaged: true},
			},
			expected: 2,
		},
		{
			name: "all sentinel roles",
			roles: []RoleInfo{
				{Name: "Sntl-DevTeam", IsSentinelManaged: true},
				{Name: "Sntl-ProdAccess", IsSentinelManaged: true},
			},
			expected: 2,
		},
		{
			name: "no sentinel roles",
			roles: []RoleInfo{
				{Name: "MyCustomRole", IsSentinelManaged: false},
			},
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := FilterSentinelRoles(tt.roles)
			if len(result) != tt.expected {
				t.Errorf("FilterSentinelRoles() returned %d roles, want %d", len(result), tt.expected)
			}
		})
	}
}

// ============================================================================
// Tests: ListCustomRoles
// ============================================================================

func TestListCustomRoles(t *testing.T) {
	tests := []struct {
		name          string
		mockClient    *mockIAMClient
		expectedCount int
		expectError   bool
	}{
		{
			name: "single page with mix of roles",
			mockClient: &mockIAMClient{
				listRolesOutput: &iam.ListRolesOutput{
					Roles: []iamtypes.Role{
						{
							RoleName: aws.String("MyCustomRole"),
							Arn:      aws.String("arn:aws:iam::123456789012:role/MyCustomRole"),
							Path:     aws.String("/"),
						},
						{
							RoleName: aws.String("AWSServiceRoleForSupport"),
							Arn:      aws.String("arn:aws:iam::123456789012:role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport"),
							Path:     aws.String("/aws-service-role/support.amazonaws.com/"),
						},
						{
							RoleName: aws.String("Sntl-DevTeam"),
							Arn:      aws.String("arn:aws:iam::123456789012:role/Sntl-DevTeam"),
							Path:     aws.String("/"),
						},
					},
				},
			},
			expectedCount: 2, // MyCustomRole and Sntl-DevTeam
			expectError:   false,
		},
		{
			name: "multi-page pagination",
			mockClient: &mockIAMClient{
				listRolesPages: []*iam.ListRolesOutput{
					{
						Roles: []iamtypes.Role{
							{
								RoleName: aws.String("Role1"),
								Arn:      aws.String("arn:aws:iam::123456789012:role/Role1"),
								Path:     aws.String("/"),
							},
						},
						Marker: aws.String("page2"),
					},
					{
						Roles: []iamtypes.Role{
							{
								RoleName: aws.String("Role2"),
								Arn:      aws.String("arn:aws:iam::123456789012:role/Role2"),
								Path:     aws.String("/"),
							},
						},
					},
				},
			},
			expectedCount: 2,
			expectError:   false,
		},
		{
			name: "access denied error",
			mockClient: &mockIAMClient{
				listRolesError: errors.New("AccessDeniedException: User is not authorized"),
			},
			expectedCount: 0,
			expectError:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			discoverer := newRoleDiscovererWithClient(tt.mockClient)
			roles, err := discoverer.ListCustomRoles(context.Background())

			if tt.expectError {
				if err == nil {
					t.Error("Expected error but got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if len(roles) != tt.expectedCount {
				t.Errorf("Expected %d roles, got %d", tt.expectedCount, len(roles))
			}

			// Verify Sentinel-managed flag is set correctly
			for _, role := range roles {
				if role.Name == "Sntl-DevTeam" && !role.IsSentinelManaged {
					t.Error("Expected Sntl-DevTeam to have IsSentinelManaged=true")
				}
			}
		})
	}
}

// ============================================================================
// Tests: VerifyConsoleDenySCP
// ============================================================================

func TestVerifyConsoleDenySCP(t *testing.T) {
	tests := []struct {
		name                string
		mockClient          *mockOrganizationsClient
		expectedDeployed    bool
		expectedFindingRisk deploy.RiskLevel
		expectError         bool
	}{
		{
			name: "no SCPs found",
			mockClient: &mockOrganizationsClient{
				listPoliciesOutput: &organizations.ListPoliciesOutput{
					Policies: []orgstypes.PolicySummary{},
				},
			},
			expectedDeployed:    false,
			expectedFindingRisk: deploy.RiskLevelHigh,
			expectError:         false,
		},
		{
			name: "console-deny SCP found",
			mockClient: &mockOrganizationsClient{
				listPoliciesOutput: &organizations.ListPoliciesOutput{
					Policies: []orgstypes.PolicySummary{
						{
							Id:   aws.String("p-12345"),
							Name: aws.String("SentinelConsoleDeny"),
						},
					},
				},
				describePolicyOutputs: map[string]*organizations.DescribePolicyOutput{
					"p-12345": {
						Policy: &orgstypes.Policy{
							Content: aws.String(`{
								"Version": "2012-10-17",
								"Statement": [{
									"Effect": "Deny",
									"Action": "sts:AssumeRole",
									"Resource": "arn:aws:iam::*:role/Sntl-*",
									"Condition": {
										"Null": {
											"sts:SourceIdentity": "true"
										}
									}
								}]
							}`),
						},
					},
				},
			},
			expectedDeployed:    true,
			expectedFindingRisk: "",
			expectError:         false,
		},
		{
			name: "access denied",
			mockClient: &mockOrganizationsClient{
				listPoliciesError: errors.New("AccessDeniedException: not authorized"),
			},
			expectedDeployed:    false,
			expectedFindingRisk: deploy.RiskLevelUnknown,
			expectError:         false,
		},
		{
			name: "not in organization",
			mockClient: &mockOrganizationsClient{
				listPoliciesError: errors.New("AWSOrganizationsNotInUseException: account not in organization"),
			},
			expectedDeployed:    false,
			expectedFindingRisk: deploy.RiskLevelUnknown,
			expectError:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verifier := newSCPVerifierWithClient(tt.mockClient)
			status, findings, err := verifier.VerifyConsoleDenySCP(context.Background())

			if tt.expectError {
				if err == nil {
					t.Error("Expected error but got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if status.Deployed != tt.expectedDeployed {
				t.Errorf("Expected Deployed=%v, got %v", tt.expectedDeployed, status.Deployed)
			}

			if tt.expectedFindingRisk != "" {
				if len(findings) == 0 {
					t.Error("Expected findings but got none")
				} else if findings[0].RiskLevel != tt.expectedFindingRisk {
					t.Errorf("Expected finding risk %v, got %v", tt.expectedFindingRisk, findings[0].RiskLevel)
				}
			}
		})
	}
}

// ============================================================================
// Tests: isConsoleDenySCP (exact match)
// ============================================================================

func TestIsConsoleDenySCPExact_MatchesGenerated(t *testing.T) {
	// Generate canonical SCP
	output, err := scpgen.Generate(scpgen.GenerateInput{})
	if err != nil {
		t.Fatalf("failed to generate SCP: %v", err)
	}

	// Exact match should return true
	if !isConsoleDenySCPExact(output.PolicyJSON) {
		t.Error("expected exact match for generated SCP")
	}
}

func TestIsConsoleDenySCPExact_RejectsModified(t *testing.T) {
	// Generate canonical SCP and modify it
	output, err := scpgen.Generate(scpgen.GenerateInput{})
	if err != nil {
		t.Fatalf("failed to generate SCP: %v", err)
	}

	// Modify the Sid
	modifiedSCP := `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ModifiedSid",
      "Effect": "Deny",
      "Action": "sts:AssumeRole",
      "Resource": [
        "arn:aws:iam::*:role/Sntl-*",
        "arn:aws:iam::*:role/sntl-*",
        "arn:aws:iam::*:role/SNTL-*"
      ],
      "Condition": {
        "Null": {
          "sts:SourceIdentity": "true"
        },
        "ArnNotLike": {
          "aws:PrincipalArn": [
            "arn:aws:iam::*:role/BreakGlass-*"
          ]
        }
      }
    }
  ]
}`

	// Exact match should fail
	if isConsoleDenySCPExact(modifiedSCP) {
		t.Error("expected exact match to reject modified SCP")
	}

	_ = output // Suppress unused warning
}

func TestIsConsoleDenySCPExact_RejectsSourceIdentitySCP(t *testing.T) {
	// The old SourceIdentity SCP (deploy.SentinelSCPPolicy) should NOT match exact
	oldSCP := deploy.SentinelSCPPolicy

	if isConsoleDenySCPExact(oldSCP) {
		t.Error("expected exact match to reject old SourceIdentity SCP format")
	}
}

// ============================================================================
// Tests: isConsoleDenySCP (heuristic match)
// ============================================================================

func TestIsConsoleDenySCPHeuristic_MatchesModified(t *testing.T) {
	// Modified SCP with Deny + Sntl-* + SourceIdentity should pass heuristic
	modifiedSCP := `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CustomConsoleDeny",
      "Effect": "Deny",
      "Action": "sts:AssumeRole",
      "Resource": [
        "arn:aws:iam::*:role/Sntl-*"
      ],
      "Condition": {
        "Null": {
          "sts:SourceIdentity": "true"
        }
      }
    }
  ]
}`

	if !isConsoleDenySCPHeuristic(modifiedSCP) {
		t.Error("expected heuristic to match modified SCP with Deny + Sntl-* + SourceIdentity")
	}
}

func TestIsConsoleDenySCPHeuristic_RejectsNonSentinel(t *testing.T) {
	// The old SourceIdentity SCP targets Resource:"*" with no Sntl-* pattern
	oldSCP := deploy.SentinelSCPPolicy

	// Should NOT match heuristic (has SourceIdentity and Deny but no Sntl-* pattern)
	if isConsoleDenySCPHeuristic(oldSCP) {
		t.Error("expected heuristic to reject SCP without Sntl-* pattern")
	}
}

func TestIsConsoleDenySCPHeuristic_RequiresAllElements(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		expected bool
	}{
		{
			name: "has all elements",
			content: `{
				"Effect": "Deny",
				"Resource": "arn:aws:iam::*:role/Sntl-*",
				"Condition": {"Null": {"sts:SourceIdentity": "true"}}
			}`,
			expected: true,
		},
		{
			name: "missing Deny",
			content: `{
				"Effect": "Allow",
				"Resource": "arn:aws:iam::*:role/Sntl-*",
				"Condition": {"Null": {"sts:SourceIdentity": "true"}}
			}`,
			expected: false,
		},
		{
			name: "missing Sntl pattern",
			content: `{
				"Effect": "Deny",
				"Resource": "arn:aws:iam::*:role/*",
				"Condition": {"Null": {"sts:SourceIdentity": "true"}}
			}`,
			expected: false,
		},
		{
			name: "missing SourceIdentity",
			content: `{
				"Effect": "Deny",
				"Resource": "arn:aws:iam::*:role/Sntl-*"
			}`,
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isConsoleDenySCPHeuristic(tt.content)
			if result != tt.expected {
				t.Errorf("isConsoleDenySCPHeuristic() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// ============================================================================
// Tests: isConsoleDenySCP (backward compatibility wrapper)
// ============================================================================

func TestIsConsoleDenySCP(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		expected bool
	}{
		{
			name: "valid console-deny SCP (exact)",
			content: func() string {
				output, _ := scpgen.Generate(scpgen.GenerateInput{})
				return output.PolicyJSON
			}(),
			expected: true,
		},
		{
			name: "valid console-deny SCP (heuristic)",
			content: `{
				"Version": "2012-10-17",
				"Statement": [{
					"Effect": "Deny",
					"Action": "sts:AssumeRole",
					"Resource": "arn:aws:iam::*:role/Sntl-*",
					"Condition": {"Null": {"sts:SourceIdentity": "true"}}
				}]
			}`,
			expected: true,
		},
		{
			name: "SCP with Deny but no Sntl pattern",
			content: `{
				"Version": "2012-10-17",
				"Statement": [{
					"Effect": "Deny",
					"Action": "s3:*"
				}]
			}`,
			expected: false,
		},
		{
			name: "SCP with Sntl pattern but no Deny",
			content: `{
				"Version": "2012-10-17",
				"Statement": [{
					"Effect": "Allow",
					"Resource": "arn:aws:iam::*:role/Sntl-*"
				}]
			}`,
			expected: false,
		},
		{
			name:     "empty content",
			content:  "",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isConsoleDenySCP(tt.content)
			if result != tt.expected {
				t.Errorf("isConsoleDenySCP() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// ============================================================================
// Tests: RunDiscovery
// ============================================================================

func TestRunDiscovery(t *testing.T) {
	tests := []struct {
		name                 string
		iamClient            *mockIAMClient
		orgsClient           *mockOrganizationsClient
		stsClient            *mockSTSClient
		expectedRoleCount    int
		expectedSentinelRole int
		expectError          bool
	}{
		{
			name: "happy path - roles and SCP both succeed",
			iamClient: &mockIAMClient{
				listRolesOutput: &iam.ListRolesOutput{
					Roles: []iamtypes.Role{
						{
							RoleName: aws.String("Sntl-DevTeam"),
							Arn:      aws.String("arn:aws:iam::123456789012:role/Sntl-DevTeam"),
							Path:     aws.String("/"),
						},
					},
				},
			},
			orgsClient: &mockOrganizationsClient{
				listPoliciesOutput: &organizations.ListPoliciesOutput{
					Policies: []orgstypes.PolicySummary{
						{
							Id:   aws.String("p-12345"),
							Name: aws.String("ConsoleDeny"),
						},
					},
				},
				describePolicyOutputs: map[string]*organizations.DescribePolicyOutput{
					"p-12345": {
						Policy: &orgstypes.Policy{
							Content: aws.String(`{"Effect":"Deny","Resource":"arn:aws:iam::*:role/Sntl-*"}`),
						},
					},
				},
			},
			stsClient: &mockSTSClient{
				getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
					Account: aws.String("123456789012"),
				},
			},
			expectedRoleCount:    1,
			expectedSentinelRole: 1,
			expectError:          false,
		},
		{
			name: "IAM access denied but Organizations works",
			iamClient: &mockIAMClient{
				listRolesError: errors.New("AccessDeniedException: not authorized"),
			},
			orgsClient: &mockOrganizationsClient{
				listPoliciesOutput: &organizations.ListPoliciesOutput{
					Policies: []orgstypes.PolicySummary{},
				},
			},
			stsClient: &mockSTSClient{
				getCallerIdentityOutput: &sts.GetCallerIdentityOutput{
					Account: aws.String("123456789012"),
				},
			},
			expectedRoleCount:    0,
			expectedSentinelRole: 0,
			expectError:          false, // Should add UNKNOWN finding, not error
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			discoverer := NewDiscovererWithClients(tt.iamClient, tt.orgsClient, tt.stsClient)
			result, err := discoverer.RunDiscovery(context.Background())

			if tt.expectError {
				if err == nil {
					t.Error("Expected error but got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if len(result.CustomRoles) != tt.expectedRoleCount {
				t.Errorf("Expected %d custom roles, got %d", tt.expectedRoleCount, len(result.CustomRoles))
			}

			if len(result.SentinelRoles) != tt.expectedSentinelRole {
				t.Errorf("Expected %d sentinel roles, got %d", tt.expectedSentinelRole, len(result.SentinelRoles))
			}
		})
	}
}

// ============================================================================
// Tests: GenerateFindings
// ============================================================================

func TestGenerateFindings(t *testing.T) {
	tests := []struct {
		name          string
		result        *DiscoveryResult
		expectedCount int
	}{
		{
			name: "SCP not deployed with sentinel roles",
			result: &DiscoveryResult{
				SCPStatus: SCPDeploymentStatus{
					Deployed: false,
				},
				SentinelRoles: []RoleInfo{
					{
						Name: "Sntl-DevTeam",
						ARN:  "arn:aws:iam::123456789012:role/Sntl-DevTeam",
					},
				},
			},
			expectedCount: 1, // One finding per sentinel role
		},
		{
			name: "SCP deployed",
			result: &DiscoveryResult{
				SCPStatus: SCPDeploymentStatus{
					Deployed: true,
				},
				SentinelRoles: []RoleInfo{
					{Name: "Sntl-DevTeam"},
				},
			},
			expectedCount: 0, // No findings - all good
		},
		{
			name: "no sentinel roles",
			result: &DiscoveryResult{
				SCPStatus: SCPDeploymentStatus{
					Deployed: false,
				},
				SentinelRoles: []RoleInfo{},
			},
			expectedCount: 0, // No sentinel roles to protect
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := GenerateFindings(tt.result)
			if len(findings) != tt.expectedCount {
				t.Errorf("Expected %d findings, got %d", tt.expectedCount, len(findings))
			}
		})
	}
}
