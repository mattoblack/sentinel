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
	"github.com/byteness/aws-vault/v7/scpgen"
)

// mockStatusIAMClient implements IAM API for status tests.
type mockStatusIAMClient struct {
	roles []iamtypes.Role
}

func (m *mockStatusIAMClient) ListRoles(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	return &iam.ListRolesOutput{Roles: m.roles}, nil
}

// mockStatusOrgsClient implements Organizations API for status tests.
type mockStatusOrgsClient struct {
	policies          []orgtypes.PolicySummary
	policyContent     string
	managementAccount bool
}

func (m *mockStatusOrgsClient) ListPolicies(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
	return &organizations.ListPoliciesOutput{Policies: m.policies}, nil
}

func (m *mockStatusOrgsClient) DescribePolicy(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
	return &organizations.DescribePolicyOutput{
		Policy: &orgtypes.Policy{
			PolicySummary: &orgtypes.PolicySummary{
				Id:   params.PolicyId,
				Name: aws.String("SentinelConsoleDeny"),
			},
			Content: aws.String(m.policyContent),
		},
	}, nil
}

func (m *mockStatusOrgsClient) DescribeOrganization(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	return &organizations.DescribeOrganizationOutput{
		Organization: &orgtypes.Organization{
			MasterAccountId: aws.String("123456789012"),
		},
	}, nil
}

func (m *mockStatusOrgsClient) ListTargetsForPolicy(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error) {
	return &organizations.ListTargetsForPolicyOutput{}, nil
}

// mockStatusSTSClient implements STS API for status tests.
type mockStatusSTSClient struct {
	accountID string
}

func (m *mockStatusSTSClient) GetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{
		Account: aws.String(m.accountID),
	}, nil
}

// createMockDiscoverer creates a Discoverer with mock clients based on test scenario.
func createMockDiscoverer(scenario string) *discover.Discoverer {
	iamClient := &mockStatusIAMClient{}
	orgsClient := &mockStatusOrgsClient{}
	stsClient := &mockStatusSTSClient{accountID: "123456789012"}

	switch scenario {
	case "healthy":
		// Deployed SCP with matching content, 2 Sentinel roles
		iamClient.roles = []iamtypes.Role{
			{RoleName: aws.String("Sntl-Developer"), Arn: aws.String("arn:aws:iam::123456789012:role/Sntl-Developer")},
			{RoleName: aws.String("Sntl-Admin"), Arn: aws.String("arn:aws:iam::123456789012:role/Sntl-Admin")},
		}
		orgsClient.policies = []orgtypes.PolicySummary{
			{Id: aws.String("p-abc123"), Name: aws.String("SentinelConsoleDeny")},
		}
		output, _ := scpgen.Generate(scpgen.GenerateInput{TVMLambdaRoleName: "SentinelTvmLambdaRole"})
		orgsClient.policyContent = output.PolicyJSON

	case "not-deployed":
		// No SCP, 1 Sentinel role
		iamClient.roles = []iamtypes.Role{
			{RoleName: aws.String("Sntl-Developer"), Arn: aws.String("arn:aws:iam::123456789012:role/Sntl-Developer")},
		}
		orgsClient.policies = []orgtypes.PolicySummary{}

	case "management-account":
		// Management account - account ID matches master account ID
		stsClient.accountID = "123456789012"
		orgsClient.policies = []orgtypes.PolicySummary{}

	case "content-mismatch":
		// Deployed SCP but content doesn't match
		orgsClient.policies = []orgtypes.PolicySummary{
			{Id: aws.String("p-xyz789"), Name: aws.String("SentinelConsoleDeny")},
		}
		orgsClient.policyContent = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`

	case "no-sentinel-roles":
		// Deployed SCP but no Sentinel roles
		orgsClient.policies = []orgtypes.PolicySummary{
			{Id: aws.String("p-abc123"), Name: aws.String("SentinelConsoleDeny")},
		}
		output, _ := scpgen.Generate(scpgen.GenerateInput{TVMLambdaRoleName: "SentinelTvmLambdaRole"})
		orgsClient.policyContent = output.PolicyJSON
	}

	return discover.NewDiscovererWithClients(iamClient, orgsClient, stsClient)
}

func TestSCPStatusCommand(t *testing.T) {
	tests := []struct {
		name          string
		scenario      string
		jsonOutput    bool
		wantExitCode  int
		wantStdout    []string
		wantNotStdout []string
	}{
		{
			name:         "healthy deployment - human output",
			scenario:     "healthy",
			jsonOutput:   false,
			wantExitCode: 0,
			wantStdout: []string{
				"SCP Enforcement Status",
				"Account ID: 123456789012",
				"Management Account: NO",
				"Status: DEPLOYED",
				"Policy: SentinelConsoleDeny (p-abc123)",
				"Content: MATCHES expected format",
				"Sentinel-Managed Roles",
				"Count: 2",
				"Sntl-Developer",
				"Sntl-Admin",
				"No issues found",
				"Status: HEALTHY",
			},
		},
		{
			name:         "not deployed - human output",
			scenario:     "not-deployed",
			jsonOutput:   false,
			wantExitCode: 1,
			wantStdout: []string{
				"Status: NOT DEPLOYED",
				"Recommendation: Run 'sentinel scp generate' to create the SCP",
				"Count: 1",
				"Sntl-Developer",
				"HIGH:    2", // Discovery generates 2 HIGH findings: ENV-01 (no SCP) + ENV-02 (role not protected)
				"Status: ISSUES FOUND",
			},
		},
		{
			name:         "no sentinel roles - human output",
			scenario:     "no-sentinel-roles",
			jsonOutput:   false,
			wantExitCode: 0,
			wantStdout: []string{
				"Count: 0",
				"Status: HEALTHY",
			},
			wantNotStdout: []string{
				"Roles:",
			},
		},
		{
			name:         "json output - healthy",
			scenario:     "healthy",
			jsonOutput:   true,
			wantExitCode: 0,
			wantStdout: []string{
				`"account_id": "123456789012"`,
				`"is_management_account": false`,
				`"scp_deployed": true`,
				`"scp_policy_id": "p-abc123"`,
				`"scp_policy_name": "SentinelConsoleDeny"`,
				`"scp_content_matches": true`,
				`"sentinel_roles_count": 2`,
				`"Name": "Sntl-Developer"`, // JSON field is capitalized (Go struct export)
			},
		},
		{
			name:         "json output - not deployed",
			scenario:     "not-deployed",
			jsonOutput:   true,
			wantExitCode: 1,
			wantStdout: []string{
				`"scp_deployed": false`,
				`"sentinel_roles_count": 1`,
				`"risk_summary"`,
				`"HIGH": 2`, // Discovery generates 2 HIGH findings for not deployed
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set up mock discoverer
			discoverer := createMockDiscoverer(tt.scenario)

			// Set up input
			input := SCPStatusCommandInput{
				JSONOutput: tt.jsonOutput,
				Discoverer: discoverer,
			}

			// Override stdout for testing
			oldStdout := os.Stdout
			rOut, wOut, _ := os.Pipe()
			os.Stdout = wOut

			// Run command
			exitCode := SCPStatusCommand(context.Background(), input)

			// Restore stdout
			wOut.Close()
			os.Stdout = oldStdout

			// Read captured output
			stdoutBytes := make([]byte, 16384)
			n, _ := rOut.Read(stdoutBytes)
			stdoutStr := string(stdoutBytes[:n])

			// Verify exit code
			if exitCode != tt.wantExitCode {
				t.Errorf("exit code = %d, want %d", exitCode, tt.wantExitCode)
			}

			// Verify stdout contains expected strings
			for _, want := range tt.wantStdout {
				if !strings.Contains(stdoutStr, want) {
					t.Errorf("stdout missing %q\nGot:\n%s", want, stdoutStr)
				}
			}

			// Verify stdout does not contain unwanted strings
			for _, notWant := range tt.wantNotStdout {
				if strings.Contains(stdoutStr, notWant) {
					t.Errorf("stdout should not contain %q\nGot:\n%s", notWant, stdoutStr)
				}
			}
		})
	}
}

func TestSCPStatusCommand_JSONValidation(t *testing.T) {
	// Test that JSON output is valid JSON
	discoverer := createMockDiscoverer("healthy")
	input := SCPStatusCommandInput{
		JSONOutput: true,
		Discoverer: discoverer,
	}

	// Capture stdout
	oldStdout := os.Stdout
	rOut, wOut, _ := os.Pipe()
	os.Stdout = wOut

	SCPStatusCommand(context.Background(), input)

	wOut.Close()
	os.Stdout = oldStdout

	stdoutBytes := make([]byte, 16384)
	n, _ := rOut.Read(stdoutBytes)
	stdoutStr := string(stdoutBytes[:n])

	// Parse as JSON
	var output StatusJSONOutput
	if err := json.Unmarshal([]byte(stdoutStr), &output); err != nil {
		t.Errorf("JSON output invalid: %v\nOutput:\n%s", err, stdoutStr)
	}

	// Verify structure
	if output.AccountID != "123456789012" {
		t.Errorf("AccountID = %q, want %q", output.AccountID, "123456789012")
	}
	if output.SCPDeployed != true {
		t.Errorf("SCPDeployed = %v, want true", output.SCPDeployed)
	}
	if output.SentinelRolesCount != 2 {
		t.Errorf("SentinelRolesCount = %d, want 2", output.SentinelRolesCount)
	}
}

func TestCalculateStatusExitCode(t *testing.T) {
	tests := []struct {
		name     string
		findings []deploy.DeploymentFinding
		want     int
	}{
		{
			name:     "no findings",
			findings: []deploy.DeploymentFinding{},
			want:     0,
		},
		{
			name: "only low/medium findings",
			findings: []deploy.DeploymentFinding{
				{RiskLevel: deploy.RiskLevelLow},
				{RiskLevel: deploy.RiskLevelMedium},
			},
			want: 0,
		},
		{
			name: "has high finding",
			findings: []deploy.DeploymentFinding{
				{RiskLevel: deploy.RiskLevelHigh},
			},
			want: 1,
		},
		{
			name: "mixed with high",
			findings: []deploy.DeploymentFinding{
				{RiskLevel: deploy.RiskLevelLow},
				{RiskLevel: deploy.RiskLevelHigh},
				{RiskLevel: deploy.RiskLevelMedium},
			},
			want: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := calculateStatusExitCode(tt.findings)
			if got != tt.want {
				t.Errorf("calculateStatusExitCode() = %d, want %d", got, tt.want)
			}
		})
	}
}
