package discover

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/byteness/aws-vault/v7/deploy"
)

// Discoverer orchestrates environment discovery by combining role discovery and SCP verification.
type Discoverer struct {
	roles *RoleDiscoverer
	scp   *SCPVerifier
	sts   stsAPI
}

// NewDiscoverer creates a new Discoverer using the provided AWS configuration.
func NewDiscoverer(cfg aws.Config) *Discoverer {
	return &Discoverer{
		roles: NewRoleDiscoverer(cfg),
		scp:   NewSCPVerifier(cfg),
		sts:   sts.NewFromConfig(cfg),
	}
}

// NewDiscovererWithClients creates a Discoverer with custom clients for testing.
func NewDiscovererWithClients(iamClient iamAPI, orgsClient organizationsAPI, stsClient stsAPI) *Discoverer {
	return &Discoverer{
		roles: newRoleDiscovererWithClient(iamClient),
		scp:   newSCPVerifierWithClient(orgsClient),
		sts:   stsClient,
	}
}

// RunDiscovery executes the full discovery process:
// 1. Gets account ID via STS GetCallerIdentity
// 2. Lists custom IAM roles
// 3. Verifies console-deny SCP deployment
// 4. Aggregates findings
func (d *Discoverer) RunDiscovery(ctx context.Context) (*DiscoveryResult, error) {
	result := &DiscoveryResult{
		Findings: []deploy.DeploymentFinding{},
	}

	// Get account ID
	identity, err := d.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err == nil && identity.Account != nil {
		result.AccountID = *identity.Account
	}

	// List custom IAM roles
	customRoles, err := d.roles.ListCustomRoles(ctx)
	if err != nil {
		// Handle access denied gracefully - add finding and continue
		if isAccessDenied(err) {
			result.Findings = append(result.Findings, deploy.DeploymentFinding{
				CheckID:     "ENV-02",
				Category:    "IAM",
				RiskLevel:   deploy.RiskLevelUnknown,
				Resource:    "IAM Roles",
				Message:     "Unable to list IAM roles (access denied)",
				Remediation: "Ensure IAM permissions include iam:ListRoles",
			})
		} else {
			return nil, fmt.Errorf("failed to list roles: %w", err)
		}
	} else {
		result.CustomRoles = customRoles
		result.SentinelRoles = FilterSentinelRoles(customRoles)
	}

	// Verify console-deny SCP
	scpStatus, scpFindings, err := d.scp.VerifyConsoleDenySCP(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to verify SCP: %w", err)
	}
	if scpStatus != nil {
		result.SCPStatus = *scpStatus
	}
	result.Findings = append(result.Findings, scpFindings...)

	// Generate additional findings
	result.Findings = append(result.Findings, GenerateFindings(result)...)

	return result, nil
}

// GenerateFindings creates deployment findings from the discovery result.
func GenerateFindings(result *DiscoveryResult) []deploy.DeploymentFinding {
	var findings []deploy.DeploymentFinding

	// ENV-02: Role coverage gaps - check if Sentinel roles exist
	if len(result.SentinelRoles) > 0 && !result.SCPStatus.Deployed {
		for _, role := range result.SentinelRoles {
			findings = append(findings, deploy.DeploymentFinding{
				CheckID:     "ENV-02",
				Category:    "IAM",
				RiskLevel:   deploy.RiskLevelHigh,
				Resource:    role.ARN,
				Message:     fmt.Sprintf("Sentinel role %s not protected by console-deny SCP", role.Name),
				Remediation: "Deploy console-deny SCP using: sentinel scp generate",
			})
		}
	}

	// ENV-04: Management account warning
	// Note: Detecting management account requires Organizations API access which may not be available
	// For now, we'll add this check in a future phase when we have better management account detection

	return findings
}
