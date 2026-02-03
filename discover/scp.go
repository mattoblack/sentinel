package discover

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/byteness/aws-vault/v7/deploy"
	"github.com/byteness/aws-vault/v7/scpgen"
)

// SCPVerifier verifies console-deny SCP deployment and content.
type SCPVerifier struct {
	client organizationsAPI
}

// NewSCPVerifier creates a new SCPVerifier using the provided AWS configuration.
func NewSCPVerifier(cfg aws.Config) *SCPVerifier {
	return &SCPVerifier{
		client: organizations.NewFromConfig(cfg),
	}
}

// newSCPVerifierWithClient creates an SCPVerifier with a custom client for testing.
func newSCPVerifierWithClient(client organizationsAPI) *SCPVerifier {
	return &SCPVerifier{
		client: client,
	}
}

// VerifyConsoleDenySCP verifies whether a console-deny SCP is deployed and matches expected content.
// Returns SCPDeploymentStatus, findings, and error.
func (v *SCPVerifier) VerifyConsoleDenySCP(ctx context.Context) (*SCPDeploymentStatus, []deploy.DeploymentFinding, error) {
	var findings []deploy.DeploymentFinding
	status := &SCPDeploymentStatus{
		Deployed: false,
	}

	// List all SCPs
	policies, err := v.listAllSCPs(ctx)
	if err != nil {
		// Handle access denied gracefully
		if isAccessDenied(err) {
			findings = append(findings, deploy.DeploymentFinding{
				CheckID:     "ENV-01",
				Category:    "SCP",
				RiskLevel:   deploy.RiskLevelUnknown,
				Resource:    "AWS Organizations",
				Message:     "Unable to check SCP deployment (access denied - run from management account)",
				Remediation: "Run from management account with organizations:ListPolicies permission",
			})
			return status, findings, nil
		}

		// Handle not in organization
		if isNotInOrganization(err) {
			findings = append(findings, deploy.DeploymentFinding{
				CheckID:     "ENV-01",
				Category:    "SCP",
				RiskLevel:   deploy.RiskLevelUnknown,
				Resource:    "AWS Organizations",
				Message:     "Unable to check SCP deployment (account not in organization)",
				Remediation: "This account must be in an AWS Organization to use SCPs",
			})
			return status, findings, nil
		}

		return nil, nil, err
	}

	// Check each SCP for console-deny pattern
	for policyID, policyName := range policies {
		content, err := v.getPolicyContent(ctx, policyID)
		if err != nil {
			continue // Skip policies we can't read
		}

		// Try exact match against canonical SCP format (Phase 170)
		if isConsoleDenySCPExact(content) {
			status.Deployed = true
			status.PolicyID = policyID
			status.PolicyName = policyName
			status.HasConsoleDeny = true
			status.ContentMatches = true
			break
		}

		// Fallback to heuristic match (for modified deployments)
		if isConsoleDenySCPHeuristic(content) {
			status.Deployed = true
			status.PolicyID = policyID
			status.PolicyName = policyName
			status.HasConsoleDeny = true
			status.ContentMatches = false // Heuristic match only
			break
		}
	}

	// Generate findings based on status
	if !status.Deployed {
		findings = append(findings, deploy.DeploymentFinding{
			CheckID:     "ENV-01",
			Category:    "SCP",
			RiskLevel:   deploy.RiskLevelHigh,
			Resource:    "AWS Organizations",
			Message:     "No console-deny SCP deployed - Sntl-* roles can be accessed via console without Sentinel",
			Remediation: "sentinel scp generate",
		})
	}

	return status, findings, nil
}

// listAllSCPs retrieves all SCP policy IDs and names in the organization.
// Returns a map of policyID -> policyName.
func (v *SCPVerifier) listAllSCPs(ctx context.Context) (map[string]string, error) {
	policies := make(map[string]string)
	var nextToken *string

	for {
		input := &organizations.ListPoliciesInput{
			Filter:    "SERVICE_CONTROL_POLICY",
			NextToken: nextToken,
		}

		output, err := v.client.ListPolicies(ctx, input)
		if err != nil {
			return nil, err
		}

		for _, policy := range output.Policies {
			if policy.Id != nil && policy.Name != nil {
				// Skip the default FullAWSAccess policy
				if *policy.Name == "FullAWSAccess" {
					continue
				}
				policies[*policy.Id] = *policy.Name
			}
		}

		if output.NextToken == nil {
			break
		}
		nextToken = output.NextToken
	}

	return policies, nil
}

// getPolicyContent retrieves the content of an SCP by ID.
func (v *SCPVerifier) getPolicyContent(ctx context.Context, policyID string) (string, error) {
	output, err := v.client.DescribePolicy(ctx, &organizations.DescribePolicyInput{
		PolicyId: aws.String(policyID),
	})
	if err != nil {
		return "", err
	}

	if output.Policy != nil && output.Policy.Content != nil {
		return *output.Policy.Content, nil
	}

	return "", nil
}

// isConsoleDenySCPExact checks if content matches the canonical generated SCP.
// This checks against the exact Phase 170 console-deny SCP format.
func isConsoleDenySCPExact(content string) bool {
	output, err := scpgen.Generate(scpgen.GenerateInput{})
	if err != nil {
		return false
	}
	return comparePolicyContent(content, output.PolicyJSON)
}

// isConsoleDenySCPHeuristic checks if content looks like a console-deny SCP.
// This is a fallback for modified deployments that still enforce console deny.
func isConsoleDenySCPHeuristic(content string) bool {
	// Must contain a Deny effect
	hasDeny := strings.Contains(content, `"Effect": "Deny"`) || strings.Contains(content, `"Effect":"Deny"`)

	// Must reference Sntl-* role pattern
	hasSntlPattern := strings.Contains(content, "Sntl-") ||
		strings.Contains(content, "arn:aws:iam::*:role/Sntl-")

	// Must reference SourceIdentity (the blocking mechanism)
	hasSourceIdentity := strings.Contains(content, "sts:SourceIdentity")

	return hasDeny && hasSntlPattern && hasSourceIdentity
}

// isConsoleDenySCP checks if an SCP contains console-deny logic for Sntl-* roles.
// Returns true if either exact or heuristic match succeeds.
// Kept for backward compatibility with existing callers.
func isConsoleDenySCP(content string) bool {
	return isConsoleDenySCPExact(content) || isConsoleDenySCPHeuristic(content)
}

// isAccessDenied checks if an error indicates access was denied.
func isAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	errMsg := err.Error()
	return strings.Contains(errMsg, "AccessDenied") ||
		strings.Contains(errMsg, "AccessDeniedException") ||
		strings.Contains(errMsg, "not authorized") ||
		strings.Contains(errMsg, "UnrecognizedClientException")
}

// isNotInOrganization checks if an error indicates the account is not in an organization.
func isNotInOrganization(err error) bool {
	if err == nil {
		return false
	}
	errMsg := err.Error()
	return strings.Contains(errMsg, "AWSOrganizationsNotInUseException") ||
		strings.Contains(errMsg, "not a member of an organization")
}

// comparePolicyContent performs semantic JSON comparison of two policy documents.
func comparePolicyContent(deployed, expected string) bool {
	var deployedJSON, expectedJSON map[string]interface{}

	if err := json.Unmarshal([]byte(deployed), &deployedJSON); err != nil {
		return false
	}
	if err := json.Unmarshal([]byte(expected), &expectedJSON); err != nil {
		return false
	}

	return reflect.DeepEqual(deployedJSON, expectedJSON)
}
