package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/byteness/aws-vault/v7/deploy"
	"github.com/byteness/aws-vault/v7/discover"
)

// SCPStatusCommandInput contains the input for the scp status command.
type SCPStatusCommandInput struct {
	Region     string
	AWSProfile string
	JSONOutput bool

	// Discoverer is an optional Discoverer implementation for testing.
	// If nil, a new Discoverer will be created using AWS config.
	Discoverer *discover.Discoverer

	// Stdout is an optional writer for output (for testing).
	// If nil, os.Stdout will be used.
	Stdout *os.File

	// Stderr is an optional writer for errors (for testing).
	// If nil, os.Stderr will be used.
	Stderr *os.File
}

// SCPStatusCommand executes the scp status command logic.
// It shows current SCP deployment state and enforcement status.
// Returns exit code: 0=no HIGH findings, 1=has HIGH findings.
func SCPStatusCommand(ctx context.Context, input SCPStatusCommandInput) int {
	// Set up I/O
	stdout := input.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := input.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	// Load AWS config if needed
	var discoverer *discover.Discoverer
	if input.Discoverer != nil {
		discoverer = input.Discoverer
	} else {
		awsCfgOpts := []func(*config.LoadOptions) error{}
		if input.AWSProfile != "" {
			awsCfgOpts = append(awsCfgOpts, config.WithSharedConfigProfile(input.AWSProfile))
		}
		if input.Region != "" {
			awsCfgOpts = append(awsCfgOpts, config.WithRegion(input.Region))
		}
		awsCfg, err := config.LoadDefaultConfig(ctx, awsCfgOpts...)
		if err != nil {
			fmt.Fprintf(stderr, "Failed to load AWS config: %v\n", err)
			return 1
		}
		discoverer = discover.NewDiscoverer(awsCfg)
	}

	// Run discovery
	result, err := discoverer.RunDiscovery(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "Status check failed: %v\n", err)
		return 1
	}

	// Output results
	if input.JSONOutput {
		return outputStatusJSON(stdout, stderr, result)
	}
	return outputStatusHuman(stdout, result)
}

// StatusJSONOutput represents the JSON output structure for scp status.
type StatusJSONOutput struct {
	AccountID           string                       `json:"account_id"`
	IsManagementAccount bool                         `json:"is_management_account"`
	SCPDeployed         bool                         `json:"scp_deployed"`
	SCPPolicyID         string                       `json:"scp_policy_id,omitempty"`
	SCPPolicyName       string                       `json:"scp_policy_name,omitempty"`
	SCPContentMatches   bool                         `json:"scp_content_matches"`
	SentinelRolesCount  int                          `json:"sentinel_roles_count"`
	SentinelRoles       []discover.RoleInfo          `json:"sentinel_roles,omitempty"`
	Findings            []deploy.DeploymentFinding   `json:"findings"`
	RiskSummary         map[string]int               `json:"risk_summary"`
}

// outputStatusJSON outputs results in JSON format.
func outputStatusJSON(stdout, stderr *os.File, result *discover.DiscoveryResult) int {
	// Calculate risk summary
	riskSummary := make(map[string]int)
	for _, f := range result.Findings {
		riskSummary[string(f.RiskLevel)]++
	}

	output := StatusJSONOutput{
		AccountID:           result.AccountID,
		IsManagementAccount: result.IsManagementAccount,
		SCPDeployed:         result.SCPStatus.Deployed,
		SCPPolicyID:         result.SCPStatus.PolicyID,
		SCPPolicyName:       result.SCPStatus.PolicyName,
		SCPContentMatches:   result.SCPStatus.ContentMatches,
		SentinelRolesCount:  len(result.SentinelRoles),
		SentinelRoles:       result.SentinelRoles,
		Findings:            result.Findings,
		RiskSummary:         riskSummary,
	}

	jsonBytes, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "Failed to format results as JSON: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(jsonBytes))

	return calculateStatusExitCode(result.Findings)
}

// outputStatusHuman outputs results in human-readable format.
func outputStatusHuman(stdout *os.File, result *discover.DiscoveryResult) int {
	fmt.Fprintln(stdout, "SCP Enforcement Status")
	fmt.Fprintln(stdout, "======================")
	fmt.Fprintln(stdout)

	// Account information
	if result.AccountID != "" {
		fmt.Fprintf(stdout, "Account ID: %s\n", result.AccountID)
	}

	// Management account warning
	if result.IsManagementAccount {
		fmt.Fprintln(stdout, "Management Account: YES (SCPs do not apply)")
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "WARNING: SCPs do not apply to management account principals.")
		fmt.Fprintln(stdout, "Run this check from a member account for accurate enforcement status.")
	} else {
		fmt.Fprintln(stdout, "Management Account: NO")
	}
	fmt.Fprintln(stdout)

	// SCP Deployment Status
	fmt.Fprintln(stdout, "Console-Deny SCP")
	fmt.Fprintln(stdout, "----------------")
	if result.SCPStatus.Deployed {
		fmt.Fprintln(stdout, "Status: DEPLOYED")
		if result.SCPStatus.PolicyName != "" {
			fmt.Fprintf(stdout, "Policy: %s (%s)\n", result.SCPStatus.PolicyName, result.SCPStatus.PolicyID)
		}
		if result.SCPStatus.ContentMatches {
			fmt.Fprintln(stdout, "Content: MATCHES expected format")
		} else {
			fmt.Fprintln(stdout, "Content: DOES NOT MATCH expected format")
		}
	} else {
		fmt.Fprintln(stdout, "Status: NOT DEPLOYED")
		fmt.Fprintln(stdout, "Recommendation: Run 'sentinel scp generate' to create the SCP")
	}
	fmt.Fprintln(stdout)

	// Sentinel-Managed Roles
	fmt.Fprintln(stdout, "Sentinel-Managed Roles")
	fmt.Fprintln(stdout, "----------------------")
	fmt.Fprintf(stdout, "Count: %d\n", len(result.SentinelRoles))
	if len(result.SentinelRoles) > 0 {
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "Roles:")
		for _, role := range result.SentinelRoles {
			fmt.Fprintf(stdout, "  - %s\n", role.Name)
		}
	}
	fmt.Fprintln(stdout)

	// Findings Summary
	fmt.Fprintln(stdout, "Findings Summary")
	fmt.Fprintln(stdout, "----------------")

	// Calculate risk summary
	riskSummary := make(map[deploy.RiskLevel]int)
	for _, f := range result.Findings {
		riskSummary[f.RiskLevel]++
	}

	if len(result.Findings) == 0 {
		fmt.Fprintln(stdout, "No issues found")
	} else {
		// Show counts by risk level
		if riskSummary[deploy.RiskLevelHigh] > 0 {
			fmt.Fprintf(stdout, "HIGH:    %d\n", riskSummary[deploy.RiskLevelHigh])
		}
		if riskSummary[deploy.RiskLevelMedium] > 0 {
			fmt.Fprintf(stdout, "MEDIUM:  %d\n", riskSummary[deploy.RiskLevelMedium])
		}
		if riskSummary[deploy.RiskLevelLow] > 0 {
			fmt.Fprintf(stdout, "LOW:     %d\n", riskSummary[deploy.RiskLevelLow])
		}
		if riskSummary[deploy.RiskLevelInfo] > 0 {
			fmt.Fprintf(stdout, "INFO:    %d\n", riskSummary[deploy.RiskLevelInfo])
		}
		if riskSummary[deploy.RiskLevelUnknown] > 0 {
			fmt.Fprintf(stdout, "UNKNOWN: %d\n", riskSummary[deploy.RiskLevelUnknown])
		}

		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "Run 'sentinel scp discover' for detailed findings")
	}
	fmt.Fprintln(stdout)

	// Overall Status
	fmt.Fprintln(stdout, "Overall Status")
	fmt.Fprintln(stdout, "--------------")
	if riskSummary[deploy.RiskLevelHigh] > 0 {
		fmt.Fprintln(stdout, "Status: ISSUES FOUND")
		fmt.Fprintf(stdout, "Action Required: Address %d HIGH risk finding(s)\n", riskSummary[deploy.RiskLevelHigh])
	} else if len(result.Findings) > 0 {
		fmt.Fprintln(stdout, "Status: OPERATIONAL")
		parts := []string{}
		if riskSummary[deploy.RiskLevelMedium] > 0 {
			parts = append(parts, fmt.Sprintf("%d MEDIUM", riskSummary[deploy.RiskLevelMedium]))
		}
		if riskSummary[deploy.RiskLevelLow] > 0 {
			parts = append(parts, fmt.Sprintf("%d LOW", riskSummary[deploy.RiskLevelLow]))
		}
		if riskSummary[deploy.RiskLevelInfo] > 0 {
			parts = append(parts, fmt.Sprintf("%d INFO", riskSummary[deploy.RiskLevelInfo]))
		}
		if riskSummary[deploy.RiskLevelUnknown] > 0 {
			parts = append(parts, fmt.Sprintf("%d UNKNOWN", riskSummary[deploy.RiskLevelUnknown]))
		}
		if len(parts) > 0 {
			fmt.Fprintf(stdout, "Advisory: %s finding(s) detected\n", strings.Join(parts, ", "))
		}
	} else {
		fmt.Fprintln(stdout, "Status: HEALTHY")
		fmt.Fprintln(stdout, "No issues detected")
	}

	return calculateStatusExitCode(result.Findings)
}

// calculateStatusExitCode determines the exit code based on findings.
// 0 = no HIGH findings, 1 = has HIGH findings.
func calculateStatusExitCode(findings []deploy.DeploymentFinding) int {
	for _, f := range findings {
		if f.RiskLevel == deploy.RiskLevelHigh {
			return 1
		}
	}
	return 0
}
