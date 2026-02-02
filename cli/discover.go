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

// SCPDiscoverCommandInput contains the input for the scp discover command.
type SCPDiscoverCommandInput struct {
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

// SCPDiscoverCommand executes the scp discover command logic.
// It runs environment discovery and outputs findings with risk levels.
// Returns exit code: 0=no HIGH findings, 1=has HIGH findings.
func SCPDiscoverCommand(ctx context.Context, input SCPDiscoverCommandInput) int {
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
		fmt.Fprintf(stderr, "Discovery failed: %v\n", err)
		return 1
	}

	// Output results
	if input.JSONOutput {
		return outputDiscoverJSON(stdout, stderr, result)
	}
	return outputDiscoverHuman(stdout, result)
}

// DiscoverJSONOutput represents the JSON output structure for scp discover.
type DiscoverJSONOutput struct {
	AccountID           string                     `json:"account_id"`
	IsManagementAccount bool                       `json:"is_management_account"`
	SCPStatus           discover.SCPDeploymentStatus `json:"scp_status"`
	CustomRolesCount    int                        `json:"custom_roles_count"`
	SentinelRolesCount  int                        `json:"sentinel_roles_count"`
	SentinelRoles       []discover.RoleInfo        `json:"sentinel_roles"`
	Findings            []deploy.DeploymentFinding `json:"findings"`
	RiskSummary         map[deploy.RiskLevel]int   `json:"risk_summary"`
	HasCriticalIssues   bool                       `json:"has_critical_issues"`
}

// outputDiscoverJSON outputs results in JSON format.
func outputDiscoverJSON(stdout, stderr *os.File, result *discover.DiscoveryResult) int {
	// Calculate risk summary
	riskSummary := make(map[deploy.RiskLevel]int)
	for _, f := range result.Findings {
		riskSummary[f.RiskLevel]++
	}

	output := DiscoverJSONOutput{
		AccountID:           result.AccountID,
		IsManagementAccount: result.IsManagementAccount,
		SCPStatus:           result.SCPStatus,
		CustomRolesCount:    len(result.CustomRoles),
		SentinelRolesCount:  len(result.SentinelRoles),
		SentinelRoles:       result.SentinelRoles,
		Findings:            result.Findings,
		RiskSummary:         riskSummary,
		HasCriticalIssues:   riskSummary[deploy.RiskLevelHigh] > 0,
	}

	jsonBytes, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "Failed to format results as JSON: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(jsonBytes))

	return calculateDiscoverExitCode(riskSummary)
}

// outputDiscoverHuman outputs results in human-readable format.
func outputDiscoverHuman(stdout *os.File, result *discover.DiscoveryResult) int {
	fmt.Fprintln(stdout, "SCP Console Access Enforcement Audit")
	fmt.Fprintln(stdout, "======================================")
	fmt.Fprintln(stdout)

	// Account information
	if result.AccountID != "" {
		fmt.Fprintf(stdout, "Account ID: %s\n", result.AccountID)
	}
	fmt.Fprintln(stdout)

	// Management account warning
	if result.IsManagementAccount {
		fmt.Fprintln(stdout, "WARNING: Management Account Detected")
		fmt.Fprintln(stdout, "------------------------------------")
		fmt.Fprintln(stdout, "SCPs do not apply to management accounts. Results may not reflect")
		fmt.Fprintln(stdout, "member account enforcement.")
		fmt.Fprintln(stdout)
	}

	// SCP Deployment Status
	fmt.Fprintln(stdout, "SCP Deployment Status")
	fmt.Fprintln(stdout, "---------------------")
	if result.SCPStatus.Deployed {
		if result.SCPStatus.ContentMatches {
			fmt.Fprintf(stdout, "DEPLOYED - Console-deny SCP active (Policy: %s)\n", result.SCPStatus.PolicyName)
		} else {
			fmt.Fprintf(stdout, "DEPLOYED - Content mismatch detected (Policy: %s)\n", result.SCPStatus.PolicyName)
			fmt.Fprintln(stdout, "  Note: SCP exists but may not match expected format")
		}
	} else {
		fmt.Fprintln(stdout, "NOT DEPLOYED - No console-deny SCP found")
		fmt.Fprintln(stdout, "  Run 'sentinel scp generate' to create the SCP template")
	}
	fmt.Fprintln(stdout)

	// IAM Roles
	fmt.Fprintln(stdout, "IAM Roles")
	fmt.Fprintln(stdout, "---------")
	fmt.Fprintf(stdout, "Custom roles found: %d\n", len(result.CustomRoles))
	fmt.Fprintf(stdout, "Sentinel-managed roles (Sntl-*): %d\n", len(result.SentinelRoles))
	if len(result.SentinelRoles) > 0 {
		fmt.Fprintln(stdout)
		for _, role := range result.SentinelRoles {
			fmt.Fprintf(stdout, "  - %s (%s)\n", role.Name, role.ARN)
		}
	}
	fmt.Fprintln(stdout)

	// Findings
	fmt.Fprintln(stdout, "Findings")
	fmt.Fprintln(stdout, "--------")

	// Calculate risk summary
	riskSummary := make(map[deploy.RiskLevel]int)
	for _, f := range result.Findings {
		riskSummary[f.RiskLevel]++
	}

	if len(result.Findings) == 0 {
		fmt.Fprintln(stdout, "No issues found")
		fmt.Fprintln(stdout)
	} else {
		// Group findings by risk level
		findingsByRisk := make(map[deploy.RiskLevel][]deploy.DeploymentFinding)
		for _, f := range result.Findings {
			findingsByRisk[f.RiskLevel] = append(findingsByRisk[f.RiskLevel], f)
		}

		// Print findings by risk level (HIGH, MEDIUM, LOW, UNKNOWN)
		riskLevels := []deploy.RiskLevel{
			deploy.RiskLevelHigh,
			deploy.RiskLevelMedium,
			deploy.RiskLevelLow,
			deploy.RiskLevelUnknown,
		}

		for _, riskLevel := range riskLevels {
			findings := findingsByRisk[riskLevel]
			if len(findings) == 0 {
				continue
			}

			fmt.Fprintln(stdout)
			for _, f := range findings {
				fmt.Fprintf(stdout, "[%s] %s: %s\n", f.RiskLevel, f.CheckID, f.Message)
				if f.Resource != "" {
					fmt.Fprintf(stdout, "  Resource: %s\n", f.Resource)
				}
				fmt.Fprintf(stdout, "  Remediation: %s\n", f.Remediation)
				fmt.Fprintln(stdout)
			}
		}
	}

	// Summary
	fmt.Fprintln(stdout, "Summary")
	fmt.Fprintln(stdout, "-------")
	fmt.Fprintf(stdout, "Custom IAM roles: %d\n", len(result.CustomRoles))
	fmt.Fprintf(stdout, "Sentinel roles:   %d\n", len(result.SentinelRoles))
	fmt.Fprintf(stdout, "Issues found:     %d", len(result.Findings))
	if len(result.Findings) > 0 {
		parts := []string{}
		if riskSummary[deploy.RiskLevelHigh] > 0 {
			parts = append(parts, fmt.Sprintf("%d HIGH", riskSummary[deploy.RiskLevelHigh]))
		}
		if riskSummary[deploy.RiskLevelMedium] > 0 {
			parts = append(parts, fmt.Sprintf("%d MEDIUM", riskSummary[deploy.RiskLevelMedium]))
		}
		if riskSummary[deploy.RiskLevelLow] > 0 {
			parts = append(parts, fmt.Sprintf("%d LOW", riskSummary[deploy.RiskLevelLow]))
		}
		if riskSummary[deploy.RiskLevelUnknown] > 0 {
			parts = append(parts, fmt.Sprintf("%d UNKNOWN", riskSummary[deploy.RiskLevelUnknown]))
		}
		if len(parts) > 0 {
			fmt.Fprintf(stdout, " (%s)", strings.Join(parts, ", "))
		}
	}
	fmt.Fprintln(stdout)

	return calculateDiscoverExitCode(riskSummary)
}

// calculateDiscoverExitCode determines the exit code based on findings.
// 0 = no HIGH findings, 1 = has HIGH findings.
func calculateDiscoverExitCode(riskSummary map[deploy.RiskLevel]int) int {
	if riskSummary[deploy.RiskLevelHigh] > 0 {
		return 1
	}
	return 0
}
