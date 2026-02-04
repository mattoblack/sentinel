package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/byteness/aws-vault/v7/deploy"
	"github.com/byteness/aws-vault/v7/discover"
	"golang.org/x/term"
)

// SCPValidateCommandInput contains the input for the scp validate command.
type SCPValidateCommandInput struct {
	Region      string
	AWSProfile  string
	JSONOutput  bool
	SkipWarning bool

	// Validator is an optional SCPValidator for testing.
	// If nil, a new SCPValidator will be created using AWS config.
	Validator *discover.SCPValidator

	// Stdout is an optional writer for output (for testing).
	// If nil, os.Stdout will be used.
	Stdout *os.File

	// Stderr is an optional writer for errors (for testing).
	// If nil, os.Stderr will be used.
	Stderr *os.File
}

// showSCPValidationWarning displays a 5-second countdown safety warning to stderr.
// It automatically skips the countdown if stderr is not a TTY (piped output).
// Returns true if the warning was shown, false if skipped.
func showSCPValidationWarning(stderr *os.File, skipWarning bool) bool {
	// Skip if --yes flag provided
	if skipWarning {
		return false
	}

	// Skip if stderr is not a TTY (piped/redirected)
	if stderr == nil {
		return false
	}
	fd := int(stderr.Fd())
	if !term.IsTerminal(fd) {
		return false
	}

	// Show warning header
	fmt.Fprintln(stderr, "⚠️  WARNING: SCP Validation Check")
	fmt.Fprintln(stderr, "")
	fmt.Fprintln(stderr, "This validation checks organization-wide SCP enforcement.")
	fmt.Fprintln(stderr, "")
	fmt.Fprintln(stderr, "Ensure you understand the implications before making changes.")
	fmt.Fprintln(stderr, "Always test SCP changes in staging OUs first.")
	fmt.Fprintln(stderr, "")

	// 5-second countdown
	for i := 5; i > 0; i-- {
		fmt.Fprintf(stderr, "Continuing in %d second(s)... (Ctrl+C to cancel)\n", i)
		time.Sleep(1 * time.Second)
	}
	fmt.Fprintln(stderr, "")

	return true
}

// SCPValidateCommand executes the scp validate command logic.
// It runs SCP validation and outputs results with severity-grouped findings.
// Returns exit code: 0=no HIGH findings, 1=has HIGH findings.
func SCPValidateCommand(ctx context.Context, input SCPValidateCommandInput) int {
	// Set up I/O
	stdout := input.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := input.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	// Show 5-second safety warning (auto-skipped if piped or --yes)
	showSCPValidationWarning(stderr, input.SkipWarning)

	// Load AWS config if needed
	var validator *discover.SCPValidator
	if input.Validator != nil {
		validator = input.Validator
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
		validator = discover.NewSCPValidator(awsCfg)
	}

	// Run validation
	result, err := validator.RunValidation(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "Validation failed: %v\n", err)
		return 1
	}

	// Output results
	if input.JSONOutput {
		return outputSCPValidationJSON(stdout, stderr, result)
	}
	return outputSCPValidationHuman(stdout, result)
}

// SCPValidationJSONOutput represents the JSON output structure for scp validate.
type SCPValidationJSONOutput struct {
	AccountID           string                          `json:"account_id"`
	IsManagementAccount bool                            `json:"is_management_account"`
	SCPDeployed         bool                            `json:"scp_deployed"`
	SCPPolicyID         string                          `json:"scp_policy_id,omitempty"`
	SCPPolicyName       string                          `json:"scp_policy_name,omitempty"`
	SCPContentMatches   bool                            `json:"scp_content_matches"`
	BreakGlassExempted  bool                            `json:"breakglass_exempted"`
	AttachmentTargets   []discover.AttachmentTarget     `json:"attachment_targets,omitempty"`
	RoleResults         []discover.RoleValidationResult `json:"role_results,omitempty"`
	Findings            []deploy.DeploymentFinding      `json:"findings"`
	RiskSummary         map[string]int                  `json:"risk_summary"`
	ValidationPassed    bool                            `json:"validation_passed"`
}

// outputSCPValidationJSON outputs results in JSON format.
func outputSCPValidationJSON(stdout, stderr *os.File, result *discover.ValidationResult) int {
	// Calculate risk summary
	riskSummary := make(map[string]int)
	for _, f := range result.Findings {
		riskSummary[string(f.RiskLevel)]++
	}

	output := SCPValidationJSONOutput{
		AccountID:           result.AccountID,
		IsManagementAccount: result.IsManagementAccount,
		SCPDeployed:         result.SCPDeployed,
		SCPPolicyID:         result.SCPPolicyID,
		SCPPolicyName:       result.SCPPolicyName,
		SCPContentMatches:   result.SCPContentMatches,
		BreakGlassExempted:  result.BreakGlassExempted,
		AttachmentTargets:   result.AttachmentTargets,
		RoleResults:         result.RoleResults,
		Findings:            result.Findings,
		RiskSummary:         riskSummary,
		ValidationPassed:    result.ValidationPassed,
	}

	jsonBytes, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "Failed to format results as JSON: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(jsonBytes))

	return calculateValidationExitCode(result.Findings)
}

// outputSCPValidationHuman outputs results in human-readable format.
func outputSCPValidationHuman(stdout *os.File, result *discover.ValidationResult) int {
	fmt.Fprintln(stdout, "SCP Validation Results")
	fmt.Fprintln(stdout, "======================")
	fmt.Fprintln(stdout)

	// Account information
	if result.AccountID != "" {
		fmt.Fprintf(stdout, "Account ID: %s\n", result.AccountID)
	}
	fmt.Fprintln(stdout)

	// Management account error (if applicable)
	if result.IsManagementAccount {
		fmt.Fprintln(stdout, "ERROR: Management Account Detected")
		fmt.Fprintln(stdout, "-----------------------------------")
		fmt.Fprintln(stdout, "SCPs do not apply to management account principals.")
		fmt.Fprintln(stdout, "Validation must be run from a member account.")
		fmt.Fprintln(stdout)
	} else {
		// SCP Deployment
		fmt.Fprintln(stdout, "SCP Deployment")
		fmt.Fprintln(stdout, "--------------")
		if result.SCPDeployed {
			if result.SCPContentMatches {
				fmt.Fprintf(stdout, "Status: DEPLOYED - Console-deny SCP active (Policy: %s)\n", result.SCPPolicyName)
				fmt.Fprintln(stdout, "Content: MATCHES expected format")
			} else {
				fmt.Fprintf(stdout, "Status: DEPLOYED - Content mismatch (Policy: %s)\n", result.SCPPolicyName)
				fmt.Fprintln(stdout, "Content: DOES NOT MATCH expected format")
			}
			if result.BreakGlassExempted {
				fmt.Fprintln(stdout, "BreakGlass: EXEMPTED - Emergency roles properly excepted")
			} else {
				fmt.Fprintln(stdout, "BreakGlass: NOT EXEMPTED - Emergency roles missing from exceptions")
			}
		} else {
			fmt.Fprintln(stdout, "Status: NOT DEPLOYED - No console-deny SCP found")
		}
		fmt.Fprintln(stdout)

		// SCP Attachment
		if result.SCPDeployed && len(result.AttachmentTargets) > 0 {
			fmt.Fprintln(stdout, "SCP Attachment")
			fmt.Fprintln(stdout, "--------------")
			for _, target := range result.AttachmentTargets {
				if target.Type == "ROOT" {
					fmt.Fprintf(stdout, "Attached to: Organization root (%s)\n", target.ID)
				} else if target.Type == "ORGANIZATIONAL_UNIT" {
					fmt.Fprintf(stdout, "Attached to: OU %s (%s)\n", target.Name, target.ID)
				} else if target.Type == "ACCOUNT" {
					fmt.Fprintf(stdout, "Attached to: Account %s (%s)\n", target.Name, target.ID)
				}
			}
			fmt.Fprintln(stdout)
		}

		// Role Enforcement
		if len(result.RoleResults) > 0 {
			fmt.Fprintln(stdout, "Role Enforcement")
			fmt.Fprintln(stdout, "----------------")
			for _, roleResult := range result.RoleResults {
				status := roleResult.Status
				message := roleResult.Message
				fmt.Fprintf(stdout, "  %s: %s - %s\n", roleResult.RoleName, status, message)
			}
			fmt.Fprintln(stdout)
		}
	}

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

		// Print findings by risk level (HIGH, MEDIUM, LOW, INFO, UNKNOWN)
		riskLevels := []deploy.RiskLevel{
			deploy.RiskLevelHigh,
			deploy.RiskLevelMedium,
			deploy.RiskLevelLow,
			deploy.RiskLevelInfo,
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
				if f.Remediation != "" {
					fmt.Fprintf(stdout, "  Remediation: %s\n", f.Remediation)
				}
				fmt.Fprintln(stdout)
			}
		}
	}

	// Summary
	fmt.Fprintln(stdout, "Summary")
	fmt.Fprintln(stdout, "-------")
	fmt.Fprintf(stdout, "Findings: %d", len(result.Findings))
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
		if riskSummary[deploy.RiskLevelInfo] > 0 {
			parts = append(parts, fmt.Sprintf("%d INFO", riskSummary[deploy.RiskLevelInfo]))
		}
		if riskSummary[deploy.RiskLevelUnknown] > 0 {
			parts = append(parts, fmt.Sprintf("%d UNKNOWN", riskSummary[deploy.RiskLevelUnknown]))
		}
		if len(parts) > 0 {
			fmt.Fprintf(stdout, " (%s)", strings.Join(parts, ", "))
		}
	}
	fmt.Fprintln(stdout)

	if result.ValidationPassed {
		fmt.Fprintln(stdout, "Validation: PASSED")
	} else {
		fmt.Fprintln(stdout, "Validation: FAILED")
	}

	return calculateValidationExitCode(result.Findings)
}

// calculateValidationExitCode determines the exit code based on findings.
// 0 = no HIGH findings, 1 = has HIGH findings.
func calculateValidationExitCode(findings []deploy.DeploymentFinding) int {
	for _, f := range findings {
		if f.RiskLevel == deploy.RiskLevelHigh {
			return 1
		}
	}
	return 0
}
