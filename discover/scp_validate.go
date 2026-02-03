package discover

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/byteness/aws-vault/v7/deploy"
)

// SCPValidator verifies SCP deployment and enforcement status.
type SCPValidator struct {
	orgs  organizationsAPI
	sts   stsAPI
	roles *RoleDiscoverer
	scp   *SCPVerifier
}

// NewSCPValidator creates a new SCPValidator using the provided AWS configuration.
func NewSCPValidator(cfg aws.Config) *SCPValidator {
	return &SCPValidator{
		orgs:  organizations.NewFromConfig(cfg),
		sts:   sts.NewFromConfig(cfg),
		roles: NewRoleDiscoverer(cfg),
		scp:   NewSCPVerifier(cfg),
	}
}

// NewSCPValidatorWithClients creates an SCPValidator with custom clients for testing.
func NewSCPValidatorWithClients(orgsClient organizationsAPI, stsClient stsAPI, iamClient iamAPI) *SCPValidator {
	return &SCPValidator{
		orgs:  orgsClient,
		sts:   stsClient,
		roles: newRoleDiscovererWithClient(iamClient),
		scp:   newSCPVerifierWithClient(orgsClient),
	}
}

// RunValidation performs comprehensive SCP validation.
// Returns ValidationResult with findings and enforcement status.
func (v *SCPValidator) RunValidation(ctx context.Context) (*ValidationResult, error) {
	result := &ValidationResult{
		Findings:          []deploy.DeploymentFinding{},
		AttachmentTargets: []AttachmentTarget{},
		RoleResults:       []RoleValidationResult{},
	}

	// Step 1: Check if running in management account (MUST be first)
	isMgmtAccount, accountID, err := v.detectManagementAccount(ctx)
	if err != nil {
		return nil, err
	}

	result.AccountID = accountID
	result.IsManagementAccount = isMgmtAccount

	// Management account is a hard failure
	if isMgmtAccount {
		result.Findings = append(result.Findings, deploy.DeploymentFinding{
			CheckID:     "VAL-01",
			Category:    "SCP",
			RiskLevel:   deploy.RiskLevelHigh,
			Resource:    "Management Account",
			Message:     "Running in management account -- SCPs do not apply to management account principals",
			Remediation: "Run validation from a member account in your organization",
		})
		result.ValidationPassed = false
		return result, nil
	}

	// Step 2: Verify SCP deployment
	scpStatus, scpFindings, err := v.verifySCPDeployment(ctx)
	if err != nil {
		return nil, err
	}

	// Add any findings from SCP verification (e.g., UNKNOWN for access denied)
	result.Findings = append(result.Findings, scpFindings...)

	result.SCPDeployed = scpStatus.Deployed
	result.SCPPolicyID = scpStatus.PolicyID
	result.SCPPolicyName = scpStatus.PolicyName
	result.SCPContentMatches = scpStatus.ContentMatches

	// Only add VAL-02 if we didn't already get an UNKNOWN finding from SCP verifier
	hasUnknownFinding := false
	for _, f := range scpFindings {
		if f.RiskLevel == deploy.RiskLevelUnknown {
			hasUnknownFinding = true
			break
		}
	}

	if !scpStatus.Deployed && !hasUnknownFinding {
		result.Findings = append(result.Findings, deploy.DeploymentFinding{
			CheckID:     "VAL-02",
			Category:    "SCP",
			RiskLevel:   deploy.RiskLevelHigh,
			Resource:    "AWS Organizations",
			Message:     "No console-deny SCP deployed - Sntl-* roles can be accessed via console without Sentinel",
			Remediation: "sentinel scp generate",
		})
	} else if !scpStatus.ContentMatches && scpStatus.Deployed {
		result.Findings = append(result.Findings, deploy.DeploymentFinding{
			CheckID:     "VAL-03",
			Category:    "SCP",
			RiskLevel:   deploy.RiskLevelMedium,
			Resource:    scpStatus.PolicyName,
			Message:     "SCP content doesn't match expected canonical format",
			Remediation: "Review SCP policy and regenerate if needed: sentinel scp generate",
		})
	}

	// Step 3: Verify BreakGlass exemption if SCP is deployed
	if scpStatus.Deployed && scpStatus.PolicyID != "" {
		breakGlassExempted, err := v.verifyBreakGlassExemption(ctx, scpStatus.PolicyID)
		if err != nil {
			return nil, err
		}
		result.BreakGlassExempted = breakGlassExempted

		if !breakGlassExempted {
			result.Findings = append(result.Findings, deploy.DeploymentFinding{
				CheckID:     "VAL-04",
				Category:    "SCP",
				RiskLevel:   deploy.RiskLevelHigh,
				Resource:    scpStatus.PolicyName,
				Message:     "BreakGlass-* emergency roles not exempted in SCP",
				Remediation: "Update SCP to exempt BreakGlass-* roles: sentinel scp generate",
			})
		} else {
			result.Findings = append(result.Findings, deploy.DeploymentFinding{
				CheckID:     "VAL-04",
				Category:    "SCP",
				RiskLevel:   deploy.RiskLevelInfo,
				Resource:    scpStatus.PolicyName,
				Message:     "BreakGlass-* roles properly exempted",
				Remediation: "",
			})
		}

		// Step 4: Verify SCP attachment
		targets, err := v.verifySCPAttachment(ctx, scpStatus.PolicyID)
		if err != nil {
			return nil, err
		}
		result.AttachmentTargets = targets

		if len(targets) == 0 {
			result.Findings = append(result.Findings, deploy.DeploymentFinding{
				CheckID:     "VAL-05",
				Category:    "SCP",
				RiskLevel:   deploy.RiskLevelHigh,
				Resource:    scpStatus.PolicyName,
				Message:     "SCP exists but not attached to any target",
				Remediation: "Attach SCP to organization root or specific OUs",
			})
		} else {
			// Check if attached to root
			hasRoot := false
			ouCount := 0
			for _, target := range targets {
				if target.Type == "ROOT" {
					hasRoot = true
				} else if target.Type == "ORGANIZATIONAL_UNIT" {
					ouCount++
				}
			}

			if hasRoot {
				result.Findings = append(result.Findings, deploy.DeploymentFinding{
					CheckID:     "VAL-05",
					Category:    "SCP",
					RiskLevel:   deploy.RiskLevelInfo,
					Resource:    scpStatus.PolicyName,
					Message:     "SCP attached to organization root",
					Remediation: "",
				})
			} else if ouCount > 0 {
				result.Findings = append(result.Findings, deploy.DeploymentFinding{
					CheckID:     "VAL-05",
					Category:    "SCP",
					RiskLevel:   deploy.RiskLevelInfo,
					Resource:    scpStatus.PolicyName,
					Message:     "SCP attached to organizational unit(s)",
					Remediation: "",
				})
			}
		}
	}

	// Step 5: Validate role enforcement
	roles, err := v.roles.ListCustomRoles(ctx)
	if err != nil {
		// Access denied on IAM - return UNKNOWN finding but continue
		if isAccessDenied(err) {
			result.Findings = append(result.Findings, deploy.DeploymentFinding{
				CheckID:     "VAL-06",
				Category:    "IAM",
				RiskLevel:   deploy.RiskLevelUnknown,
				Resource:    "IAM Roles",
				Message:     "Unable to list IAM roles (access denied)",
				Remediation: "Ensure IAM permissions include iam:ListRoles",
			})
		} else {
			return nil, err
		}
	} else {
		roleResults := v.validateRoleEnforcement(roles, scpStatus)
		result.RoleResults = roleResults

		// Add findings for each role
		for _, roleResult := range roleResults {
			if roleResult.Severity != deploy.RiskLevelInfo {
				result.Findings = append(result.Findings, deploy.DeploymentFinding{
					CheckID:     "VAL-06",
					Category:    "IAM",
					RiskLevel:   roleResult.Severity,
					Resource:    roleResult.RoleName,
					Message:     roleResult.Message,
					Remediation: "Deploy console-deny SCP: sentinel scp generate",
				})
			}
		}
	}

	// Determine overall validation status
	result.ValidationPassed = true
	for _, finding := range result.Findings {
		if finding.RiskLevel == deploy.RiskLevelHigh {
			result.ValidationPassed = false
			break
		}
	}

	return result, nil
}

// detectManagementAccount checks if the current account is the management account.
func (v *SCPValidator) detectManagementAccount(ctx context.Context) (bool, string, error) {
	identity, err := v.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return false, "", err
	}
	callerAccount := aws.ToString(identity.Account)

	org, err := v.orgs.DescribeOrganization(ctx, &organizations.DescribeOrganizationInput{})
	if err != nil {
		// If we can't check, assume NOT management account (allow validation to proceed)
		if isAccessDenied(err) || isNotInOrganization(err) {
			return false, callerAccount, nil
		}
		return false, callerAccount, err
	}

	mgmtAccount := aws.ToString(org.Organization.MasterAccountId)
	return callerAccount == mgmtAccount, callerAccount, nil
}

// verifySCPDeployment checks if a console-deny SCP is deployed.
// Returns status, findings, and error.
func (v *SCPValidator) verifySCPDeployment(ctx context.Context) (SCPDeploymentStatus, []deploy.DeploymentFinding, error) {
	status, findings, err := v.scp.VerifyConsoleDenySCP(ctx)
	if err != nil {
		return SCPDeploymentStatus{}, nil, err
	}

	if status == nil {
		return SCPDeploymentStatus{Deployed: false}, findings, nil
	}

	return *status, findings, nil
}

// verifyBreakGlassExemption checks if BreakGlass-* roles are exempted in the SCP.
func (v *SCPValidator) verifyBreakGlassExemption(ctx context.Context, policyID string) (bool, error) {
	content, err := v.scp.getPolicyContent(ctx, policyID)
	if err != nil {
		return false, err
	}

	// Parse SCP JSON
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return false, err
	}

	// Look for ArnNotLike condition containing "BreakGlass-"
	statements, ok := doc["Statement"].([]interface{})
	if !ok {
		return false, nil
	}

	for _, stmt := range statements {
		stmtMap, ok := stmt.(map[string]interface{})
		if !ok {
			continue
		}

		condition, ok := stmtMap["Condition"].(map[string]interface{})
		if !ok {
			continue
		}

		arnNotLike, ok := condition["ArnNotLike"].(map[string]interface{})
		if !ok {
			continue
		}

		principalArn, ok := arnNotLike["aws:PrincipalArn"]
		if !ok {
			continue
		}

		// Check if BreakGlass-* is in the exemption list
		switch v := principalArn.(type) {
		case string:
			if strings.Contains(v, "BreakGlass-") {
				return true, nil
			}
		case []interface{}:
			for _, item := range v {
				if str, ok := item.(string); ok && strings.Contains(str, "BreakGlass-") {
					return true, nil
				}
			}
		}
	}

	return false, nil
}

// verifySCPAttachment checks where the SCP is attached.
func (v *SCPValidator) verifySCPAttachment(ctx context.Context, policyID string) ([]AttachmentTarget, error) {
	var targets []AttachmentTarget
	var nextToken *string

	for {
		input := &organizations.ListTargetsForPolicyInput{
			PolicyId:  aws.String(policyID),
			NextToken: nextToken,
		}

		output, err := v.orgs.ListTargetsForPolicy(ctx, input)
		if err != nil {
			// Handle access denied gracefully
			if isAccessDenied(err) {
				return targets, nil
			}
			return nil, err
		}

		for _, target := range output.Targets {
			targets = append(targets, AttachmentTarget{
				ID:   aws.ToString(target.TargetId),
				Name: aws.ToString(target.Name),
				Type: string(target.Type),
				ARN:  aws.ToString(target.Arn),
			})
		}

		if output.NextToken == nil {
			break
		}
		nextToken = output.NextToken
	}

	return targets, nil
}

// validateRoleEnforcement validates per-role enforcement status.
func (v *SCPValidator) validateRoleEnforcement(roles []RoleInfo, scpStatus SCPDeploymentStatus) []RoleValidationResult {
	var results []RoleValidationResult

	for _, role := range roles {
		// Check if it's a Sentinel role
		if strings.HasPrefix(role.Name, SentinelRolePrefix) {
			if !scpStatus.Deployed {
				results = append(results, RoleValidationResult{
					RoleName: role.Name,
					RoleARN:  role.ARN,
					Status:   "NOT_PROTECTED",
					Severity: deploy.RiskLevelHigh,
					Message:  "Role not protected by console-deny SCP",
				})
			} else if scpStatus.ContentMatches {
				results = append(results, RoleValidationResult{
					RoleName: role.Name,
					RoleARN:  role.ARN,
					Status:   "PROTECTED",
					Severity: deploy.RiskLevelInfo,
					Message:  "Role protected by console-deny SCP",
				})
			} else {
				results = append(results, RoleValidationResult{
					RoleName: role.Name,
					RoleARN:  role.ARN,
					Status:   "UNCERTAIN",
					Severity: deploy.RiskLevelMedium,
					Message:  "SCP deployed but content doesn't match expected format",
				})
			}
		} else if strings.HasPrefix(role.Name, BreakGlassRolePrefix) {
			// BreakGlass roles should be exempted
			results = append(results, RoleValidationResult{
				RoleName: role.Name,
				RoleARN:  role.ARN,
				Status:   "EXEMPTED",
				Severity: deploy.RiskLevelInfo,
				Message:  "Emergency access role (should be exempted from SCP)",
			})
		}
		// Skip non-Sentinel, non-BreakGlass custom roles (they're outside SCP scope)
	}

	return results
}
