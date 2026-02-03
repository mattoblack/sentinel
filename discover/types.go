package discover

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/byteness/aws-vault/v7/deploy"
)

// Constants for role identification
const (
	// SentinelRolePrefix identifies roles managed by Sentinel
	SentinelRolePrefix = "Sntl-"
	// BreakGlassRolePrefix identifies emergency access roles
	BreakGlassRolePrefix = "BreakGlass-"
)

// ============================================================================
// AWS API Interfaces (for testability)
// ============================================================================

// iamAPI defines IAM operations used for role discovery.
type iamAPI interface {
	ListRoles(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error)
}

// organizationsAPI defines Organizations operations used for SCP audits.
type organizationsAPI interface {
	ListPolicies(ctx context.Context, params *organizations.ListPoliciesInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error)
	DescribePolicy(ctx context.Context, params *organizations.DescribePolicyInput, optFns ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error)
	DescribeOrganization(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error)
	ListTargetsForPolicy(ctx context.Context, params *organizations.ListTargetsForPolicyInput, optFns ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error)
}

// stsAPI defines STS operations used for account identification.
type stsAPI interface {
	GetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

// ============================================================================
// Discovery Result Types
// ============================================================================

// DiscoveryResult aggregates all findings from environment discovery.
type DiscoveryResult struct {
	// SCPStatus contains the status of console-deny SCP deployment
	SCPStatus SCPDeploymentStatus
	// CustomRoles contains all custom IAM roles found
	CustomRoles []RoleInfo
	// SentinelRoles contains only roles with Sntl-* prefix
	SentinelRoles []RoleInfo
	// Findings contains all audit issues found
	Findings []deploy.DeploymentFinding
	// IsManagementAccount indicates if running from management account
	IsManagementAccount bool
	// AccountID is the AWS account ID
	AccountID string
}

// SCPDeploymentStatus represents the deployment status of console-deny SCP.
type SCPDeploymentStatus struct {
	// Deployed indicates whether a console-deny SCP exists
	Deployed bool
	// PolicyID is the ID of the deployed SCP
	PolicyID string
	// PolicyName is the name of the deployed SCP
	PolicyName string
	// ContentMatches indicates if deployed SCP matches expected content
	ContentMatches bool
	// HasConsoleDeny indicates if SCP contains console-deny logic
	HasConsoleDeny bool
}

// RoleInfo represents information about an IAM role.
type RoleInfo struct {
	// Name is the role name
	Name string
	// ARN is the role ARN
	ARN string
	// Path is the IAM path of the role
	Path string
	// IsSentinelManaged indicates if the role has Sntl-* prefix
	IsSentinelManaged bool
}

// ValidationResult aggregates all findings from SCP validation.
type ValidationResult struct {
	AccountID           string
	IsManagementAccount bool
	SCPDeployed         bool
	SCPPolicyID         string
	SCPPolicyName       string
	SCPContentMatches   bool
	BreakGlassExempted  bool
	AttachmentTargets   []AttachmentTarget
	RoleResults         []RoleValidationResult
	Findings            []deploy.DeploymentFinding
	ValidationPassed    bool
}

// AttachmentTarget represents an SCP attachment target.
type AttachmentTarget struct {
	ID   string
	Name string
	Type string // ROOT, ORGANIZATIONAL_UNIT, ACCOUNT
	ARN  string
}

// RoleValidationResult represents the validation status of a single role.
type RoleValidationResult struct {
	RoleName string
	RoleARN  string
	Status   string           // PROTECTED, NOT_PROTECTED, EXEMPTED, UNCERTAIN, NOT_COVERED
	Severity deploy.RiskLevel
	Message  string
}
