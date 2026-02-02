package discover

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// RoleDiscoverer discovers IAM roles in an AWS account.
type RoleDiscoverer struct {
	client iamAPI
}

// NewRoleDiscoverer creates a new RoleDiscoverer using the provided AWS configuration.
func NewRoleDiscoverer(cfg aws.Config) *RoleDiscoverer {
	return &RoleDiscoverer{
		client: iam.NewFromConfig(cfg),
	}
}

// newRoleDiscovererWithClient creates a RoleDiscoverer with a custom client for testing.
func newRoleDiscovererWithClient(client iamAPI) *RoleDiscoverer {
	return &RoleDiscoverer{
		client: client,
	}
}

// ListCustomRoles lists all custom IAM roles, filtering out AWS-managed roles.
// Returns a list of RoleInfo with IsSentinelManaged flag set for roles with Sntl-* prefix.
func (d *RoleDiscoverer) ListCustomRoles(ctx context.Context) ([]RoleInfo, error) {
	var roles []RoleInfo

	// Use paginator for automatic pagination
	paginator := iam.NewListRolesPaginator(d.client, &iam.ListRolesInput{})

	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}

		for _, role := range page.Roles {
			if isCustomRole(role) {
				roleInfo := RoleInfo{
					Name:              aws.ToString(role.RoleName),
					ARN:               aws.ToString(role.Arn),
					Path:              aws.ToString(role.Path),
					IsSentinelManaged: strings.HasPrefix(aws.ToString(role.RoleName), SentinelRolePrefix),
				}
				roles = append(roles, roleInfo)
			}
		}
	}

	return roles, nil
}

// isCustomRole determines if a role is custom (not AWS-managed).
// Returns false for:
//   - Service-linked roles (path /aws-service-role/)
//   - AWS Identity Center reserved roles (path /aws-reserved/ + name prefix AWSReservedSSO_)
func isCustomRole(role iamtypes.Role) bool {
	path := aws.ToString(role.Path)
	name := aws.ToString(role.RoleName)

	// Filter AWS service-linked roles
	if path == "/aws-service-role/" || strings.HasPrefix(path, "/aws-service-role/") {
		return false
	}

	// Filter AWS Identity Center reserved roles
	if strings.HasPrefix(path, "/aws-reserved/") && strings.HasPrefix(name, "AWSReservedSSO_") {
		return false
	}

	return true
}

// FilterSentinelRoles filters a list of RoleInfo to only include Sentinel-managed roles.
func FilterSentinelRoles(roles []RoleInfo) []RoleInfo {
	var filtered []RoleInfo
	for _, role := range roles {
		if role.IsSentinelManaged {
			filtered = append(filtered, role)
		}
	}
	return filtered
}
