// Package scpgen provides Service Control Policy (SCP) generation for
// denying console access to Sentinel-managed roles.
package scpgen

import (
	"encoding/json"
	"fmt"
)

// MaxSCPSize is the AWS maximum size for SCP policy documents in characters.
const MaxSCPSize = 5120

// SCPDocument represents an AWS Service Control Policy.
type SCPDocument struct {
	Version   string         `json:"Version"`
	Statement []SCPStatement `json:"Statement"`
}

// SCPStatement represents a single statement in an SCP.
type SCPStatement struct {
	Sid       string                       `json:"Sid"`
	Effect    string                       `json:"Effect"`
	Action    string                       `json:"Action"`
	Resource  []string                     `json:"Resource"`
	Condition map[string]map[string]interface{} `json:"Condition,omitempty"`
}

// GenerateInput contains options for console-deny SCP generation.
type GenerateInput struct {
	// TVMLambdaRoleName is the TVM Lambda execution role name.
	// Default: "SentinelTvmLambdaRole".
	// Note: With the SourceIdentity-based approach, the TVM Lambda is
	// implicitly excepted (it sets SourceIdentity). This field is retained
	// for documentation and potential future use.
	TVMLambdaRoleName string
}

// GenerateOutput contains the generated SCP.
type GenerateOutput struct {
	// PolicyJSON is the pretty-printed SCP JSON ready for deployment.
	PolicyJSON string
	// PolicySize is the byte count of the minified JSON (for AWS limit check).
	PolicySize int
}

// SizeLimitError is returned when the generated SCP exceeds AWS size limit.
type SizeLimitError struct {
	Size  int
	Limit int
}

// Error implements the error interface for SizeLimitError.
func (e *SizeLimitError) Error() string {
	return fmt.Sprintf(`generated SCP exceeds AWS size limit: %d characters (limit: %d)
To reduce size:
  - Remove case variants (use only Sntl-* instead of all three)
  - Reduce exception role patterns
  - Deploy minified JSON (remove whitespace outside quotes)`, e.Size, e.Limit)
}

// Generate creates a console-deny SCP that blocks console access to Sentinel-managed roles.
//
// The generated SCP:
//   - Denies sts:AssumeRole for roles matching Sntl-*, sntl-*, SNTL-* patterns (case-insensitive)
//   - Only applies when sts:SourceIdentity is Null (console users cannot set SourceIdentity)
//   - Excepts BreakGlass-* emergency access roles via ArnNotLike condition
//   - Implicitly allows TVM Lambda (it sets SourceIdentity, so Null condition doesn't match)
//
// Returns SizeLimitError if the generated SCP exceeds AWS 5,120 character limit.
func Generate(input GenerateInput) (*GenerateOutput, error) {
	// Build the SCP document
	doc := SCPDocument{
		Version: "2012-10-17",
		Statement: []SCPStatement{
			{
				Sid:    "DenyConsoleSntlRoles",
				Effect: "Deny",
				Action: "sts:AssumeRole",
				Resource: []string{
					"arn:aws:iam::*:role/Sntl-*",
					"arn:aws:iam::*:role/sntl-*",
					"arn:aws:iam::*:role/SNTL-*",
				},
				Condition: map[string]map[string]interface{}{
					"Null": {
						// Block requests without SourceIdentity (console users)
						"sts:SourceIdentity": "true",
					},
					"ArnNotLike": {
						// Except BreakGlass emergency roles
						"aws:PrincipalArn": []string{
							"arn:aws:iam::*:role/BreakGlass-*",
						},
					},
				},
			},
		},
	}

	// Marshal to pretty-printed JSON
	prettyJSON, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal SCP to JSON: %w", err)
	}

	// Marshal compact JSON for size check
	compactJSON, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal SCP to compact JSON: %w", err)
	}

	// Check size limit
	size := len(compactJSON)
	if size > MaxSCPSize {
		return nil, &SizeLimitError{
			Size:  size,
			Limit: MaxSCPSize,
		}
	}

	return &GenerateOutput{
		PolicyJSON: string(prettyJSON),
		PolicySize: size,
	}, nil
}
