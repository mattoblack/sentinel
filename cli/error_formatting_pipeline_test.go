package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	sentinelerrors "github.com/byteness/aws-vault/v7/errors"
)

// TestErrorFormattingPipeline_AllCodes validates the complete error formatting pipeline
// for every error code defined in errors/types.go. It ensures that:
// - SentinelError creation works for all codes
// - FormatErrorWithSuggestionTo produces output with both Error and Suggestion sections
// - The output contains the expected message and suggestion text
// - No panics, nils, or MISSING markers appear in output
func TestErrorFormattingPipeline_AllCodes(t *testing.T) {
	tests := []struct {
		code          string
		message       string
		wantInError   string
		wantInSuggest string
	}{
		// SSM error codes (5)
		{
			code:          sentinelerrors.ErrCodeSSMAccessDenied,
			message:       "Access denied to SSM parameter",
			wantInError:   "Access denied",
			wantInSuggest: "ssm:GetParameter",
		},
		{
			code:          sentinelerrors.ErrCodeSSMParameterNotFound,
			message:       "Parameter not found",
			wantInError:   "Parameter not found",
			wantInSuggest: "does not exist",
		},
		{
			code:          sentinelerrors.ErrCodeSSMKMSAccessDenied,
			message:       "KMS access denied for parameter",
			wantInError:   "KMS access denied",
			wantInSuggest: "kms:Decrypt",
		},
		{
			code:          sentinelerrors.ErrCodeSSMThrottled,
			message:       "SSM API rate limit exceeded",
			wantInError:   "rate limit",
			wantInSuggest: "Wait",
		},
		{
			code:          sentinelerrors.ErrCodeSSMInvalidParameter,
			message:       "Invalid parameter name",
			wantInError:   "Invalid parameter",
			wantInSuggest: "invalid",
		},

		// DynamoDB error codes (4)
		{
			code:          sentinelerrors.ErrCodeDynamoDBAccessDenied,
			message:       "Access denied to DynamoDB table",
			wantInError:   "Access denied",
			wantInSuggest: "DynamoDB permissions",
		},
		{
			code:          sentinelerrors.ErrCodeDynamoDBTableNotFound,
			message:       "Table not found",
			wantInError:   "Table not found",
			wantInSuggest: "does not exist",
		},
		{
			code:          sentinelerrors.ErrCodeDynamoDBThrottled,
			message:       "DynamoDB throughput exceeded",
			wantInError:   "throughput exceeded",
			wantInSuggest: "Wait",
		},
		{
			code:          sentinelerrors.ErrCodeDynamoDBConditionFailed,
			message:       "Conditional check failed",
			wantInError:   "Conditional check",
			wantInSuggest: "conditional",
		},

		// IAM error codes (3)
		{
			code:          sentinelerrors.ErrCodeIAMSimulateAccessDenied,
			message:       "Permission checking requires SimulatePrincipalPolicy",
			wantInError:   "SimulatePrincipalPolicy",
			wantInSuggest: "SimulatePrincipalPolicy",
		},
		{
			code:          sentinelerrors.ErrCodeIAMRoleNotFound,
			message:       "IAM role not found",
			wantInError:   "role not found",
			wantInSuggest: "role",
		},
		{
			code:          sentinelerrors.ErrCodeIAMAccessDenied,
			message:       "IAM access denied",
			wantInError:   "IAM access denied",
			wantInSuggest: "IAM",
		},

		// STS error codes (2)
		{
			code:          sentinelerrors.ErrCodeSTSError,
			message:       "STS operation failed",
			wantInError:   "STS operation failed",
			wantInSuggest: "credentials",
		},
		{
			code:          sentinelerrors.ErrCodeSTSAccessDenied,
			message:       "STS access denied",
			wantInError:   "STS access denied",
			wantInSuggest: "sts",
		},

		// Policy error codes (2)
		{
			code:          sentinelerrors.ErrCodePolicyDenied,
			message:       "Access denied by Sentinel policy",
			wantInError:   "Access denied",
			wantInSuggest: "denied",
		},
		{
			code:          sentinelerrors.ErrCodePolicyNotConfigured,
			message:       "No policy configured",
			wantInError:   "No policy configured",
			wantInSuggest: "wizard",
		},

		// Config error codes (3)
		{
			code:          sentinelerrors.ErrCodeConfigMissingCredentials,
			message:       "No AWS credentials found",
			wantInError:   "No AWS credentials",
			wantInSuggest: "credentials",
		},
		{
			code:          sentinelerrors.ErrCodeConfigInvalidRegion,
			message:       "Invalid AWS region",
			wantInError:   "Invalid AWS region",
			wantInSuggest: "region",
		},
		{
			code:          sentinelerrors.ErrCodeConfigProfileNotFound,
			message:       "Profile not found",
			wantInError:   "Profile not found",
			wantInSuggest: "~/.aws/config",
		},

		// SSO error codes (6)
		{
			code:          sentinelerrors.ErrCodeSSOExpiredToken,
			message:       "SSO session expired",
			wantInError:   "SSO session expired",
			wantInSuggest: "aws sso login",
		},
		{
			code:          sentinelerrors.ErrCodeSSONoCredentials,
			message:       "No cached SSO credentials",
			wantInError:   "No cached SSO credentials",
			wantInSuggest: "aws sso login",
		},
		{
			code:          sentinelerrors.ErrCodeSSOInvalidToken,
			message:       "SSO token rejected",
			wantInError:   "SSO token rejected",
			wantInSuggest: "aws sso login",
		},
		{
			code:          sentinelerrors.ErrCodeSSONetworkError,
			message:       "Cannot reach SSO service",
			wantInError:   "Cannot reach SSO",
			wantInSuggest: "network",
		},
		{
			code:          sentinelerrors.ErrCodeSSOLoginFailed,
			message:       "SSO login failed",
			wantInError:   "SSO login failed",
			wantInSuggest: "login",
		},
		{
			code:          sentinelerrors.ErrCodeSSOLoginTimeout,
			message:       "SSO login timeout",
			wantInError:   "SSO login timeout",
			wantInSuggest: "timed out",
		},
	}

	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			// Step 1: Get the default suggestion from the map
			suggestion := sentinelerrors.GetSuggestion(tt.code)
			if suggestion == "" {
				t.Fatalf("No suggestion defined for error code %q", tt.code)
			}

			// Step 2: Create a SentinelError
			err := sentinelerrors.New(tt.code, tt.message, suggestion, nil)

			// Step 3: Format with FormatErrorWithSuggestionTo
			var buf bytes.Buffer
			FormatErrorWithSuggestionTo(&buf, err)
			output := buf.String()

			// Step 4: Validate output structure
			if !strings.Contains(output, "Error:") {
				t.Errorf("Output missing 'Error:' section:\n%s", output)
			}
			if !strings.Contains(output, "Suggestion:") {
				t.Errorf("Output missing 'Suggestion:' section:\n%s", output)
			}

			// Step 5: Validate error message content
			if !strings.Contains(output, tt.wantInError) {
				t.Errorf("Error section missing expected text %q:\n%s", tt.wantInError, output)
			}

			// Step 6: Validate suggestion content
			if !strings.Contains(output, tt.wantInSuggest) {
				t.Errorf("Suggestion section missing expected text %q:\n%s", tt.wantInSuggest, output)
			}

			// Step 7: Ensure no error markers
			for _, marker := range []string{"nil", "panic", "MISSING"} {
				if strings.Contains(output, marker) {
					t.Errorf("Output contains error marker %q:\n%s", marker, output)
				}
			}
		})
	}
}

// TestErrorFormattingPipeline_WithContext validates that SentinelErrors with
// context metadata display the Details section in the formatted output.
func TestErrorFormattingPipeline_WithContext(t *testing.T) {
	// Create error with context
	err := sentinelerrors.New(
		sentinelerrors.ErrCodeSSMParameterNotFound,
		"Parameter missing",
		"Create it with: sentinel init bootstrap",
		nil,
	)
	err = sentinelerrors.WithContext(err, "parameter", "/sentinel/policy/default")
	err = sentinelerrors.WithContext(err, "region", "us-east-1")

	// Format error
	var buf bytes.Buffer
	FormatErrorWithSuggestionTo(&buf, err)
	output := buf.String()

	// Should contain all sections
	if !strings.Contains(output, "Error:") {
		t.Errorf("Output missing 'Error:' section:\n%s", output)
	}
	if !strings.Contains(output, "Suggestion:") {
		t.Errorf("Output missing 'Suggestion:' section:\n%s", output)
	}
	if !strings.Contains(output, "Details:") {
		t.Errorf("Output missing 'Details:' section:\n%s", output)
	}

	// Should contain context fields
	if !strings.Contains(output, "parameter:") {
		t.Errorf("Details section missing 'parameter:' field:\n%s", output)
	}
	if !strings.Contains(output, "/sentinel/policy/default") {
		t.Errorf("Details section missing parameter value:\n%s", output)
	}
	if !strings.Contains(output, "region:") {
		t.Errorf("Details section missing 'region:' field:\n%s", output)
	}
	if !strings.Contains(output, "us-east-1") {
		t.Errorf("Details section missing region value:\n%s", output)
	}
}

// TestErrorFormattingPipeline_PlainError_NoSuggestion validates that plain
// Go errors (not SentinelErrors) format cleanly without Suggestion or Details sections.
func TestErrorFormattingPipeline_PlainError_NoSuggestion(t *testing.T) {
	// Pass a plain Go error through the pipeline
	plainErr := errors.New("some generic error occurred")

	var buf bytes.Buffer
	FormatErrorWithSuggestionTo(&buf, plainErr)
	output := buf.String()

	// Should contain Error line
	if !strings.Contains(output, "Error:") {
		t.Errorf("Output missing 'Error:' section:\n%s", output)
	}
	if !strings.Contains(output, "some generic error occurred") {
		t.Errorf("Output missing error message:\n%s", output)
	}

	// Should NOT contain Suggestion or Details
	if strings.Contains(output, "Suggestion:") {
		t.Errorf("Plain error should not have 'Suggestion:' section:\n%s", output)
	}
	if strings.Contains(output, "Details:") {
		t.Errorf("Plain error should not have 'Details:' section:\n%s", output)
	}
}

// TestErrorFormattingPipeline_NilError validates graceful handling of nil errors.
func TestErrorFormattingPipeline_NilError(t *testing.T) {
	var buf bytes.Buffer
	err := FormatErrorWithSuggestionTo(&buf, nil)

	if err != nil {
		t.Errorf("FormatErrorWithSuggestionTo(nil) returned %v, want nil", err)
	}

	output := buf.String()
	if output != "" {
		t.Errorf("FormatErrorWithSuggestionTo(nil) wrote output %q, want empty", output)
	}
}
