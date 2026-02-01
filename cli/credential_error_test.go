package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	sentinelerrors "github.com/byteness/aws-vault/v7/errors"
)

// TestCredentialErrors_SSOExpiration_ShowsLoginGuidance validates that SSO expiration
// errors produce clear, actionable login guidance.
func TestCredentialErrors_SSOExpiration_ShowsLoginGuidance(t *testing.T) {
	var buf bytes.Buffer
	err := sentinelerrors.New(
		sentinelerrors.ErrCodeSSOExpiredToken,
		"SSO session has expired for profile production",
		"Run: aws sso login --profile production",
		nil,
	)
	FormatErrorWithSuggestionTo(&buf, err)
	output := buf.String()

	// Must show error
	if !strings.Contains(output, "Error:") {
		t.Error("missing Error: prefix")
	}
	if !strings.Contains(output, "expired") {
		t.Error("missing 'expired' in message")
	}

	// Must show actionable suggestion
	if !strings.Contains(output, "Suggestion:") {
		t.Error("missing Suggestion: section")
	}
	if !strings.Contains(output, "aws sso login") {
		t.Error("missing login guidance")
	}

	// Should be clean (no stack traces)
	if strings.Contains(output, "goroutine") || strings.Contains(output, "runtime.") {
		t.Error("output contains stack trace markers")
	}
}

// TestCredentialErrors_MissingCredentials_DistinctFromSSO validates that missing
// AWS credentials produce a DIFFERENT error message from SSO expiration.
func TestCredentialErrors_MissingCredentials_DistinctFromSSO(t *testing.T) {
	var buf bytes.Buffer
	err := sentinelerrors.New(
		sentinelerrors.ErrCodeConfigMissingCredentials,
		"No AWS credentials found",
		"Configure credentials using: aws configure, environment variables, or IAM role",
		nil,
	)
	FormatErrorWithSuggestionTo(&buf, err)
	output := buf.String()

	// Must mention credentials or configure
	hasCredentials := strings.Contains(output, "credentials") || strings.Contains(output, "Credentials")
	hasConfigure := strings.Contains(output, "configure") || strings.Contains(output, "Configure")
	if !hasCredentials && !hasConfigure {
		t.Error("missing credentials/configure terminology")
	}

	// Should NOT mention SSO or expired or login (these are SSO-specific)
	if strings.Contains(output, "SSO") || strings.Contains(output, "sso") {
		t.Error("missing credentials error should not mention SSO")
	}
	if strings.Contains(output, "expired") {
		t.Error("missing credentials error should not mention expiration")
	}
	if strings.Contains(output, "aws sso login") {
		t.Error("missing credentials error should not suggest SSO login")
	}

	// Must have distinct suggestion
	if !strings.Contains(output, "Suggestion:") {
		t.Error("missing Suggestion: section")
	}
}

// TestCredentialErrors_NetworkFailure_DistinctFromBoth validates that network
// failures produce error messages distinct from both SSO expiration and missing credentials.
func TestCredentialErrors_NetworkFailure_DistinctFromBoth(t *testing.T) {
	var buf bytes.Buffer
	err := sentinelerrors.New(
		sentinelerrors.ErrCodeSSONetworkError,
		"Failed to connect to SSO service",
		"Check your network connection and verify SSO endpoint is reachable",
		nil,
	)
	FormatErrorWithSuggestionTo(&buf, err)
	output := buf.String()

	// Must mention network/connection/unreachable
	hasNetwork := strings.Contains(output, "network") || strings.Contains(output, "Network")
	hasConnection := strings.Contains(output, "connection") || strings.Contains(output, "Connection")
	hasReachable := strings.Contains(output, "reachable") || strings.Contains(output, "Reachable")
	if !hasNetwork && !hasConnection && !hasReachable {
		t.Error("network error should mention network/connection/reachable")
	}

	// Should NOT mention expired (not SSO expiration)
	if strings.Contains(output, "expired") {
		t.Error("network error should not mention expiration")
	}

	// Should NOT mention configure credentials (not missing creds)
	if strings.Contains(output, "aws configure") {
		t.Error("network error should not suggest configuring credentials")
	}

	// Must have helpful network troubleshooting suggestion
	if !strings.Contains(output, "Suggestion:") {
		t.Error("missing Suggestion: section")
	}
}

// TestCredentialErrors_DistinctMessages_NoOverlap validates that the three error
// types produce MEANINGFULLY different outputs with unique keywords.
func TestCredentialErrors_DistinctMessages_NoOverlap(t *testing.T) {
	// SSO expiration
	var ssoExpiredBuf bytes.Buffer
	ssoErr := sentinelerrors.New(
		sentinelerrors.ErrCodeSSOExpiredToken,
		"SSO session has expired for profile production",
		"Run: aws sso login --profile production",
		nil,
	)
	FormatErrorWithSuggestionTo(&ssoExpiredBuf, ssoErr)
	ssoExpiredOutput := ssoExpiredBuf.String()

	// Missing credentials
	var missingCredsBuf bytes.Buffer
	missingCredsErr := sentinelerrors.New(
		sentinelerrors.ErrCodeConfigMissingCredentials,
		"No AWS credentials found",
		"Configure credentials using: aws configure, environment variables, or IAM role",
		nil,
	)
	FormatErrorWithSuggestionTo(&missingCredsBuf, missingCredsErr)
	missingCredsOutput := missingCredsBuf.String()

	// Network failure
	var networkBuf bytes.Buffer
	networkErr := sentinelerrors.New(
		sentinelerrors.ErrCodeSSONetworkError,
		"Failed to connect to SSO service",
		"Check your network connection and verify SSO endpoint is reachable",
		nil,
	)
	FormatErrorWithSuggestionTo(&networkBuf, networkErr)
	networkOutput := networkBuf.String()

	// Validate they are different
	if ssoExpiredOutput == missingCredsOutput {
		t.Error("SSO expiration and missing credentials produce identical output")
	}
	if ssoExpiredOutput == networkOutput {
		t.Error("SSO expiration and network failure produce identical output")
	}
	if missingCredsOutput == networkOutput {
		t.Error("Missing credentials and network failure produce identical output")
	}

	// Each should have at least one unique keyword
	// SSO expiration: "expired" or "aws sso login"
	hasExpiredKeyword := strings.Contains(ssoExpiredOutput, "expired") || strings.Contains(ssoExpiredOutput, "aws sso login")
	if !hasExpiredKeyword {
		t.Error("SSO expiration output missing unique keywords (expired, aws sso login)")
	}

	// Missing credentials: "configure" or "environment variables"
	hasConfigureKeyword := strings.Contains(missingCredsOutput, "configure") || strings.Contains(missingCredsOutput, "environment variables")
	if !hasConfigureKeyword {
		t.Error("Missing credentials output missing unique keywords (configure, environment variables)")
	}

	// Network: "network" or "connection" or "reachable"
	hasNetworkKeyword := strings.Contains(networkOutput, "network") || strings.Contains(networkOutput, "connection") || strings.Contains(networkOutput, "reachable")
	if !hasNetworkKeyword {
		t.Error("Network error output missing unique keywords (network, connection, reachable)")
	}

	// Log outputs for manual inspection during test failures
	t.Logf("SSO Expiration Output:\n%s", ssoExpiredOutput)
	t.Logf("Missing Credentials Output:\n%s", missingCredsOutput)
	t.Logf("Network Failure Output:\n%s", networkOutput)
}

// TestCredentialErrors_NonSentinelError_StillFormatsCleanly validates that
// non-SentinelError errors are formatted without suggestions or crashes.
func TestCredentialErrors_NonSentinelError_StillFormatsCleanly(t *testing.T) {
	var buf bytes.Buffer
	err := errors.New("something went wrong")
	FormatErrorWithSuggestionTo(&buf, err)
	output := buf.String()

	// Must contain error message
	if !strings.Contains(output, "Error: something went wrong") {
		t.Errorf("expected error message, got: %s", output)
	}

	// Should NOT contain Suggestion section (no suggestion for unknown errors)
	if strings.Contains(output, "Suggestion:") {
		t.Error("non-SentinelError should not have Suggestion section")
	}

	// Should NOT contain nil or stack traces
	if strings.Contains(output, "nil") {
		t.Error("output contains 'nil' string")
	}
	if strings.Contains(output, "goroutine") || strings.Contains(output, "runtime.") {
		t.Error("output contains stack trace markers")
	}
}

// TestCredentialErrors_WithContext validates that errors with context fields
// are formatted correctly.
func TestCredentialErrors_WithContext(t *testing.T) {
	var buf bytes.Buffer
	err := sentinelerrors.New(
		sentinelerrors.ErrCodeSSOExpiredToken,
		"SSO session expired",
		"Run: aws sso login --profile production",
		nil,
	)
	// Add context
	err = sentinelerrors.WithContext(err, "profile", "production")
	err = sentinelerrors.WithContext(err, "region", "us-east-1")

	FormatErrorWithSuggestionTo(&buf, err)
	output := buf.String()

	// Must show error and suggestion
	if !strings.Contains(output, "Error:") {
		t.Error("missing Error: prefix")
	}
	if !strings.Contains(output, "Suggestion:") {
		t.Error("missing Suggestion: section")
	}

	// Must show context details
	if !strings.Contains(output, "Details:") {
		t.Error("missing Details: section")
	}
	if !strings.Contains(output, "profile: production") {
		t.Error("missing profile context")
	}
	if !strings.Contains(output, "region: us-east-1") {
		t.Error("missing region context")
	}
}

// TestCredentialErrors_NilError validates that nil errors are handled gracefully.
func TestCredentialErrors_NilError(t *testing.T) {
	var buf bytes.Buffer
	result := FormatErrorWithSuggestionTo(&buf, nil)

	// Should return nil
	if result != nil {
		t.Errorf("expected nil result for nil error, got: %v", result)
	}

	// Should not write anything
	if buf.Len() != 0 {
		t.Errorf("expected no output for nil error, got: %s", buf.String())
	}
}
