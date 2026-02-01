package sso

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/byteness/keyring"
)

// TestClassifySSOError_Integration_BoundaryMessages tests edge-case error messages
// that sit at classification boundaries to ensure proper categorization.
func TestClassifySSOError_Integration_BoundaryMessages(t *testing.T) {
	tests := []struct {
		name     string
		errMsg   string
		wantType SSOErrorType
		reason   string
	}{
		// SSO expired vs invalid boundary
		{
			name:     "expired with extra context",
			errMsg:   "failed to retrieve credentials: The SSO session associated with this profile has expired or is invalid. Please re-authenticate.",
			wantType: SSOErrorTypeExpiredToken,
			reason:   "Contains SSO session expired pattern",
		},
		{
			name:     "wrapped expired token exception",
			errMsg:   "operation failed: ExpiredTokenException: token has expired at 2026-01-31T00:00:00Z",
			wantType: SSOErrorTypeExpiredToken,
			reason:   "Contains ExpiredTokenException pattern",
		},
		{
			name:     "SSO session expired variation",
			errMsg:   "The SSO session associated with this profile has expired. To refresh this SSO session run aws sso login",
			wantType: SSOErrorTypeExpiredToken,
			reason:   "Contains exact SSO session expired phrase",
		},

		// No credentials boundary
		{
			name:     "keyring message in wrapped error",
			errMsg:   "credential loading failed: " + keyringErrMessage,
			wantType: SSOErrorTypeNoCredentials,
			reason:   "Contains keyring error message string",
		},
		{
			name:     "empty credential cache",
			errMsg:   "no cached credentials: The specified item could not be found in the keyring",
			wantType: SSOErrorTypeNoCredentials,
			reason:   "Keyring not found message",
		},
		{
			name:     "wrapped keyring error",
			errMsg:   "SSO credential retrieval: cache lookup: " + keyringErrMessage,
			wantType: SSOErrorTypeNoCredentials,
			reason:   "Keyring message in error chain",
		},

		// Network error boundaries
		{
			name:     "TLS with context",
			errMsg:   "Post https://portal.sso.us-east-1.amazonaws.com: TLS handshake timeout after 30s",
			wantType: SSOErrorTypeNetworkError,
			reason:   "Contains TLS handshake timeout",
		},
		{
			name:     "wrapped dial error",
			errMsg:   "credential fetch: dial tcp 10.0.0.1:443: i/o timeout after 30s",
			wantType: SSOErrorTypeNetworkError,
			reason:   "Contains i/o timeout",
		},
		{
			name:     "DNS with retry context",
			errMsg:   "after 3 retries: dial tcp: lookup sso.amazonaws.com: no such host",
			wantType: SSOErrorTypeNetworkError,
			reason:   "Contains no such host",
		},
		{
			name:     "context deadline in chain",
			errMsg:   "GetRoleCredentials: context deadline exceeded while waiting for SSO",
			wantType: SSOErrorTypeNetworkError,
			reason:   "Contains context deadline exceeded",
		},
		{
			name:     "connection refused",
			errMsg:   "dial tcp 169.254.169.254:80: connection refused",
			wantType: SSOErrorTypeNetworkError,
			reason:   "Contains connection refused",
		},
		{
			name:     "connection reset",
			errMsg:   "read tcp 10.0.0.1:443->10.0.0.2:443: connection reset by peer",
			wantType: SSOErrorTypeNetworkError,
			reason:   "Contains connection reset",
		},
		{
			name:     "network unreachable",
			errMsg:   "dial tcp 192.0.2.1:443: connect: network is unreachable",
			wantType: SSOErrorTypeNetworkError,
			reason:   "Contains network is unreachable",
		},

		// Invalid token variations
		{
			name:     "wrapped 401 message",
			errMsg:   "InvalidTokenException: Token is no longer valid, please re-authenticate",
			wantType: SSOErrorTypeInvalidToken,
			reason:   "Contains InvalidTokenException",
		},
		{
			name:     "unauthorized message",
			errMsg:   "UnauthorizedException: request unauthorized for resource",
			wantType: SSOErrorTypeInvalidToken,
			reason:   "Contains UnauthorizedException",
		},

		// Non-SSO errors that should NOT match
		{
			name:     "access denied is not SSO",
			errMsg:   "AccessDeniedException: User is not authorized to perform sts:AssumeRole",
			wantType: SSOErrorTypeNone,
			reason:   "Access denied is not an SSO error",
		},
		{
			name:     "validation error is not SSO",
			errMsg:   "ValidationException: Invalid parameter",
			wantType: SSOErrorTypeNone,
			reason:   "Validation error is not SSO",
		},
		{
			name:     "DynamoDB error is not SSO",
			errMsg:   "ResourceNotFoundException: table not found",
			wantType: SSOErrorTypeNone,
			reason:   "Resource not found is not SSO",
		},
		{
			name:     "partial keyword match should not trigger",
			errMsg:   "The session was created successfully",
			wantType: SSOErrorTypeNone,
			reason:   "Contains 'session' but is not an error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := errors.New(tt.errMsg)
			got := ClassifySSOError(err)
			if got != tt.wantType {
				t.Errorf("ClassifySSOError(%q) = %v (%s), want %v (%s)\nReason: %s",
					tt.errMsg, got, got.String(), tt.wantType, tt.wantType.String(), tt.reason)
			}
		})
	}
}

// TestIsSSOCredentialError_Integration validates the retriable-with-login boundary
// using both string-based errors AND typed errors.
func TestIsSSOCredentialError_Integration(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		retriable bool
		reason    string
	}{
		// Retriable errors (can be fixed with SSO login)
		{
			name:      "expired token exception (typed)",
			err:       &types.ExpiredTokenException{Message: awsString("token expired")},
			retriable: true,
			reason:    "Expired token can be refreshed via SSO login",
		},
		{
			name:      "expired token exception (message)",
			err:       errors.New("ExpiredTokenException: The security token included in the request is expired"),
			retriable: true,
			reason:    "ExpiredTokenException in message indicates need for re-auth",
		},
		{
			name:      "no credentials (keyring error)",
			err:       keyring.ErrKeyNotFound,
			retriable: true,
			reason:    "Missing cached credentials require SSO login",
		},
		{
			name:      "no credentials (message)",
			err:       errors.New("failed to load credentials: " + keyringErrMessage),
			retriable: true,
			reason:    "Keyring not found message indicates missing cached credentials",
		},
		{
			name:      "invalid token (message)",
			err:       errors.New("InvalidTokenException: Token is not valid"),
			retriable: true,
			reason:    "Invalid token can be refreshed via SSO login",
		},
		{
			name:      "unauthorized exception",
			err:       errors.New("UnauthorizedException: Access denied for this token"),
			retriable: true,
			reason:    "UnauthorizedException indicates need for fresh token",
		},
		{
			name: "invalid token (HTTP 401)",
			err: &awshttp.ResponseError{
				ResponseError: &smithyhttp.ResponseError{
					Response: &smithyhttp.Response{
						Response: &http.Response{StatusCode: http.StatusUnauthorized},
					},
					Err: errors.New("unauthorized"),
				},
			},
			retriable: true,
			reason:    "HTTP 401 from SSO indicates invalid/expired token",
		},
		{
			name: "forbidden (HTTP 403)",
			err: &awshttp.ResponseError{
				ResponseError: &smithyhttp.ResponseError{
					Response: &smithyhttp.Response{
						Response: &http.Response{StatusCode: http.StatusForbidden},
					},
					Err: errors.New("forbidden"),
				},
			},
			retriable: true,
			reason:    "HTTP 403 from SSO may indicate invalid token",
		},
		{
			name:      "SSO session expired message",
			err:       errors.New("The SSO session associated with this profile has expired"),
			retriable: true,
			reason:    "Session expired message requires re-authentication",
		},

		// Non-retriable errors (SSO login won't help)
		{
			name:      "network error - connection refused",
			err:       errors.New("dial tcp 169.254.169.254:80: connection refused"),
			retriable: false,
			reason:    "Network errors require fixing connectivity, not SSO login",
		},
		{
			name:      "network error - timeout",
			err:       errors.New("context deadline exceeded"),
			retriable: false,
			reason:    "Timeout errors require fixing connectivity, not SSO login",
		},
		{
			name:      "network error - DNS failure",
			err:       errors.New("dial tcp: lookup sso.amazonaws.com: no such host"),
			retriable: false,
			reason:    "DNS errors require fixing network/DNS, not SSO login",
		},
		{
			name:      "non-SSO error - access denied",
			err:       errors.New("AccessDeniedException: User is not authorized to perform sts:AssumeRole"),
			retriable: false,
			reason:    "IAM access denied is not an SSO credential issue",
		},
		{
			name:      "non-SSO error - validation",
			err:       errors.New("ValidationException: Invalid role ARN"),
			retriable: false,
			reason:    "Validation errors are not SSO credential issues",
		},
		{
			name:      "non-SSO error - generic",
			err:       errors.New("something went wrong"),
			retriable: false,
			reason:    "Generic errors are not SSO credential issues",
		},
		{
			name:      "nil error",
			err:       nil,
			retriable: false,
			reason:    "Nil error is not retriable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsSSOCredentialError(tt.err)
			if got != tt.retriable {
				t.Errorf("IsSSOCredentialError() = %v, want %v\nReason: %s\nError: %v",
					got, tt.retriable, tt.reason, tt.err)
			}

			// Also test IsRetriableWithLogin (alias)
			gotRetriable := IsRetriableWithLogin(tt.err)
			if gotRetriable != tt.retriable {
				t.Errorf("IsRetriableWithLogin() = %v, want %v (should match IsSSOCredentialError)",
					gotRetriable, tt.retriable)
			}
		})
	}
}

// TestClassifySSOError_Integration_NilAndEmpty tests edge cases for nil and empty errors.
func TestClassifySSOError_Integration_NilAndEmpty(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantType SSOErrorType
	}{
		{
			name:     "nil error",
			err:      nil,
			wantType: SSOErrorTypeNone,
		},
		{
			name:     "empty string error",
			err:      errors.New(""),
			wantType: SSOErrorTypeNone,
		},
		{
			name:     "whitespace only",
			err:      errors.New("   "),
			wantType: SSOErrorTypeNone,
		},
		{
			name:     "wrapped nil",
			err:      fmt.Errorf("outer error: %w", nil),
			wantType: SSOErrorTypeNone,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Should not panic
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("ClassifySSOError panicked on %q: %v", tt.name, r)
				}
			}()

			got := ClassifySSOError(tt.err)
			if got != tt.wantType {
				t.Errorf("ClassifySSOError() = %v (%s), want %v (%s)",
					got, got.String(), tt.wantType, tt.wantType.String())
			}
		})
	}
}

// TestClassifySSOError_Integration_TypedErrors validates that errors.As paths
// work correctly for wrapped typed errors.
func TestClassifySSOError_Integration_TypedErrors(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantType SSOErrorType
	}{
		{
			name:     "direct ExpiredTokenException",
			err:      &types.ExpiredTokenException{Message: awsString("expired")},
			wantType: SSOErrorTypeExpiredToken,
		},
		{
			name:     "wrapped ExpiredTokenException",
			err:      fmt.Errorf("outer: %w", &types.ExpiredTokenException{Message: awsString("expired")}),
			wantType: SSOErrorTypeExpiredToken,
		},
		{
			name:     "double wrapped ExpiredTokenException",
			err:      fmt.Errorf("outer: %w", fmt.Errorf("middle: %w", &types.ExpiredTokenException{Message: awsString("expired")})),
			wantType: SSOErrorTypeExpiredToken,
		},
		{
			name:     "direct keyring.ErrKeyNotFound",
			err:      keyring.ErrKeyNotFound,
			wantType: SSOErrorTypeNoCredentials,
		},
		{
			name:     "wrapped keyring.ErrKeyNotFound",
			err:      fmt.Errorf("cache lookup: %w", keyring.ErrKeyNotFound),
			wantType: SSOErrorTypeNoCredentials,
		},
		{
			name: "direct ResponseError 401",
			err: &awshttp.ResponseError{
				ResponseError: &smithyhttp.ResponseError{
					Response: &smithyhttp.Response{
						Response: &http.Response{StatusCode: http.StatusUnauthorized},
					},
					Err: errors.New("unauthorized"),
				},
			},
			wantType: SSOErrorTypeInvalidToken,
		},
		{
			name: "wrapped ResponseError 401",
			err: fmt.Errorf("API call failed: %w", &awshttp.ResponseError{
				ResponseError: &smithyhttp.ResponseError{
					Response: &smithyhttp.Response{
						Response: &http.Response{StatusCode: http.StatusUnauthorized},
					},
					Err: errors.New("unauthorized"),
				},
			}),
			wantType: SSOErrorTypeInvalidToken,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifySSOError(tt.err)
			if got != tt.wantType {
				t.Errorf("ClassifySSOError() = %v (%s), want %v (%s)\nError: %v",
					got, got.String(), tt.wantType, tt.wantType.String(), tt.err)
			}
		})
	}
}
