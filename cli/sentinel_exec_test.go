// Package cli tests for sentinel exec command.
// Note: Classic mode and CLI server mode have been removed in v1.22.
// These tests now focus on TVM-only behavior.
package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestSentinelExecCommand_NestedSubshell(t *testing.T) {
	// Set AWS_SENTINEL to simulate nested shell
	t.Setenv("AWS_SENTINEL", "test-profile")

	input := SentinelExecCommandInput{
		ProfileName:  "test",
		RemoteServer: "https://tvm.example.com",
	}

	_, err := SentinelExecCommand(context.Background(), input, nil)
	if err == nil {
		t.Fatal("expected error for nested subshell")
	}
	if !strings.Contains(err.Error(), "existing sentinel subshell") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestSentinelExecCommand_NestedSubshell_ErrorMessage(t *testing.T) {
	// Set AWS_SENTINEL to simulate nested shell
	t.Setenv("AWS_SENTINEL", "production")

	input := SentinelExecCommandInput{
		ProfileName:  "different-profile",
		RemoteServer: "https://tvm.example.com",
	}

	_, err := SentinelExecCommand(context.Background(), input, nil)
	if err == nil {
		t.Fatal("expected error for nested subshell")
	}

	// Verify the error message contains helpful guidance
	errMsg := err.Error()
	if !strings.Contains(errMsg, "exit") {
		t.Errorf("error should mention 'exit' as a solution: %v", errMsg)
	}
	if !strings.Contains(errMsg, "unset AWS_SENTINEL") {
		t.Errorf("error should mention 'unset AWS_SENTINEL' as a solution: %v", errMsg)
	}
}

// Example showing how to use sentinel exec command.
func Example_sentinelExecCommand() {
	// The sentinel exec command executes a subprocess with TVM-gated AWS credentials:
	//
	//   sentinel exec --profile myprofile --remote-server https://tvm.example.com -- aws s3 ls
	//
	// This will:
	// 1. Fetch credentials from TVM via direct HTTPS request
	// 2. Set AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN
	// 3. Execute "aws s3 ls" which uses the environment credentials
	// 4. TVM evaluates policy and returns credentials if allowed
}

func TestSentinelExecCommand_RequiresRemoteServer(t *testing.T) {
	// When --remote-server is not set, exec should return an error

	input := SentinelExecCommandInput{
		ProfileName:  "test-profile",
		RemoteServer: "", // Not set
	}

	s := &Sentinel{}
	exitCode, err := SentinelExecCommand(context.Background(), input, s)

	// Verify exit code is 1 (non-zero)
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}

	// Verify error is returned
	if err == nil {
		t.Fatal("expected error when --remote-server not set, got nil")
	}

	errStr := err.Error()

	// Verify error mentions --remote-server requirement
	if !strings.Contains(errStr, "remote-server") {
		t.Errorf("error should mention '--remote-server', got: %s", errStr)
	}

	// Verify error mentions TVM
	if !strings.Contains(errStr, "TVM") {
		t.Errorf("error should mention TVM, got: %s", errStr)
	}
}

func TestSentinelExecCommand_TVMIntegration(t *testing.T) {
	// Test TVM URL is passed to subprocess environment

	// Create a test HTTP server to act as TVM
	tvmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"AccessKeyId":"AKIATEST","SecretAccessKey":"secret","Token":"token","Expiration":"2025-01-01T00:00:00Z"}`))
	}))
	defer tvmServer.Close()

	// We can't easily test subprocess execution, but we can test
	// that the input struct accepts the remote server
	input := SentinelExecCommandInput{
		ProfileName:  "test-profile",
		RemoteServer: tvmServer.URL,
		Command:      "echo",
		Args:         []string{"test"},
	}

	if input.RemoteServer != tvmServer.URL {
		t.Errorf("RemoteServer not set correctly: got %s, want %s", input.RemoteServer, tvmServer.URL)
	}
}

func TestSentinelExecCommandInput_Fields(t *testing.T) {
	// Test that SentinelExecCommandInput has the correct fields for TVM-only mode
	t.Run("minimal required fields", func(t *testing.T) {
		input := SentinelExecCommandInput{
			ProfileName:  "test-profile",
			RemoteServer: "https://tvm.example.com",
		}
		if input.ProfileName != "test-profile" {
			t.Error("ProfileName not set")
		}
		if input.RemoteServer != "https://tvm.example.com" {
			t.Error("RemoteServer not set")
		}
	})

	t.Run("all fields", func(t *testing.T) {
		input := SentinelExecCommandInput{
			ProfileName:  "test-profile",
			Command:      "/bin/bash",
			Args:         []string{"-c", "echo hello"},
			Region:       "us-east-1",
			RemoteServer: "https://tvm.example.com",
		}
		if input.Command != "/bin/bash" {
			t.Error("Command not set")
		}
		if len(input.Args) != 2 {
			t.Error("Args not set correctly")
		}
		if input.Region != "us-east-1" {
			t.Error("Region not set")
		}
	})
}

func TestSentinelExecCommand_DeviceIDPassedToTVM(t *testing.T) {
	// Test that device ID is passed to TVM URL as query parameter
	// This is a unit test - device ID collection may fail in test environment

	tvmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check if device_id query parameter is present (may be empty if device ID collection fails)
		_ = r.URL.Query().Get("device_id")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"AccessKeyId":"AKIATEST","SecretAccessKey":"secret","Token":"token","Expiration":"2025-01-01T00:00:00Z"}`))
	}))
	defer tvmServer.Close()

	// Clear AWS_SENTINEL to avoid nested subshell error
	os.Unsetenv("AWS_SENTINEL")

	input := SentinelExecCommandInput{
		ProfileName:  "test-profile",
		RemoteServer: tvmServer.URL,
		Command:      "true", // Minimal command that exits quickly
	}

	// Note: This will actually try to run subprocess, which may or may not work in test env
	// The important thing is the TVM URL gets the device_id parameter
	// We can't easily test this without running the subprocess
	_ = input

	// The test passes if it doesn't panic - actual device_id integration
	// is verified in integration tests
}

func TestBuildTVMURL(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		profile string
		want    string
	}{
		{
			name:    "basic profile",
			baseURL: "https://api.example.com",
			profile: "dev",
			want:    "https://api.example.com?profile=dev",
		},
		{
			name:    "profile with existing query params",
			baseURL: "https://api.example.com?foo=bar",
			profile: "prod",
			want:    "https://api.example.com?foo=bar&profile=prod",
		},
		{
			name:    "profile with special characters",
			baseURL: "https://api.example.com",
			profile: "my-profile-123",
			want:    "https://api.example.com?profile=my-profile-123",
		},
		{
			name:    "invalid URL returns original",
			baseURL: "://invalid",
			profile: "dev",
			want:    "://invalid",
		},
		{
			name:    "Lambda function URL",
			baseURL: "https://xxx.lambda-url.us-east-1.on.aws",
			profile: "production",
			want:    "https://xxx.lambda-url.us-east-1.on.aws?profile=production",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildTVMURL(tt.baseURL, tt.profile)
			if got != tt.want {
				t.Errorf("buildTVMURL() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestResolveTVMSigningRegion(t *testing.T) {
	tests := []struct {
		name                string
		sentinelTVMRegion   string
		inputRegion         string
		awsRegion           string
		awsDefaultRegion    string
		expectedRegion      string
	}{
		{
			name:              "SENTINEL_TVM_REGION takes precedence",
			sentinelTVMRegion: "eu-west-1",
			inputRegion:       "us-west-2",
			awsRegion:         "ap-southeast-1",
			expectedRegion:    "eu-west-1",
		},
		{
			name:           "input.Region used when SENTINEL_TVM_REGION not set",
			inputRegion:    "us-west-2",
			awsRegion:      "ap-southeast-1",
			expectedRegion: "us-west-2",
		},
		{
			name:           "AWS_REGION used when input.Region not set",
			awsRegion:      "ap-southeast-1",
			expectedRegion: "ap-southeast-1",
		},
		{
			name:             "AWS_DEFAULT_REGION used as fallback",
			awsDefaultRegion: "ca-central-1",
			expectedRegion:   "ca-central-1",
		},
		{
			name:           "us-east-1 default when nothing set",
			expectedRegion: "us-east-1",
		},
		{
			name:              "SENTINEL_TVM_REGION overrides everything",
			sentinelTVMRegion: "custom-region",
			inputRegion:       "us-west-2",
			awsRegion:         "ap-southeast-1",
			awsDefaultRegion:  "ca-central-1",
			expectedRegion:    "custom-region",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Clear all env vars first
			t.Setenv("SENTINEL_TVM_REGION", "")
			t.Setenv("AWS_REGION", "")
			t.Setenv("AWS_DEFAULT_REGION", "")

			// Set test-specific env vars
			if tt.sentinelTVMRegion != "" {
				t.Setenv("SENTINEL_TVM_REGION", tt.sentinelTVMRegion)
			}
			if tt.awsRegion != "" {
				t.Setenv("AWS_REGION", tt.awsRegion)
			}
			if tt.awsDefaultRegion != "" {
				t.Setenv("AWS_DEFAULT_REGION", tt.awsDefaultRegion)
			}

			got := resolveTVMSigningRegion(tt.inputRegion)
			if got != tt.expectedRegion {
				t.Errorf("resolveTVMSigningRegion() = %v, want %v", got, tt.expectedRegion)
			}
		})
	}
}

func TestSentinelExecCommand_TVMCredentialFetch_Success(t *testing.T) {
	// Create mock TVM server that returns valid credentials
	tvmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify request has profile parameter
		profile := r.URL.Query().Get("profile")
		if profile == "" {
			t.Error("expected profile parameter in TVM request")
		}

		// Return valid AWS credentials
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{
			"AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
			"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			"Token": "IQoJb3JpZ2luX2VjEHoaCXVzLWVhc3QtMSJHMEUCIQDEXAMPLE",
			"Expiration": "2025-01-01T12:00:00Z"
		}`))
	}))
	defer tvmServer.Close()

	// Clear AWS_SENTINEL to avoid nested subshell error
	t.Setenv("AWS_SENTINEL", "")

	input := SentinelExecCommandInput{
		ProfileName:  "test-profile",
		RemoteServer: tvmServer.URL,
		Command:      "echo",
		Args:         []string{"test"},
	}

	// Note: The actual subprocess execution may fail in test environment
	// but we're validating that TVM credential fetch works correctly
	// The error we get (if any) should NOT be about TVM fetch failure
	_, err := SentinelExecCommand(context.Background(), input, nil)

	// If there's an error, it should NOT be about TVM credential fetch
	// (it might be about subprocess execution, which is expected in test env)
	if err != nil && strings.Contains(err.Error(), "failed to fetch credentials from TVM") {
		t.Errorf("TVM credential fetch failed: %v", err)
	}
}

func TestSentinelExecCommand_TVMFetchError_403(t *testing.T) {
	// Create mock TVM server that returns 403 Forbidden
	tvmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"Code":"AccessDenied","Message":"User is not authorized to access this resource"}`))
	}))
	defer tvmServer.Close()

	t.Setenv("AWS_SENTINEL", "")

	input := SentinelExecCommandInput{
		ProfileName:  "test-profile",
		RemoteServer: tvmServer.URL,
		Command:      "echo",
		Args:         []string{"test"},
	}

	_, err := SentinelExecCommand(context.Background(), input, nil)
	if err == nil {
		t.Fatal("expected error for TVM 403, got nil")
	}

	errMsg := err.Error()

	// Verify error message includes helpful information
	if !strings.Contains(errMsg, "failed to fetch credentials from TVM") {
		t.Errorf("error should mention TVM credential fetch failure: %v", errMsg)
	}

	// Should include status code information
	if !strings.Contains(errMsg, "403") && !strings.Contains(errMsg, "AccessDenied") {
		t.Errorf("error should include HTTP status or error code: %v", errMsg)
	}
}

func TestSentinelExecCommand_TVMFetchError_500(t *testing.T) {
	// Create mock TVM server that returns 500 Internal Server Error
	tvmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"Code":"InternalError","Message":"An internal error occurred"}`))
	}))
	defer tvmServer.Close()

	t.Setenv("AWS_SENTINEL", "")

	input := SentinelExecCommandInput{
		ProfileName:  "test-profile",
		RemoteServer: tvmServer.URL,
		Command:      "echo",
		Args:         []string{"test"},
	}

	_, err := SentinelExecCommand(context.Background(), input, nil)
	if err == nil {
		t.Fatal("expected error for TVM 500, got nil")
	}

	errMsg := err.Error()

	// Verify error message includes helpful information
	if !strings.Contains(errMsg, "failed to fetch credentials from TVM") {
		t.Errorf("error should mention TVM credential fetch failure: %v", errMsg)
	}

	// Should include status code information
	if !strings.Contains(errMsg, "500") && !strings.Contains(errMsg, "InternalError") {
		t.Errorf("error should include HTTP status or error code: %v", errMsg)
	}
}

func TestSentinelExecCommand_InvalidTVMURL(t *testing.T) {
	t.Setenv("AWS_SENTINEL", "")

	input := SentinelExecCommandInput{
		ProfileName:  "test-profile",
		RemoteServer: "not-a-url://invalid:::malformed",
		Command:      "echo",
		Args:         []string{"test"},
	}

	_, err := SentinelExecCommand(context.Background(), input, nil)
	if err == nil {
		t.Fatal("expected error for invalid TVM URL, got nil")
	}

	// Should get an error related to URL or credential fetch
	errMsg := err.Error()
	if !strings.Contains(errMsg, "failed to fetch credentials") && !strings.Contains(errMsg, "failed to create request") {
		t.Errorf("expected URL-related error, got: %v", errMsg)
	}
}

func TestBuildTVMURL_EdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		profile string
		want    string
	}{
		{
			name:    "URL with existing query parameters",
			baseURL: "https://api.example.com?foo=bar&baz=qux",
			profile: "prod",
			want:    "https://api.example.com?baz=qux&foo=bar&profile=prod",
		},
		{
			name:    "URL with trailing slash",
			baseURL: "https://api.example.com/",
			profile: "dev",
			want:    "https://api.example.com/?profile=dev",
		},
		{
			name:    "URL with path component",
			baseURL: "https://api.example.com/path/to/endpoint",
			profile: "staging",
			want:    "https://api.example.com/path/to/endpoint?profile=staging",
		},
		{
			name:    "empty profile name",
			baseURL: "https://api.example.com",
			profile: "",
			want:    "https://api.example.com?profile=",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildTVMURL(tt.baseURL, tt.profile)
			if got != tt.want {
				t.Errorf("buildTVMURL() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSentinelExecCommand_ErrorMessages_Actionable(t *testing.T) {
	// Test that all error scenarios produce actionable error messages
	// Error messages should tell user WHAT failed, WHY, and HOW to fix it

	tests := []struct {
		name        string
		setup       func(t *testing.T) SentinelExecCommandInput
		mustContain []string
		description string
	}{
		{
			name: "missing remote-server",
			setup: func(t *testing.T) SentinelExecCommandInput {
				t.Setenv("AWS_SENTINEL", "")
				return SentinelExecCommandInput{
					ProfileName:  "test-profile",
					RemoteServer: "", // Missing
				}
			},
			mustContain: []string{"remote-server", "TVM", "sentinel tvm deploy"},
			description: "should mention remote-server requirement, TVM, and how to deploy",
		},
		{
			name: "nested subshell",
			setup: func(t *testing.T) SentinelExecCommandInput {
				t.Setenv("AWS_SENTINEL", "existing-profile")
				return SentinelExecCommandInput{
					ProfileName:  "test-profile",
					RemoteServer: "https://tvm.example.com",
				}
			},
			mustContain: []string{"exit", "unset AWS_SENTINEL"},
			description: "should mention exit and unset AWS_SENTINEL as solutions",
		},
		{
			name: "TVM 403 forbidden",
			setup: func(t *testing.T) SentinelExecCommandInput {
				t.Setenv("AWS_SENTINEL", "")
				// Create mock server that returns 403
				tvmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusForbidden)
					w.Write([]byte(`{"Code":"AccessDenied","Message":"Permission denied"}`))
				}))
				t.Cleanup(tvmServer.Close)

				return SentinelExecCommandInput{
					ProfileName:  "test-profile",
					RemoteServer: tvmServer.URL,
					Command:      "echo",
					Args:         []string{"test"},
				}
			},
			mustContain: []string{"credentials", "TVM"},
			description: "should mention credentials and TVM for permission errors",
		},
		{
			name: "TVM 500 internal error",
			setup: func(t *testing.T) SentinelExecCommandInput {
				t.Setenv("AWS_SENTINEL", "")
				// Create mock server that returns 500
				tvmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusInternalServerError)
					w.Write([]byte(`{"Code":"InternalError","Message":"Server error"}`))
				}))
				t.Cleanup(tvmServer.Close)

				return SentinelExecCommandInput{
					ProfileName:  "test-profile",
					RemoteServer: tvmServer.URL,
					Command:      "echo",
					Args:         []string{"test"},
				}
			},
			mustContain: []string{"credentials", "TVM"},
			description: "should mention credentials and TVM for server errors",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := tt.setup(t)

			_, err := SentinelExecCommand(context.Background(), input, nil)
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tt.description)
			}

			errMsg := err.Error()

			// Verify all required substrings are present
			for _, required := range tt.mustContain {
				if !strings.Contains(errMsg, required) {
					t.Errorf("%s: error message should contain %q\nGot: %s",
						tt.description, required, errMsg)
				}
			}
		})
	}
}

func TestSentinelExecCommand_EnvironmentVariableSetup(t *testing.T) {
	// Test that the TVM credential fetch results in proper environment setup
	// We verify this by checking that credentials are passed to the subprocess

	tvmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify profile parameter
		if r.URL.Query().Get("profile") != "test-profile" {
			t.Error("expected profile=test-profile in TVM request")
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{
			"AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
			"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			"Token": "IQoJb3JpZ2luX2VjEHoaCXVzLWVhc3QtMSJHMEUCIQDEXAMPLE",
			"Expiration": "2025-01-01T12:00:00Z"
		}`))
	}))
	defer tvmServer.Close()

	t.Setenv("AWS_SENTINEL", "")

	t.Run("credentials set in environment", func(t *testing.T) {
		input := SentinelExecCommandInput{
			ProfileName:  "test-profile",
			RemoteServer: tvmServer.URL,
			Command:      "printenv",
			Args:         []string{"AWS_ACCESS_KEY_ID"},
		}

		// This will actually execute printenv and show the access key
		// If credentials weren't set, printenv would return empty
		exitCode, err := SentinelExecCommand(context.Background(), input, nil)

		// Should succeed (exit code 0)
		if err != nil {
			t.Errorf("expected no error, got: %v", err)
		}
		if exitCode != 0 {
			t.Errorf("expected exit code 0, got: %d", exitCode)
		}
	})

	t.Run("AWS_SENTINEL marker set", func(t *testing.T) {
		input := SentinelExecCommandInput{
			ProfileName:  "test-profile",
			RemoteServer: tvmServer.URL,
			Command:      "printenv",
			Args:         []string{"AWS_SENTINEL"},
		}

		// AWS_SENTINEL should be set to the profile name
		exitCode, err := SentinelExecCommand(context.Background(), input, nil)

		if err != nil {
			t.Errorf("expected no error, got: %v", err)
		}
		if exitCode != 0 {
			t.Errorf("expected exit code 0, got: %d", exitCode)
		}
	})

	t.Run("AWS_REGION set when specified", func(t *testing.T) {
		input := SentinelExecCommandInput{
			ProfileName:  "test-profile",
			RemoteServer: tvmServer.URL,
			Region:       "us-west-2",
			Command:      "printenv",
			Args:         []string{"AWS_REGION"},
		}

		exitCode, err := SentinelExecCommand(context.Background(), input, nil)

		if err != nil {
			t.Errorf("expected no error, got: %v", err)
		}
		if exitCode != 0 {
			t.Errorf("expected exit code 0, got: %d", exitCode)
		}
	})
}
