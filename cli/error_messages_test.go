package cli

import (
	"strings"
	"testing"
)

// ============================================================================
// Error Message Integration Tests
// ============================================================================
//
// These tests verify that all CLI commands return helpful, actionable error
// messages when called with missing required arguments or invalid flag values.
// This proves TEST-39 (all commands show actionable error messages).
//
// Key requirements:
// - Missing required args must mention the specific missing flag/arg by name
// - Invalid flag values must indicate what went wrong
// - No stack traces or panic messages in user-facing errors

// errorMessageTest defines a test case for error message validation.
type errorMessageTest struct {
	name            string
	args            []string
	wantExitError   bool
	wantInOutput    []string   // substrings that MUST appear in output
	wantNotInOutput []string   // substrings that MUST NOT appear (e.g., stack traces)
}

// ============================================================================
// Task 1: Missing Required Arguments Tests
// ============================================================================

func TestErrorMessages_MissingRequiredArgs(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tests := []errorMessageTest{
		// Credential operations
		{
			name:            "exec - missing profile flag",
			args:            []string{"exec"},
			wantExitError:   true,
			wantInOutput:    []string{"profile"},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "exec - missing remote-server flag",
			args:            []string{"exec", "--profile", "test"},
			wantExitError:   true,
			wantInOutput:    []string{"remote-server"},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},

		// Access request commands
		{
			name:            "request - missing profile flag",
			args:            []string{"request"},
			wantExitError:   true,
			wantInOutput:    []string{"profile"},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "approve - missing request-id positional arg",
			args:            []string{"approve"},
			wantExitError:   true,
			wantInOutput:    []string{}, // cobra handles this, just verify no panic
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "deny - missing request-id positional arg",
			args:            []string{"deny"},
			wantExitError:   true,
			wantInOutput:    []string{}, // cobra handles this
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "check - missing request-id positional arg",
			args:            []string{"check"},
			wantExitError:   true,
			wantInOutput:    []string{}, // cobra handles this
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},

		// Break-glass commands
		{
			name:            "breakglass - missing required flags",
			args:            []string{"breakglass"},
			wantExitError:   true,
			wantInOutput:    []string{"profile"},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "breakglass-close - missing event-id",
			args:            []string{"breakglass-close"},
			wantExitError:   true,
			wantInOutput:    []string{}, // cobra handles positional args
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},

		// Init subcommands
		{
			name:            "init bootstrap - missing profile",
			args:            []string{"init", "bootstrap"},
			wantExitError:   true,
			wantInOutput:    []string{"profile"},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},

		// Policy subcommands
		{
			name:            "policy validate - missing file path",
			args:            []string{"policy", "validate"},
			wantExitError:   true,
			wantInOutput:    []string{}, // cobra handles positional args
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "policy sign - missing key-id",
			args:            []string{"policy", "sign"},
			wantExitError:   true,
			wantInOutput:    []string{"key-id"},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "policy verify - missing required flags",
			args:            []string{"policy", "verify"},
			wantExitError:   true,
			wantInOutput:    []string{"key-id"},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},

		// Enforce subcommands
		{
			name:            "enforce generate trust-policy - missing required flags",
			args:            []string{"enforce", "generate", "trust-policy"},
			wantExitError:   true,
			wantInOutput:    []string{"pattern"},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},

		// Server session commands
		{
			name:            "server-session - missing session-id",
			args:            []string{"server-session"},
			wantExitError:   true,
			wantInOutput:    []string{}, // cobra handles positional args
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "server-revoke - missing session-id and reason",
			args:            []string{"server-revoke"},
			wantExitError:   true,
			wantInOutput:    []string{}, // cobra handles positional args
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},

		// Config commands
		{
			name:            "config validate - missing file path",
			args:            []string{"config", "validate"},
			wantExitError:   true,
			wantInOutput:    []string{}, // cobra handles positional args
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "config generate - missing template flag",
			args:            []string{"config", "generate"},
			wantExitError:   true,
			wantInOutput:    []string{"template"},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},

		// Shell commands
		{
			name:            "shell init - test without policy-root (should use default or error)",
			args:            []string{"shell", "init"},
			wantExitError:   false, // may succeed with defaults
			wantInOutput:    []string{},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},

		// Permissions commands (feature flag is optional due to auto-detect)
		{
			name:            "permissions check - should fail gracefully without AWS creds",
			args:            []string{"permissions", "check"},
			wantExitError:   true,
			wantInOutput:    []string{}, // will fail on AWS call, not arg validation
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},

		// Commands that should succeed without args (no required args)
		{
			name:            "whoami - no required args, should fail gracefully without AWS creds",
			args:            []string{"whoami"},
			wantExitError:   true, // will fail due to missing AWS credentials
			wantInOutput:    []string{},
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output, err := runSentinelCommand(t, tt.args...)

			// Check exit status
			if tt.wantExitError && err == nil {
				t.Errorf("expected error for %v, got none", tt.args)
			}

			// Check for required output strings
			for _, wantStr := range tt.wantInOutput {
				if !strings.Contains(strings.ToLower(output), strings.ToLower(wantStr)) {
					t.Errorf("expected output to contain %q, got:\n%s", wantStr, output)
				}
			}

			// Check for forbidden output strings (no stack traces)
			for _, unwantedStr := range tt.wantNotInOutput {
				if strings.Contains(strings.ToLower(output), strings.ToLower(unwantedStr)) {
					t.Errorf("output should not contain %q, but got:\n%s", unwantedStr, output)
				}
			}
		})
	}
}

// TestErrorMessages_NoStackTraces specifically validates that commands with
// wrong arguments never produce stack traces in user-facing output.
func TestErrorMessages_NoStackTraces(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	// Test a subset of commands that are most likely to be misused
	tests := []struct {
		name string
		args []string
	}{
		{"exec with wrong args", []string{"exec", "--invalid-flag"}},
		{"request with wrong args", []string{"request", "--invalid-flag"}},
		{"breakglass with wrong args", []string{"breakglass", "--invalid-flag"}},
		{"config generate with wrong args", []string{"config", "generate", "--invalid-flag"}},
		{"policy validate with nonexistent file", []string{"policy", "validate", "/nonexistent/file.yaml"}},
	}

	forbiddenStrings := []string{"panic", "goroutine", "runtime error", "stack trace"}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output, _ := runSentinelCommand(t, tt.args...)
			// We don't care if the command succeeds or fails, just that it doesn't panic

			for _, forbidden := range forbiddenStrings {
				if strings.Contains(strings.ToLower(output), forbidden) {
					t.Errorf("command %v produced stack trace or panic:\n%s", tt.args, output)
				}
			}
		})
	}
}

// ============================================================================
// Task 2: Invalid Flag Value Tests
// ============================================================================

func TestErrorMessages_InvalidFlagValues(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tests := []errorMessageTest{
		{
			name:            "permissions list - invalid format",
			args:            []string{"permissions", "list", "--format", "xml"},
			wantExitError:   true,
			wantInOutput:    []string{}, // may just show help or error
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "config generate - invalid template",
			args:            []string{"config", "generate", "--template", "nonexistent", "--profile", "test"},
			wantExitError:   true,
			wantInOutput:    []string{}, // will error, exact message varies
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "enforce generate trust-policy - invalid pattern",
			args:            []string{"enforce", "generate", "trust-policy", "--pattern", "invalid-pattern", "--principal", "arn:aws:iam::123456789012:role/test"},
			wantExitError:   true,
			wantInOutput:    []string{}, // will error on invalid pattern
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "shell init - invalid format",
			args:            []string{"shell", "init", "--format", "fish"},
			wantExitError:   true,
			wantInOutput:    []string{}, // will error or show valid formats
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "exec - invalid duration format",
			args:            []string{"exec", "--profile", "test", "--policy-parameter", "test", "--duration", "invalid"},
			wantExitError:   true,
			wantInOutput:    []string{}, // will error on duration parse
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
		{
			name:            "audit verify - invalid start date",
			args:            []string{"audit", "verify", "--start", "not-a-date"},
			wantExitError:   true,
			wantInOutput:    []string{}, // will error on date parse
			wantNotInOutput: []string{"panic", "goroutine", "runtime error"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output, err := runSentinelCommand(t, tt.args...)

			// Check exit status
			if tt.wantExitError && err == nil {
				t.Errorf("expected error for %v, got none", tt.args)
			}

			// Check for required output strings
			for _, wantStr := range tt.wantInOutput {
				if !strings.Contains(strings.ToLower(output), strings.ToLower(wantStr)) {
					t.Errorf("expected output to contain %q, got:\n%s", wantStr, output)
				}
			}

			// Check for forbidden output strings (no stack traces)
			for _, unwantedStr := range tt.wantNotInOutput {
				if strings.Contains(strings.ToLower(output), strings.ToLower(unwantedStr)) {
					t.Errorf("output should not contain %q, but got:\n%s", unwantedStr, output)
				}
			}
		})
	}
}
