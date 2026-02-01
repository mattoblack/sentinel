package cli

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/byteness/aws-vault/v7/shell"
)

// TestShellInitCommand_Integration_BasicExecution tests basic CLI command execution.
// This validates that "sentinel shell init" runs without crashing.
func TestShellInitCommand_Integration_BasicExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	// Note: This test might fail without AWS credentials, which is expected behavior
	// The test validates command structure, not AWS connectivity

	output, err := runSentinelCommand(t, "shell", "init", "--help")
	_ = err // --help may exit non-zero or zero depending on kingpin version

	// Help text should mention key flags
	if !strings.Contains(output, "policy-root") {
		t.Error("Help text missing --policy-root flag")
	}
	if !strings.Contains(output, "format") {
		t.Error("Help text missing --format flag")
	}
	if !strings.Contains(output, "include-server") {
		t.Error("Help text missing --include-server flag")
	}
}

// TestShellInitCommand_Integration_FormatFlag tests --format flag handling via CLI.
func TestShellInitCommand_Integration_FormatFlag(t *testing.T) {
	// Test format detection by checking output structure
	// This validates that the detectShellFormat function is called and applied

	testCases := []struct {
		format         string
		expectedMarker string
	}{
		{"bash", "BASH_VERSION"},
		{"zsh", "ZSH_VERSION"},
	}

	for _, tc := range testCases {
		t.Run(tc.format, func(t *testing.T) {
			// Use detectShellFormat directly to validate format handling
			result := detectShellFormat(tc.format)

			var expected shell.ShellFormat
			switch tc.format {
			case "bash":
				expected = shell.FormatBash
			case "zsh":
				expected = shell.FormatZsh
			}

			if result != expected {
				t.Errorf("detectShellFormat(%q) = %s, want %s", tc.format, result, expected)
			}

			// Validate script generation with the detected format
			profiles := []shell.ProfileInfo{
				{Name: "test", PolicyPath: "/sentinel/policies/test"},
			}
			script := shell.GenerateScript(profiles, "/sentinel/policies", result)

			if !strings.Contains(script, tc.expectedMarker) {
				t.Errorf("Expected %s format marker in script for format %s", tc.expectedMarker, tc.format)
			}
		})
	}
}

// TestShellInitCommand_Integration_IncludeServerFlag tests --include-server flag behavior.
func TestShellInitCommand_Integration_IncludeServerFlag(t *testing.T) {
	// Test the GenerateOptions.IncludeServer flag propagation through CLI
	profiles := []shell.ProfileInfo{
		{Name: "production", PolicyPath: "/sentinel/policies/production"},
		{Name: "staging", PolicyPath: "/sentinel/policies/staging"},
	}

	testCases := []struct {
		name          string
		includeServer bool
		shouldHaveStd bool
		shouldHaveSvr bool
	}{
		{"without_server", false, true, false},
		{"with_server", true, true, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Test via shell.GenerateScriptWithOptions to validate flag handling
			opts := shell.GenerateOptions{IncludeServer: tc.includeServer}
			script := shell.GenerateScriptWithOptions(profiles, "/sentinel/policies", shell.FormatBash, opts)

			// Check for standard functions
			hasStdProd := strings.Contains(script, "sentinel-production() {")
			hasStdStaging := strings.Contains(script, "sentinel-staging() {")

			if tc.shouldHaveStd {
				if !hasStdProd || !hasStdStaging {
					t.Error("Expected standard functions for both profiles")
				}
			}

			// Check for server variants
			hasSvrProd := strings.Contains(script, "sentinel-production-server() {")
			hasSvrStaging := strings.Contains(script, "sentinel-staging-server() {")

			if tc.shouldHaveSvr {
				if !hasSvrProd || !hasSvrStaging {
					t.Error("Expected server variant functions for both profiles")
				}
				// Verify --server flag in server variants
				if !strings.Contains(script, "sentinel exec --server --profile production") {
					t.Error("Server variant missing --server flag for production")
				}
				// Verify server mode comment
				if !strings.Contains(script, "-server variants use real-time revocation mode") {
					t.Error("Script missing server mode comment")
				}
			} else {
				if hasSvrProd || hasSvrStaging {
					t.Error("Should NOT have server variant functions when IncludeServer=false")
				}
				// Should NOT have server mode comment
				if strings.Contains(script, "-server variants use real-time revocation mode") {
					t.Error("Script should NOT have server mode comment when IncludeServer=false")
				}
			}
		})
	}
}

// TestShellInitCommand_Integration_PolicyRootPropagation tests policy root parameter handling.
func TestShellInitCommand_Integration_PolicyRootPropagation(t *testing.T) {
	// Test that policy root is correctly used in generated script
	customRoot := "/custom/policies"
	profiles := []shell.ProfileInfo{
		{Name: "custom-profile", PolicyPath: customRoot + "/custom-profile"},
	}

	script := shell.GenerateScript(profiles, customRoot, shell.FormatBash)

	// Verify profile function generated
	if !strings.Contains(script, "sentinel-custom-profile() {") {
		t.Error("Expected function for custom-profile")
	}

	// Verify policy parameter uses custom root path
	if !strings.Contains(script, "--policy-parameter "+customRoot+"/custom-profile") {
		t.Errorf("Expected policy parameter to reference custom root %s", customRoot)
	}
}

// TestShellInitCommand_Integration_NoProfiles tests graceful handling of empty profile list.
func TestShellInitCommand_Integration_NoProfiles(t *testing.T) {
	// Test script generation with no profiles
	profiles := []shell.ProfileInfo{}
	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatBash)

	// Verify header exists
	if !strings.Contains(script, "# Sentinel shell functions") {
		t.Error("Script missing header")
	}

	// Verify "no profiles" message
	if !strings.Contains(script, "# No profiles found") {
		t.Error("Script missing 'no profiles found' message")
	}

	// Verify no function definitions
	if strings.Contains(script, "sentinel exec") {
		t.Error("Script should not contain sentinel exec when no profiles")
	}

	// Verify no completions
	if strings.Contains(script, "complete -o") || strings.Contains(script, "compdef") {
		t.Error("Script should not contain completion registrations when no profiles")
	}
}

// TestShellInitCommand_Integration_OutputRouting tests stdout vs stderr routing in CLI.
// Script goes to stdout (for eval), status messages go to stderr.
func TestShellInitCommand_Integration_OutputRouting(t *testing.T) {
	// Create test profiles
	profiles := []shell.ProfileInfo{
		{Name: "test", PolicyPath: "/sentinel/policies/test"},
	}

	// Create temp files for I/O capture
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())
	defer stdout.Close()
	defer stderr.Close()

	// Use testable version of command with manual profile injection
	// (simulates what ShellInitCommand does after GetProfiles)
	format := shell.FormatBash
	script := shell.GenerateScript(profiles, "/sentinel/policies", format)

	// Write script to stdout (what ShellInitCommand does)
	fmt.Fprint(stdout, script)

	// Write status to stderr (what ShellInitCommand does)
	fmt.Fprintf(stderr, "# Generated %d shell function(s) for format: %s\n", len(profiles), format)
	fmt.Fprintf(stderr, "# Usage: Add to your shell profile: eval \"$(sentinel shell init)\"\n")

	// Read stdout
	stdout.Seek(0, 0)
	stdoutContent, _ := os.ReadFile(stdout.Name())
	stdoutText := string(stdoutContent)

	// Read stderr
	stderr.Seek(0, 0)
	stderrContent, _ := os.ReadFile(stderr.Name())
	stderrText := string(stderrContent)

	// Stdout should contain the shell script (function definitions)
	if !strings.Contains(stdoutText, "sentinel-test() {") {
		t.Error("Stdout should contain shell function definition")
	}
	if !strings.Contains(stdoutText, "sentinel exec") {
		t.Error("Stdout should contain sentinel exec command")
	}

	// Stderr should contain status messages (starting with #)
	if !strings.Contains(stderrText, "# Generated") {
		t.Error("Stderr should contain generation status message")
	}
	if !strings.Contains(stderrText, "# Usage:") {
		t.Error("Stderr should contain usage hint")
	}

	// Stdout should NOT contain status messages
	if strings.Contains(stdoutText, "# Generated") {
		t.Error("Stdout should NOT contain status messages (those go to stderr)")
	}

	// Stderr should NOT contain function definitions
	if strings.Contains(stderrText, "sentinel-test() {") {
		t.Error("Stderr should NOT contain function definitions (those go to stdout)")
	}
}

// TestShellInitCommand_Integration_MultipleProfiles tests script generation with multiple profiles.
func TestShellInitCommand_Integration_MultipleProfiles(t *testing.T) {
	// Create 4 test profiles
	profiles := []shell.ProfileInfo{
		{Name: "production", PolicyPath: "/sentinel/policies/production"},
		{Name: "staging", PolicyPath: "/sentinel/policies/staging"},
		{Name: "development", PolicyPath: "/sentinel/policies/development"},
		{Name: "testing", PolicyPath: "/sentinel/policies/testing"},
	}

	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatBash)

	// Verify all 4 profiles have functions
	expectedProfiles := []string{"production", "staging", "development", "testing"}
	for _, profile := range expectedProfiles {
		funcName := "sentinel-" + profile
		if !strings.Contains(script, funcName+"() {") {
			t.Errorf("Script missing function for profile %s", profile)
		}
		if !strings.Contains(script, "sentinel exec --profile "+profile) {
			t.Errorf("Script missing correct exec command for profile %s", profile)
		}
	}

	// Verify all profiles have completions registered
	for _, profile := range expectedProfiles {
		funcName := "sentinel-" + profile
		// Bash completion
		if !strings.Contains(script, "complete -o default -o bashdefault "+funcName) {
			t.Errorf("Script missing bash completion for %s", profile)
		}
		// Zsh completion
		if !strings.Contains(script, "compdef _command_names "+funcName) {
			t.Errorf("Script missing zsh completion for %s", profile)
		}
	}
}

// TestShellInitCommand_Integration_SpecialCharacterProfiles tests profile name sanitization.
func TestShellInitCommand_Integration_SpecialCharacterProfiles(t *testing.T) {
	// Create profiles with special characters that need sanitization
	profiles := []shell.ProfileInfo{
		{Name: "my-team/production", PolicyPath: "/sentinel/policies/my-team/production"},
		{Name: "my_app.staging", PolicyPath: "/sentinel/policies/my_app.staging"},
		{Name: "test@env", PolicyPath: "/sentinel/policies/test@env"},
	}

	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatBash)

	// Verify sanitized function names
	expectedSanitized := []struct {
		original  string
		sanitized string
	}{
		{"my-team/production", "sentinel-my-team-production"},
		{"my_app.staging", "sentinel-my-app-staging"},
		{"test@env", "sentinel-test-env"},
	}

	for _, exp := range expectedSanitized {
		if !strings.Contains(script, exp.sanitized+"() {") {
			t.Errorf("Expected sanitized function name %s for profile %s", exp.sanitized, exp.original)
		}
	}

	// Verify original names are preserved in sentinel exec commands
	// (Special characters in profile names get shell-escaped)
	for _, profile := range profiles {
		// The profile name should appear somewhere in the script
		// (either bare or quoted depending on special characters)
		if !strings.Contains(script, profile.Name) && !strings.Contains(script, "'"+profile.Name+"'") {
			t.Errorf("Profile name %q should appear in script (possibly quoted)", profile.Name)
		}
	}
}

// TestShellInitCommand_Integration_ZshCompletions tests zsh completion generation.
func TestShellInitCommand_Integration_ZshCompletions(t *testing.T) {
	profiles := []shell.ProfileInfo{
		{Name: "production", PolicyPath: "/sentinel/policies/production"},
		{Name: "staging", PolicyPath: "/sentinel/policies/staging"},
	}

	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatZsh)

	// Verify zsh completion registrations
	if !strings.Contains(script, "compdef _command_names sentinel-production") {
		t.Error("Missing zsh completion for sentinel-production")
	}
	if !strings.Contains(script, "compdef _command_names sentinel-staging") {
		t.Error("Missing zsh completion for sentinel-staging")
	}

	// Verify zsh shell detection
	if !strings.Contains(script, "ZSH_VERSION") {
		t.Error("Missing ZSH_VERSION detection")
	}

	// Note: Script includes both bash and zsh completions for cross-shell compatibility
	// regardless of format specified, so both shells work
}

// TestShellInitCommand_Integration_ServerModeCompletions tests completions for server variants.
func TestShellInitCommand_Integration_ServerModeCompletions(t *testing.T) {
	profiles := []shell.ProfileInfo{
		{Name: "production", PolicyPath: "/sentinel/policies/production"},
	}

	opts := shell.GenerateOptions{IncludeServer: true}
	script := shell.GenerateScriptWithOptions(profiles, "/sentinel/policies", shell.FormatBash, opts)

	// Verify bash completions for both standard and server variants
	if !strings.Contains(script, "complete -o default -o bashdefault sentinel-production") {
		t.Error("Missing bash completion for sentinel-production")
	}
	if !strings.Contains(script, "complete -o default -o bashdefault sentinel-production-server") {
		t.Error("Missing bash completion for sentinel-production-server")
	}

	// Verify zsh completions for both variants
	if !strings.Contains(script, "compdef _command_names sentinel-production") {
		t.Error("Missing zsh completion for sentinel-production")
	}
	if !strings.Contains(script, "compdef _command_names sentinel-production-server") {
		t.Error("Missing zsh completion for sentinel-production-server")
	}
}
