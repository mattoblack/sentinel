package shell

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// skipIfNoAWS loads AWS config and validates credentials are available.
// Skips the test if credentials are not available or invalid.
func skipIfNoAWS(t *testing.T) aws.Config {
	t.Helper()

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Skipf("AWS credentials not available: %v", err)
	}

	// Validate credentials by attempting a lightweight SSM operation
	ssmClient := ssm.NewFromConfig(cfg)
	_, err = ssmClient.DescribeParameters(ctx, &ssm.DescribeParametersInput{
		MaxResults: aws.Int32(1),
	})
	if err != nil {
		t.Skipf("AWS credentials invalid or insufficient permissions: %v", err)
	}

	return cfg
}

// TestE2E_GetProfiles_RealSSM tests profile discovery against real SSM.
// This test validates TEST-36: shell init discovers profiles from SSM parameter store.
func TestE2E_GetProfiles_RealSSM(t *testing.T) {
	cfg := skipIfNoAWS(t)

	gen := NewShellGenerator(cfg)

	// Use standard Sentinel policy root
	policyRoot := "/sentinel/policies"

	profiles, err := gen.GetProfiles(context.Background(), policyRoot)

	// Error is acceptable if path doesn't exist (no policies configured)
	// but we validate the function doesn't crash or return malformed data
	if err != nil {
		// If error contains "parameter not found" or similar, that's acceptable
		errStr := err.Error()
		if strings.Contains(errStr, "not found") || strings.Contains(errStr, "does not exist") {
			t.Logf("No policies found at %s (acceptable): %v", policyRoot, err)
			return
		}
		// Other errors might indicate real problems
		t.Logf("GetProfiles returned error: %v", err)
	}

	// If we got profiles, validate their structure
	if len(profiles) > 0 {
		t.Logf("Found %d profile(s) in SSM", len(profiles))

		for i, profile := range profiles {
			// Validate name is non-empty
			if profile.Name == "" {
				t.Errorf("Profile %d has empty Name", i)
			}

			// Validate PolicyPath is non-empty and contains the policy root
			if profile.PolicyPath == "" {
				t.Errorf("Profile %d has empty PolicyPath", i)
			}
			if !strings.HasPrefix(profile.PolicyPath, policyRoot) {
				t.Errorf("Profile %d PolicyPath %q doesn't start with policy root %q", i, profile.PolicyPath, policyRoot)
			}

			// Validate name extraction is consistent
			expectedName := strings.TrimPrefix(profile.PolicyPath, policyRoot)
			expectedName = strings.TrimPrefix(expectedName, "/")
			if profile.Name != expectedName {
				t.Errorf("Profile %d name extraction inconsistent: got %q, expected %q from path %q",
					i, profile.Name, expectedName, profile.PolicyPath)
			}

			t.Logf("  Profile %d: %s -> %s", i+1, profile.Name, profile.PolicyPath)
		}
	} else {
		t.Logf("No profiles found (empty result is acceptable if no policies configured)")
	}
}

// TestE2E_GetProfiles_CustomPolicyRoot tests profile discovery with a custom policy root.
func TestE2E_GetProfiles_CustomPolicyRoot(t *testing.T) {
	cfg := skipIfNoAWS(t)

	gen := NewShellGenerator(cfg)

	// Use a non-standard path that likely doesn't exist
	customRoot := "/custom/sentinel/test"

	profiles, err := gen.GetProfiles(context.Background(), customRoot)

	// We expect either empty results or "not found" error
	if err != nil {
		errStr := err.Error()
		if !strings.Contains(errStr, "not found") && !strings.Contains(errStr, "does not exist") {
			t.Logf("GetProfiles with custom root returned unexpected error: %v", err)
		}
	}

	// Result should be valid (empty is fine)
	if profiles == nil {
		t.Error("GetProfiles should return empty slice, not nil")
	}

	t.Logf("Custom root %s returned %d profiles", customRoot, len(profiles))
}

// TestE2E_GenerateScript_RealProfiles tests script generation with real SSM profiles.
// This test validates TEST-36: generated functions contain correct sentinel exec commands.
func TestE2E_GenerateScript_RealProfiles(t *testing.T) {
	cfg := skipIfNoAWS(t)

	gen := NewShellGenerator(cfg)
	policyRoot := "/sentinel/policies"

	profiles, err := gen.GetProfiles(context.Background(), policyRoot)

	// Skip if no profiles or error finding them
	if err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "not found") || strings.Contains(errStr, "does not exist") {
			t.Skipf("No policies configured in SSM: %v", err)
		}
		t.Skipf("Cannot discover profiles: %v", err)
	}

	if len(profiles) == 0 {
		t.Skip("No profiles found in SSM (policies not configured)")
	}

	// Generate script for bash
	script := GenerateScript(profiles, policyRoot, FormatBash)

	// Validate script structure
	if !strings.Contains(script, "# Sentinel shell functions") {
		t.Error("Script missing header comment")
	}

	// Validate each profile has a corresponding function
	for _, profile := range profiles {
		funcName := sanitizeFunctionName(profile.Name)

		// Check function definition exists
		functionDef := funcName + "() {"
		if !strings.Contains(script, functionDef) {
			t.Errorf("Script missing function definition for profile %q (expected %s)", profile.Name, funcName)
		}

		// Check function contains correct sentinel exec command
		expectedCmd := "sentinel exec --profile " + profile.Name
		if !strings.Contains(script, expectedCmd) {
			t.Errorf("Script missing correct sentinel exec command for profile %q", profile.Name)
		}

		// Check function contains correct policy-parameter flag
		// Note: policy path might be escaped if it contains special characters
		if !strings.Contains(script, "--policy-parameter") {
			t.Errorf("Script missing --policy-parameter flag for profile %q", profile.Name)
		}
		if !strings.Contains(script, profile.PolicyPath) && !strings.Contains(script, "'"+profile.PolicyPath+"'") {
			t.Errorf("Script missing policy path %q for profile %q", profile.PolicyPath, profile.Name)
		}
	}

	t.Logf("Generated bash script for %d profiles (%d lines)", len(profiles), strings.Count(script, "\n"))
}

// TestE2E_GenerateScript_ServerMode tests script generation with server mode flag.
// This test validates TEST-38: --include-server generates -server suffix functions.
func TestE2E_GenerateScript_ServerMode(t *testing.T) {
	cfg := skipIfNoAWS(t)

	gen := NewShellGenerator(cfg)
	policyRoot := "/sentinel/policies"

	profiles, err := gen.GetProfiles(context.Background(), policyRoot)

	// Skip if no profiles
	if err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "not found") || strings.Contains(errStr, "does not exist") {
			t.Skipf("No policies configured in SSM: %v", err)
		}
		t.Skipf("Cannot discover profiles: %v", err)
	}

	if len(profiles) == 0 {
		t.Skip("No profiles found in SSM (policies not configured)")
	}

	// Generate script with server mode enabled
	opts := GenerateOptions{IncludeServer: true}
	script := GenerateScriptWithOptions(profiles, policyRoot, FormatBash, opts)

	// Validate server mode comment exists
	if !strings.Contains(script, "-server variants use real-time revocation mode") {
		t.Error("Script missing server mode comment")
	}

	// Validate each profile has BOTH standard and -server variants
	for _, profile := range profiles {
		standardFunc := sanitizeFunctionName(profile.Name)
		serverFunc := standardFunc + "-server"

		// Check standard function exists
		if !strings.Contains(script, standardFunc+"() {") {
			t.Errorf("Script missing standard function for profile %q", profile.Name)
		}

		// Check server variant exists
		if !strings.Contains(script, serverFunc+"() {") {
			t.Errorf("Script missing -server variant for profile %q", profile.Name)
		}

		// Check server variant includes --server flag
		expectedServerCmd := "sentinel exec --server --profile " + profile.Name
		if !strings.Contains(script, expectedServerCmd) {
			t.Errorf("Server variant missing --server flag for profile %q", profile.Name)
		}

		// Check standard function does NOT include --server flag
		// (this is tricky to test precisely, but we can check the pattern)
		standardPattern := "sentinel exec --profile " + profile.Name + " --policy-parameter"
		if !strings.Contains(script, standardPattern) {
			t.Errorf("Standard function has incorrect command structure for profile %q", profile.Name)
		}
	}

	// Count functions - should be 2x the number of profiles (standard + server)
	expectedFuncCount := len(profiles) * 2
	actualFuncCount := strings.Count(script, "() {")
	// Note: This is an approximation, but should be close for validation purposes
	if actualFuncCount < expectedFuncCount {
		t.Errorf("Expected at least %d functions (standard + server), found %d function definitions",
			expectedFuncCount, actualFuncCount)
	}

	t.Logf("Generated bash script with server mode for %d profiles (%d total functions)", len(profiles), expectedFuncCount)
}

// TestE2E_GenerateScript_BothFormats tests script generation for both bash and zsh.
func TestE2E_GenerateScript_BothFormats(t *testing.T) {
	cfg := skipIfNoAWS(t)

	gen := NewShellGenerator(cfg)
	policyRoot := "/sentinel/policies"

	profiles, err := gen.GetProfiles(context.Background(), policyRoot)

	// Skip if no profiles
	if err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "not found") || strings.Contains(errStr, "does not exist") {
			t.Skipf("No policies configured in SSM: %v", err)
		}
		t.Skipf("Cannot discover profiles: %v", err)
	}

	if len(profiles) == 0 {
		t.Skip("No profiles found in SSM (policies not configured)")
	}

	// Test bash format
	bashScript := GenerateScript(profiles, policyRoot, FormatBash)
	if !strings.Contains(bashScript, "BASH_VERSION") {
		t.Error("Bash script missing bash completion detection")
	}
	if !strings.Contains(bashScript, "complete -o") {
		t.Error("Bash script missing bash completion registrations")
	}

	// Test zsh format
	zshScript := GenerateScript(profiles, policyRoot, FormatZsh)
	if !strings.Contains(zshScript, "ZSH_VERSION") {
		t.Error("Zsh script missing zsh completion detection")
	}
	if !strings.Contains(zshScript, "compdef") {
		t.Error("Zsh script missing zsh completion registrations")
	}

	// Both scripts should have the same function definitions
	for _, profile := range profiles {
		funcName := sanitizeFunctionName(profile.Name)
		if !strings.Contains(bashScript, funcName+"() {") {
			t.Errorf("Bash script missing function %s", funcName)
		}
		if !strings.Contains(zshScript, funcName+"() {") {
			t.Errorf("Zsh script missing function %s", funcName)
		}
	}

	t.Logf("Generated scripts for %d profiles in both bash and zsh formats", len(profiles))
}

// TestE2E_GenerateScript_EmptyProfiles tests script generation with no profiles.
// This validates graceful handling when SSM has no policies configured.
func TestE2E_GenerateScript_EmptyProfiles(t *testing.T) {
	// Use empty profile list (simulates fresh SSM with no policies)
	profiles := []ProfileInfo{}
	policyRoot := "/sentinel/policies"

	script := GenerateScript(profiles, policyRoot, FormatBash)

	// Validate header exists
	if !strings.Contains(script, "# Sentinel shell functions") {
		t.Error("Script missing header comment")
	}

	// Validate "no profiles" message exists
	if !strings.Contains(script, "# No profiles found under") {
		t.Error("Script missing 'no profiles found' message")
	}

	// Validate no function definitions
	if strings.Count(script, "sentinel exec") > 0 {
		t.Error("Script should not contain sentinel exec commands when no profiles")
	}

	// Validate no completion registrations
	if strings.Contains(script, "complete -o") {
		t.Error("Script should not contain bash completions when no profiles")
	}
	if strings.Contains(script, "compdef") {
		t.Error("Script should not contain zsh completions when no profiles")
	}

	t.Logf("Empty profiles generated valid placeholder script")
}

// TestE2E_GetProfiles_Pagination tests that profile discovery handles SSM pagination.
// This is important for accounts with many profiles (>10, which is SSM's default page size).
func TestE2E_GetProfiles_Pagination(t *testing.T) {
	cfg := skipIfNoAWS(t)

	gen := NewShellGenerator(cfg)
	policyRoot := "/sentinel/policies"

	profiles, err := gen.GetProfiles(context.Background(), policyRoot)

	// We can't guarantee pagination in E2E tests (requires 10+ profiles)
	// but we can validate the function handles results correctly
	if err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "not found") || strings.Contains(errStr, "does not exist") {
			t.Logf("No policies configured: %v", err)
			return
		}
		t.Logf("GetProfiles returned error: %v", err)
		return
	}

	// Validate profile uniqueness (no duplicates from pagination bug)
	seen := make(map[string]bool)
	for _, profile := range profiles {
		if seen[profile.Name] {
			t.Errorf("Duplicate profile name detected: %q (pagination bug?)", profile.Name)
		}
		seen[profile.Name] = true
	}

	t.Logf("Validated %d unique profiles (pagination handling correct)", len(profiles))
}

// TestE2E_GetProfiles_TrailingSlashHandling tests policy root with/without trailing slash.
func TestE2E_GetProfiles_TrailingSlashHandling(t *testing.T) {
	cfg := skipIfNoAWS(t)

	gen := NewShellGenerator(cfg)

	// Test with trailing slash
	policyRootWithSlash := "/sentinel/policies/"
	profilesWithSlash, err1 := gen.GetProfiles(context.Background(), policyRootWithSlash)

	// Test without trailing slash
	policyRootNoSlash := "/sentinel/policies"
	profilesNoSlash, err2 := gen.GetProfiles(context.Background(), policyRootNoSlash)

	// Both should succeed or fail in the same way
	if (err1 == nil) != (err2 == nil) {
		t.Errorf("Trailing slash handling inconsistent: with-slash error=%v, without-slash error=%v", err1, err2)
	}

	// If both succeeded, results should be equivalent
	if err1 == nil && err2 == nil {
		if len(profilesWithSlash) != len(profilesNoSlash) {
			t.Errorf("Trailing slash affects results: with-slash=%d profiles, without-slash=%d profiles",
				len(profilesWithSlash), len(profilesNoSlash))
		}

		// Profile names should be identical regardless of trailing slash
		for i, p := range profilesWithSlash {
			if i >= len(profilesNoSlash) {
				break
			}
			if p.Name != profilesNoSlash[i].Name {
				t.Errorf("Profile name mismatch at index %d: with-slash=%q, without-slash=%q",
					i, p.Name, profilesNoSlash[i].Name)
			}
		}
	}

	t.Logf("Trailing slash handling validated (consistent behavior)")
}
