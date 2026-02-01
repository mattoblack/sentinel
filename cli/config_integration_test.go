package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/byteness/aws-vault/v7/config"
)

// Integration tests for config CLI commands
// These tests exercise full command flows for config validate and config generate

// stripCommentsFromYAML removes comment lines starting with # from YAML content
func stripCommentsFromYAML(content string) string {
	lines := strings.Split(content, "\n")
	var result []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") {
			result = append(result, line)
		}
	}
	return strings.Join(result, "\n")
}

// TestConfigValidateCommand_Integration_AllConfigTypes validates all 5 config types with auto-detection.
func TestConfigValidateCommand_Integration_AllConfigTypes(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "config-integration-test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create 5 files, one for each config type
	configs := []struct {
		name    string
		content string
		cfgType string
	}{
		{
			name: "policy.yaml",
			content: `version: "1"
rules:
  - name: allow-dev
    effect: allow
    conditions:
      profiles:
        - dev
`,
			cfgType: "policy",
		},
		{
			name: "approval.yaml",
			content: `version: "1"
rules:
  - name: prod-approval
    profiles:
      - prod
    approvers:
      - admin@example.com
`,
			cfgType: "approval",
		},
		{
			name: "breakglass.yaml",
			content: `version: "1"
rules:
  - name: oncall-breakglass
    profiles:
      - prod
    users:
      - oncall@example.com
    allowed_reason_codes:
      - incident
    max_duration: 1h
`,
			cfgType: "breakglass",
		},
		{
			name: "ratelimit.yaml",
			content: `version: "1"
rules:
  - name: prod-ratelimit
    profiles:
      - prod
    cooldown: 1h
    max_per_user: 3
    quota_window: 24h
`,
			cfgType: "ratelimit",
		},
		{
			name: "bootstrap.yaml",
			content: `policy_root: /sentinel/policies
profiles:
  - name: dev
`,
			cfgType: "bootstrap",
		},
	}

	var paths []string
	for _, cfg := range configs {
		path := filepath.Join(tmpDir, cfg.name)
		if err := os.WriteFile(path, []byte(cfg.content), 0644); err != nil {
			t.Fatalf("failed to write %s: %v", cfg.name, err)
		}
		paths = append(paths, path)
	}

	// Run validation
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := ConfigValidateCommandInput{
		Paths:  paths,
		Stdout: stdout,
		Stderr: stderr,
		// No explicit ConfigType - should auto-detect
	}

	exitCode, err := ConfigValidateCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	// Read output
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())
	result := string(output)

	// Verify summary
	if !strings.Contains(result, "5 valid, 0 invalid") {
		t.Errorf("expected '5 valid, 0 invalid', got: %s", result)
	}

	// Verify each file path appears
	for _, path := range paths {
		if !strings.Contains(result, filepath.Base(path)) {
			t.Errorf("expected file %s in output", filepath.Base(path))
		}
	}

	// Verify each detected type appears
	for _, cfg := range configs {
		typeMarker := "(" + cfg.cfgType + ")"
		if !strings.Contains(result, typeMarker) {
			t.Errorf("expected type marker '%s' in output", typeMarker)
		}
	}
}

// TestConfigValidateCommand_Integration_MixedValidInvalid validates mixed valid/invalid configs.
func TestConfigValidateCommand_Integration_MixedValidInvalid(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "config-integration-test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create 3 files: 1 valid policy, 1 invalid policy, 1 valid approval
	validPolicy := `version: "1"
rules:
  - name: allow-dev
    effect: allow
    conditions:
      profiles:
        - dev
`
	validPath := filepath.Join(tmpDir, "valid.yaml")
	if err := os.WriteFile(validPath, []byte(validPolicy), 0644); err != nil {
		t.Fatalf("failed to write valid policy: %v", err)
	}

	invalidPolicy := `version: "1"
rules: []
`
	invalidPath := filepath.Join(tmpDir, "invalid.yaml")
	if err := os.WriteFile(invalidPath, []byte(invalidPolicy), 0644); err != nil {
		t.Fatalf("failed to write invalid policy: %v", err)
	}

	validApproval := `version: "1"
rules:
  - name: prod-approval
    profiles:
      - prod
    approvers:
      - admin@example.com
`
	approvalPath := filepath.Join(tmpDir, "approval.yaml")
	if err := os.WriteFile(approvalPath, []byte(validApproval), 0644); err != nil {
		t.Fatalf("failed to write approval: %v", err)
	}

	// Run validation
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := ConfigValidateCommandInput{
		Paths:  []string{validPath, invalidPath, approvalPath},
		Stdout: stdout,
		Stderr: stderr,
	}

	exitCode, err := ConfigValidateCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1 (has invalid), got %d", exitCode)
	}

	// Read output
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())
	result := string(output)

	// Verify summary
	if !strings.Contains(result, "2 valid, 1 invalid") {
		t.Errorf("expected '2 valid, 1 invalid', got: %s", result)
	}

	// Verify invalid file has "Errors:" section
	if !strings.Contains(result, "Errors:") {
		t.Errorf("expected 'Errors:' section in output")
	}

	// Verify suggestions appear
	if !strings.Contains(result, "Suggestions:") {
		t.Errorf("expected 'Suggestions:' section for invalid file")
	}
}

// TestConfigValidateCommand_Integration_ExplicitTypeOverride tests explicit --type override.
func TestConfigValidateCommand_Integration_ExplicitTypeOverride(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "config-integration-test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create a file that looks like a policy but validate as breakglass
	policyLikeContent := `version: "1"
rules:
  - name: test-rule
    effect: allow
    conditions:
      profiles:
        - dev
`
	path := filepath.Join(tmpDir, "policy-like.yaml")
	if err := os.WriteFile(path, []byte(policyLikeContent), 0644); err != nil {
		t.Fatalf("failed to write file: %v", err)
	}

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := ConfigValidateCommandInput{
		Paths:      []string{path},
		ConfigType: "breakglass", // Explicit override
		Stdout:     stdout,
		Stderr:     stderr,
	}

	exitCode, err := ConfigValidateCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should fail because content doesn't match breakglass schema
	if exitCode != 1 {
		t.Errorf("expected exit code 1 (validation fails), got %d", exitCode)
	}

	// Read output
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())
	result := string(output)

	// Verify it was validated as breakglass (type override worked)
	if !strings.Contains(result, "(breakglass)") {
		t.Errorf("expected type '(breakglass)' in output (explicit override should work)")
	}

	// Verify validation failed
	if !strings.Contains(result, "0 valid, 1 invalid") {
		t.Errorf("expected '0 valid, 1 invalid', got: %s", result)
	}
}

// TestConfigValidateCommand_Integration_JSONOutput tests JSON output mode.
func TestConfigValidateCommand_Integration_JSONOutput(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "config-integration-test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create 1 valid and 1 invalid file
	validPolicy := `version: "1"
rules:
  - name: allow-dev
    effect: allow
    conditions:
      profiles:
        - dev
`
	validPath := filepath.Join(tmpDir, "valid.yaml")
	if err := os.WriteFile(validPath, []byte(validPolicy), 0644); err != nil {
		t.Fatalf("failed to write valid policy: %v", err)
	}

	invalidPolicy := `version: "1"
rules: []
`
	invalidPath := filepath.Join(tmpDir, "invalid.yaml")
	if err := os.WriteFile(invalidPath, []byte(invalidPolicy), 0644); err != nil {
		t.Fatalf("failed to write invalid policy: %v", err)
	}

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := ConfigValidateCommandInput{
		Paths:  []string{validPath, invalidPath},
		Output: "json",
		Stdout: stdout,
		Stderr: stderr,
	}

	exitCode, err := ConfigValidateCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}

	// Parse JSON output
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())

	var allResults config.AllResults
	if err := json.Unmarshal(output, &allResults); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}

	// Verify structure
	if len(allResults.Results) != 2 {
		t.Errorf("expected 2 results, got %d", len(allResults.Results))
	}

	// Verify summary
	if allResults.Summary.Valid != 1 {
		t.Errorf("expected summary.valid=1, got %d", allResults.Summary.Valid)
	}
	if allResults.Summary.Invalid != 1 {
		t.Errorf("expected summary.invalid=1, got %d", allResults.Summary.Invalid)
	}

	// Verify each result has required fields
	for _, result := range allResults.Results {
		if result.ConfigType == "" {
			t.Error("expected config_type to be set in result")
		}
		if result.Source == "" {
			t.Error("expected source to be set in result")
		}
		// Valid field is bool, so just check issues for invalid one
		if !result.Valid && len(result.Issues) == 0 {
			t.Error("expected issues for invalid result")
		}
	}
}

// TestConfigValidateCommand_Integration_SSMWithMockFetch tests SSM path validation with mock fetcher.
func TestConfigValidateCommand_Integration_SSMWithMockFetch(t *testing.T) {
	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	// Mock SSM fetcher that returns valid policy
	validPolicy := `version: "1"
rules:
  - name: allow-dev
    effect: allow
    conditions:
      profiles:
        - dev
`
	mockSSMFetch := func(ctx context.Context, path string) ([]byte, error) {
		if path == "/sentinel/policies/dev" {
			return []byte(validPolicy), nil
		}
		return nil, nil
	}

	input := ConfigValidateCommandInput{
		SSMPaths: []string{"/sentinel/policies/dev"},
		Stdout:   stdout,
		Stderr:   stderr,
		SSMFetch: mockSSMFetch,
	}

	exitCode, err := ConfigValidateCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	// Read output
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())
	result := string(output)

	// Verify SSM path appears in output
	if !strings.Contains(result, "/sentinel/policies/dev") {
		t.Errorf("expected SSM path in output")
	}

	// Verify valid result
	if !strings.Contains(result, "Valid") {
		t.Errorf("expected 'Valid' in output")
	}
}

// TestConfigValidateCommand_Integration_WarningsWithValidExit tests warnings don't cause exit 1.
func TestConfigValidateCommand_Integration_WarningsWithValidExit(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "config-integration-test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Policy with warnings (no profiles/users → matches all requests)
	policyWithWarnings := `version: "1"
rules:
  - name: allow-all
    effect: allow
    conditions:
      time:
        days:
          - monday
`
	path := filepath.Join(tmpDir, "warnings.yaml")
	if err := os.WriteFile(path, []byte(policyWithWarnings), 0644); err != nil {
		t.Fatalf("failed to write file: %v", err)
	}

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := ConfigValidateCommandInput{
		Paths:  []string{path},
		Stdout: stdout,
		Stderr: stderr,
	}

	exitCode, err := ConfigValidateCommand(context.Background(), input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Warnings should not cause exit code 1
	if exitCode != 0 {
		t.Errorf("expected exit code 0 (warnings don't affect exit code), got %d", exitCode)
	}

	// Read output
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())
	result := string(output)

	// Verify shows as valid
	if !strings.Contains(result, "Valid") {
		t.Errorf("expected 'Valid' in output")
	}

	// Verify warnings section appears
	if !strings.Contains(result, "Warnings:") {
		t.Errorf("expected 'Warnings:' section in output")
	}
}

// TestConfigGenerateCommand_Integration_AllTemplatesStdout tests all template variants to stdout.
func TestConfigGenerateCommand_Integration_AllTemplatesStdout(t *testing.T) {
	templates := []struct {
		id      string
		headers []string
	}{
		{
			id:      "basic",
			headers: []string{"Access Policy"},
		},
		{
			id:      "approvals",
			headers: []string{"Access Policy", "Approval Policy"},
		},
		{
			id:      "full",
			headers: []string{"Access Policy", "Approval Policy", "Break-Glass Policy", "Rate Limit Policy"},
		},
	}

	for _, tmpl := range templates {
		t.Run(tmpl.id, func(t *testing.T) {
			stdout, _ := os.CreateTemp("", "stdout")
			stderr, _ := os.CreateTemp("", "stderr")
			defer os.Remove(stdout.Name())
			defer os.Remove(stderr.Name())

			var users []string
			if tmpl.id != "basic" {
				users = []string{"admin@example.com"}
			}

			input := ConfigGenerateCommandInput{
				Template: tmpl.id,
				Profiles: []string{"dev", "staging"},
				Users:    users,
				Stdout:   stdout,
				Stderr:   stderr,
			}

			exitCode, err := ConfigGenerateCommand(input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if exitCode != 0 {
				t.Errorf("expected exit code 0, got %d", exitCode)
			}

			// Read output
			stdout.Seek(0, 0)
			output, _ := os.ReadFile(stdout.Name())
			result := string(output)

			// Verify expected section headers
			for _, header := range tmpl.headers {
				if !strings.Contains(result, header) {
					t.Errorf("expected header '%s' in output for template %s", header, tmpl.id)
				}
			}

			// Verify only expected headers are present
			allHeaders := []string{"Access Policy", "Approval Policy", "Break-Glass Policy", "Rate Limit Policy"}
			for _, header := range allHeaders {
				found := strings.Contains(result, header)
				expected := false
				for _, h := range tmpl.headers {
					if h == header {
						expected = true
						break
					}
				}
				if found && !expected {
					t.Errorf("unexpected header '%s' in output for template %s", header, tmpl.id)
				}
			}
		})
	}
}

// TestConfigGenerateCommand_Integration_GenerateThenValidate is the critical round-trip test.
// It proves the full CLI pipeline: generate → validate → success.
func TestConfigGenerateCommand_Integration_GenerateThenValidate(t *testing.T) {
	// Generate full template with JSON output
	genStdout, _ := os.CreateTemp("", "gen-stdout")
	genStderr, _ := os.CreateTemp("", "gen-stderr")
	defer os.Remove(genStdout.Name())
	defer os.Remove(genStderr.Name())

	genInput := ConfigGenerateCommandInput{
		Template:   "full",
		Profiles:   []string{"prod", "staging"},
		Users:      []string{"admin@example.com", "oncall@example.com"},
		JSONOutput: true,
		Stdout:     genStdout,
		Stderr:     genStderr,
	}

	exitCode, err := ConfigGenerateCommand(genInput)
	if err != nil {
		t.Fatalf("generate failed: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("generate exit code = %d, want 0", exitCode)
	}

	// Parse JSON output
	genStdout.Seek(0, 0)
	genOutput, _ := os.ReadFile(genStdout.Name())

	var templateOutput config.TemplateOutput
	if err := json.Unmarshal(genOutput, &templateOutput); err != nil {
		t.Fatalf("failed to parse generate JSON output: %v", err)
	}

	// Write each config to temp files (stripping comment header lines)
	tmpDir, err := os.MkdirTemp("", "roundtrip-test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	configFiles := []struct {
		name    string
		content string
		cfgType string
	}{
		{"policy.yaml", stripCommentsFromYAML(templateOutput.Policy), "policy"},
		{"approval.yaml", stripCommentsFromYAML(templateOutput.Approval), "approval"},
		{"breakglass.yaml", stripCommentsFromYAML(templateOutput.BreakGlass), "breakglass"},
		{"ratelimit.yaml", stripCommentsFromYAML(templateOutput.RateLimit), "ratelimit"},
	}

	var paths []string
	for _, cfg := range configFiles {
		if cfg.content == "" || strings.TrimSpace(cfg.content) == "" {
			t.Fatalf("expected non-empty content for %s", cfg.name)
		}
		path := filepath.Join(tmpDir, cfg.name)
		if err := os.WriteFile(path, []byte(cfg.content), 0644); err != nil {
			t.Fatalf("failed to write %s: %v", cfg.name, err)
		}
		paths = append(paths, path)
	}

	// Validate all generated configs
	valStdout, _ := os.CreateTemp("", "val-stdout")
	valStderr, _ := os.CreateTemp("", "val-stderr")
	defer os.Remove(valStdout.Name())
	defer os.Remove(valStderr.Name())

	valInput := ConfigValidateCommandInput{
		Paths:  paths,
		Stdout: valStdout,
		Stderr: valStderr,
		// Use auto-detection for types
	}

	exitCode, err = ConfigValidateCommand(context.Background(), valInput)
	if err != nil {
		// Read stderr to see what went wrong
		valStderr.Seek(0, 0)
		stderrOutput, _ := os.ReadFile(valStderr.Name())
		t.Fatalf("validate failed: %v, stderr: %s", err, string(stderrOutput))
	}

	if exitCode != 0 {
		// Read stdout to see validation errors
		valStdout.Seek(0, 0)
		stdoutOutput, _ := os.ReadFile(valStdout.Name())
		t.Fatalf("validate exit code = %d (expected 0), output:\n%s", exitCode, string(stdoutOutput))
	}

	// Verify all configs are valid
	valStdout.Seek(0, 0)
	valOutput, _ := os.ReadFile(valStdout.Name())
	valResult := string(valOutput)

	if !strings.Contains(valResult, "4 valid, 0 invalid") {
		t.Errorf("expected '4 valid, 0 invalid', got: %s", valResult)
	}
}

// TestConfigGenerateCommand_Integration_FileOutput tests file output mode.
func TestConfigGenerateCommand_Integration_FileOutput(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "generate-file-test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	outputDir := filepath.Join(tmpDir, "configs")

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := ConfigGenerateCommandInput{
		Template:  "approvals",
		Profiles:  []string{"prod"},
		Users:     []string{"admin@example.com"},
		OutputDir: outputDir,
		Stdout:    stdout,
		Stderr:    stderr,
	}

	exitCode, err := ConfigGenerateCommand(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	// Verify policy.yaml and approval.yaml exist
	if _, err := os.Stat(filepath.Join(outputDir, "policy.yaml")); os.IsNotExist(err) {
		t.Error("expected policy.yaml to exist")
	}
	if _, err := os.Stat(filepath.Join(outputDir, "approval.yaml")); os.IsNotExist(err) {
		t.Error("expected approval.yaml to exist")
	}

	// Verify breakglass.yaml and ratelimit.yaml do NOT exist (approvals template)
	if _, err := os.Stat(filepath.Join(outputDir, "breakglass.yaml")); !os.IsNotExist(err) {
		t.Error("expected breakglass.yaml to NOT exist for approvals template")
	}
	if _, err := os.Stat(filepath.Join(outputDir, "ratelimit.yaml")); !os.IsNotExist(err) {
		t.Error("expected ratelimit.yaml to NOT exist for approvals template")
	}

	// Verify stdout message
	stdout.Seek(0, 0)
	output, _ := os.ReadFile(stdout.Name())
	result := string(output)

	if !strings.Contains(result, "Generated 2 config file") {
		t.Errorf("expected 'Generated 2 config file' in stdout, got: %s", result)
	}
}

// TestConfigGenerateCommand_Integration_ErrorMessages tests error scenarios.
func TestConfigGenerateCommand_Integration_ErrorMessages(t *testing.T) {
	testCases := []struct {
		name          string
		template      string
		profiles      []string
		users         []string
		expectedError string
	}{
		{
			name:          "invalid template",
			template:      "invalid-template",
			profiles:      []string{"dev"},
			users:         []string{},
			expectedError: "invalid template",
		},
		{
			name:          "approvals without users",
			template:      "approvals",
			profiles:      []string{"prod"},
			users:         []string{}, // No users
			expectedError: "at least one user",
		},
		{
			name:          "full without users",
			template:      "full",
			profiles:      []string{"prod"},
			users:         []string{}, // No users
			expectedError: "at least one user",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			stdout, _ := os.CreateTemp("", "stdout")
			stderr, _ := os.CreateTemp("", "stderr")
			defer os.Remove(stdout.Name())
			defer os.Remove(stderr.Name())

			input := ConfigGenerateCommandInput{
				Template: tc.template,
				Profiles: tc.profiles,
				Users:    tc.users,
				Stdout:   stdout,
				Stderr:   stderr,
			}

			exitCode, err := ConfigGenerateCommand(input)

			// Should return error
			if err == nil {
				t.Errorf("expected error for %s", tc.name)
			}

			// Should have exit code 1
			if exitCode != 1 {
				t.Errorf("expected exit code 1, got %d", exitCode)
			}

			// Verify error message contains expected text
			if !strings.Contains(err.Error(), tc.expectedError) {
				t.Errorf("expected error to mention '%s', got: %v", tc.expectedError, err)
			}

			// Verify stderr also contains the error
			stderr.Seek(0, 0)
			stderrOutput, _ := os.ReadFile(stderr.Name())
			stderrStr := string(stderrOutput)

			if !strings.Contains(stderrStr, tc.expectedError) {
				t.Errorf("expected stderr to mention '%s', got: %s", tc.expectedError, stderrStr)
			}
		})
	}
}
