package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/byteness/aws-vault/v7/shell"
)

// ============================================================================
// Shell Function Execution Integration Tests
// ============================================================================
//
// These tests validate that generated shell functions execute correctly in
// real shell environments (bash/zsh), call sentinel exec with correct arguments,
// and vend valid AWS credentials that authenticate with AWS APIs.
//
// Tests use real shell subprocesses to definitively prove shell compatibility.

// ============================================================================
// Test Helpers
// ============================================================================

// skipIfNoAWS attempts to load AWS config and call GetCallerIdentity.
// If successful, returns the config. If failed, skips the test.
func skipIfNoAWS(t *testing.T) aws.Config {
	t.Helper()

	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		t.Skipf("skipping test: no AWS config: %v", err)
	}

	// Try GetCallerIdentity to verify credentials work
	stsClient := sts.NewFromConfig(cfg)
	_, err = stsClient.GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
	if err != nil {
		t.Skipf("skipping test: no AWS credentials: %v", err)
	}

	return cfg
}

// skipIfNoShell checks if the specified shell binary exists.
// Skips the test if not found.
func skipIfNoShell(t *testing.T, shellType string) {
	t.Helper()

	_, err := exec.LookPath(shellType)
	if err != nil {
		t.Skipf("skipping test: %s not found: %v", shellType, err)
	}
}

// writeScriptToTempFile writes a shell script to a temp file and returns its path.
// The file is automatically cleaned up when the test completes.
func writeScriptToTempFile(t *testing.T, script string) string {
	t.Helper()

	scriptFile, err := os.CreateTemp(t.TempDir(), "shell-test-*.sh")
	if err != nil {
		t.Fatalf("failed to create temp script file: %v", err)
	}

	if _, err := scriptFile.WriteString(script); err != nil {
		t.Fatalf("failed to write script: %v", err)
	}

	scriptPath := scriptFile.Name()
	scriptFile.Close()

	return scriptPath
}

// executeInShell executes commands in a shell subprocess with explicit environment.
// Returns stdout, stderr, and error. Applies 30-second timeout.
func executeInShell(t *testing.T, shellType string, commands string, env []string) (stdout string, stderr string, err error) {
	t.Helper()

	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Create command
	cmd := exec.CommandContext(ctx, shellType, "-c", commands)
	cmd.Env = env

	// Capture output
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	// Execute
	err = cmd.Run()
	return stdoutBuf.String(), stderrBuf.String(), err
}

// getTestProfiles discovers real profiles from SSM using NewShellGenerator.
// Skips if no credentials or no profiles found.
func getTestProfiles(t *testing.T) []shell.ProfileInfo {
	t.Helper()

	cfg := skipIfNoAWS(t)

	gen := shell.NewShellGenerator(cfg)
	profiles, err := gen.GetProfiles(context.Background(), "/sentinel/policies")
	if err != nil {
		t.Skipf("skipping test: failed to get profiles: %v", err)
	}

	if len(profiles) == 0 {
		t.Skip("skipping test: no profiles found")
	}

	return profiles
}

// buildSentinelBinary builds the sentinel binary and returns its path.
// The binary is placed in a temp directory that's cleaned up after the test.
func buildSentinelBinary(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	binPath := filepath.Join(dir, "sentinel")

	cmd := exec.Command("go", "build", "-o", binPath, "./cmd/sentinel")
	cmd.Dir = getProjectRoot(t)

	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("failed to build sentinel: %v\n%s", err, output)
	}

	return binPath
}

// createFakeSentinel creates a fake sentinel script that prints its arguments.
// Returns the directory path to prepend to PATH.
func createFakeSentinel(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	fakePath := filepath.Join(dir, "sentinel")

	script := "#!/bin/sh\necho \"SENTINEL_ARGS: $@\"\n"
	if err := os.WriteFile(fakePath, []byte(script), 0755); err != nil {
		t.Fatalf("failed to create fake sentinel: %v", err)
	}

	return dir
}

// cleanEnv builds a clean environment with only essential variables.
// Optionally prepends additional paths to PATH.
func cleanEnv(extraPaths ...string) []string {
	env := []string{
		"HOME=" + os.Getenv("HOME"),
		"SHELL=/bin/bash",
	}

	// Build PATH
	pathParts := extraPaths
	if currentPath := os.Getenv("PATH"); currentPath != "" {
		pathParts = append(pathParts, currentPath)
	}
	env = append(env, "PATH="+strings.Join(pathParts, ":"))

	// Pass through AWS credentials if they exist
	awsVars := []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
		"AWS_PROFILE", "AWS_DEFAULT_REGION", "AWS_REGION",
		"AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
	}
	for _, key := range awsVars {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}

	return env
}

// sanitizeFunctionName converts a profile name to a valid shell function name.
// This matches the logic in shell.sanitizeFunctionName (not exported).
func sanitizeFunctionName(profileName string) string {
	// Replace non-alphanumeric characters with hyphens
	sanitized := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '-'
	}, profileName)

	// Remove leading/trailing hyphens
	sanitized = strings.Trim(sanitized, "-")

	// Collapse multiple consecutive hyphens
	for strings.Contains(sanitized, "--") {
		sanitized = strings.ReplaceAll(sanitized, "--", "-")
	}

	return "sentinel-" + sanitized
}

// ============================================================================
// Function Definition Tests
// ============================================================================

func TestShellExec_FunctionDefinedInBash(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	skipIfNoShell(t, "bash")

	// Get real profiles
	profiles := getTestProfiles(t)

	// Generate script
	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatBash)
	scriptPath := writeScriptToTempFile(t, script)

	// Test that function is defined
	profileName := sanitizeFunctionName(profiles[0].Name)
	commands := fmt.Sprintf("source %s && type %s", scriptPath, profileName)

	stdout, stderr, err := executeInShell(t, "bash", commands, cleanEnv())
	if err != nil {
		t.Errorf("function not defined in bash: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Verify output indicates it's a function
	if !strings.Contains(stdout, "function") && !strings.Contains(stdout, "is a function") {
		t.Errorf("type command did not indicate function: %s", stdout)
	}
}

func TestShellExec_FunctionDefinedInZsh(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	skipIfNoShell(t, "zsh")

	// Get real profiles
	profiles := getTestProfiles(t)

	// Generate script
	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatZsh)
	scriptPath := writeScriptToTempFile(t, script)

	// Test that function is defined
	profileName := sanitizeFunctionName(profiles[0].Name)
	commands := fmt.Sprintf("source %s && type %s", scriptPath, profileName)

	stdout, stderr, err := executeInShell(t, "zsh", commands, cleanEnv())
	if err != nil {
		t.Errorf("function not defined in zsh: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Verify output indicates it's a function
	if !strings.Contains(stdout, "function") && !strings.Contains(stdout, "shell function") {
		t.Errorf("type command did not indicate function: %s", stdout)
	}
}

// ============================================================================
// Function Argument Tests (using fake sentinel)
// ============================================================================

func TestShellExec_FunctionCallsSentinelExec(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	skipIfNoShell(t, "bash")

	// Get real profiles
	profiles := getTestProfiles(t)
	profile := profiles[0]

	// Generate script
	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatBash)
	scriptPath := writeScriptToTempFile(t, script)

	// Create fake sentinel
	fakeDir := createFakeSentinel(t)

	// Source script and call function
	profileName := sanitizeFunctionName(profile.Name)
	commands := fmt.Sprintf("source %s && %s echo test", scriptPath, profileName)

	stdout, stderr, err := executeInShell(t, "bash", commands, cleanEnv(fakeDir))
	if err != nil {
		t.Errorf("function execution failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Verify fake sentinel received correct arguments
	expectedArgs := []string{
		"exec",
		"--profile", profile.Name,
		"--policy-parameter", profile.PolicyPath,
		"--",
		"echo", "test",
	}

	for _, arg := range expectedArgs {
		if !strings.Contains(stdout, arg) {
			t.Errorf("expected argument %q not found in output: %s", arg, stdout)
		}
	}
}

func TestShellExec_FunctionCallsSentinelExec_Zsh(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	skipIfNoShell(t, "zsh")

	// Get real profiles
	profiles := getTestProfiles(t)
	profile := profiles[0]

	// Generate script
	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatZsh)
	scriptPath := writeScriptToTempFile(t, script)

	// Create fake sentinel
	fakeDir := createFakeSentinel(t)

	// Source script and call function
	profileName := sanitizeFunctionName(profile.Name)
	commands := fmt.Sprintf("source %s && %s echo test", scriptPath, profileName)

	stdout, stderr, err := executeInShell(t, "zsh", commands, cleanEnv(fakeDir))
	if err != nil {
		t.Errorf("function execution failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Verify fake sentinel received correct arguments
	expectedArgs := []string{
		"exec",
		"--profile", profile.Name,
		"--policy-parameter", profile.PolicyPath,
		"--",
		"echo", "test",
	}

	for _, arg := range expectedArgs {
		if !strings.Contains(stdout, arg) {
			t.Errorf("expected argument %q not found in output: %s", arg, stdout)
		}
	}
}

// ============================================================================
// Server Mode Tests
// ============================================================================

func TestShellExec_ServerVariantIncludesServerFlag(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	skipIfNoShell(t, "bash")

	// Get real profiles
	profiles := getTestProfiles(t)
	profile := profiles[0]

	// Generate script with server mode enabled
	opts := shell.GenerateOptions{IncludeServer: true}
	script := shell.GenerateScriptWithOptions(profiles, "/sentinel/policies", shell.FormatBash, opts)
	scriptPath := writeScriptToTempFile(t, script)

	// Create fake sentinel
	fakeDir := createFakeSentinel(t)

	// Source script and call -server variant function
	profileName := sanitizeFunctionName(profile.Name) + "-server"
	commands := fmt.Sprintf("source %s && %s echo test", scriptPath, profileName)

	stdout, stderr, err := executeInShell(t, "bash", commands, cleanEnv(fakeDir))
	if err != nil {
		t.Errorf("server function execution failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Verify fake sentinel received --server flag
	if !strings.Contains(stdout, "--server") {
		t.Errorf("expected --server flag not found in output: %s", stdout)
	}

	// Also verify other arguments are present
	expectedArgs := []string{
		"exec",
		"--server",
		"--profile", profile.Name,
		"--policy-parameter", profile.PolicyPath,
		"--",
		"echo", "test",
	}

	for _, arg := range expectedArgs {
		if !strings.Contains(stdout, arg) {
			t.Errorf("expected argument %q not found in output: %s", arg, stdout)
		}
	}
}

func TestShellExec_ServerVariantIncludesServerFlag_Zsh(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	skipIfNoShell(t, "zsh")

	// Get real profiles
	profiles := getTestProfiles(t)
	profile := profiles[0]

	// Generate script with server mode enabled
	opts := shell.GenerateOptions{IncludeServer: true}
	script := shell.GenerateScriptWithOptions(profiles, "/sentinel/policies", shell.FormatZsh, opts)
	scriptPath := writeScriptToTempFile(t, script)

	// Create fake sentinel
	fakeDir := createFakeSentinel(t)

	// Source script and call -server variant function
	profileName := sanitizeFunctionName(profile.Name) + "-server"
	commands := fmt.Sprintf("source %s && %s echo test", scriptPath, profileName)

	stdout, stderr, err := executeInShell(t, "zsh", commands, cleanEnv(fakeDir))
	if err != nil {
		t.Errorf("server function execution failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Verify fake sentinel received --server flag
	if !strings.Contains(stdout, "--server") {
		t.Errorf("expected --server flag not found in output: %s", stdout)
	}

	// Also verify other arguments are present
	expectedArgs := []string{
		"exec",
		"--server",
		"--profile", profile.Name,
		"--policy-parameter", profile.PolicyPath,
		"--",
		"echo", "test",
	}

	for _, arg := range expectedArgs {
		if !strings.Contains(stdout, arg) {
			t.Errorf("expected argument %q not found in output: %s", arg, stdout)
		}
	}
}

// ============================================================================
// Real Credential Vending Tests
// ============================================================================

func TestShellExec_RealCredentialVending_Bash(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	skipIfNoShell(t, "bash")

	// Get real profiles
	profiles := getTestProfiles(t)
	profile := profiles[0]

	// Build real sentinel binary
	sentinelBin := buildSentinelBinary(t)
	sentinelDir := filepath.Dir(sentinelBin)

	// Generate script
	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatBash)
	scriptPath := writeScriptToTempFile(t, script)

	// Source script and call function with env command to capture credentials
	profileName := sanitizeFunctionName(profile.Name)
	commands := fmt.Sprintf(`
		source %s
		%s env | grep AWS_
	`, scriptPath, profileName)

	stdout, stderr, err := executeInShell(t, "bash", commands, cleanEnv(sentinelDir))
	if err != nil {
		t.Fatalf("credential vending failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Parse AWS credentials from output
	creds := parseAWSCredentials(t, stdout)

	// Validate credentials with GetCallerIdentity
	validateCredentials(t, creds)
}

func TestShellExec_RealCredentialVending_Zsh(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	skipIfNoShell(t, "zsh")

	// Get real profiles
	profiles := getTestProfiles(t)
	profile := profiles[0]

	// Build real sentinel binary
	sentinelBin := buildSentinelBinary(t)
	sentinelDir := filepath.Dir(sentinelBin)

	// Generate script
	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatZsh)
	scriptPath := writeScriptToTempFile(t, script)

	// Source script and call function with env command to capture credentials
	profileName := sanitizeFunctionName(profile.Name)
	commands := fmt.Sprintf(`
		source %s
		%s env | grep AWS_
	`, scriptPath, profileName)

	stdout, stderr, err := executeInShell(t, "zsh", commands, cleanEnv(sentinelDir))
	if err != nil {
		t.Fatalf("credential vending failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Parse AWS credentials from output
	creds := parseAWSCredentials(t, stdout)

	// Validate credentials with GetCallerIdentity
	validateCredentials(t, creds)
}

// parseAWSCredentials extracts AWS credentials from env output.
func parseAWSCredentials(t *testing.T, envOutput string) map[string]string {
	t.Helper()

	creds := make(map[string]string)
	for _, line := range strings.Split(envOutput, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := parts[0]
		value := parts[1]

		if key == "AWS_ACCESS_KEY_ID" || key == "AWS_SECRET_ACCESS_KEY" || key == "AWS_SESSION_TOKEN" {
			creds[key] = value
		}
	}

	if creds["AWS_ACCESS_KEY_ID"] == "" {
		t.Fatal("no AWS_ACCESS_KEY_ID found in output")
	}
	if creds["AWS_SECRET_ACCESS_KEY"] == "" {
		t.Fatal("no AWS_SECRET_ACCESS_KEY found in output")
	}

	return creds
}

// validateCredentials calls AWS STS GetCallerIdentity to prove credentials work.
func validateCredentials(t *testing.T, creds map[string]string) {
	t.Helper()

	// Create config with credentials
	cfg, err := config.LoadDefaultConfig(context.Background(),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			creds["AWS_ACCESS_KEY_ID"],
			creds["AWS_SECRET_ACCESS_KEY"],
			creds["AWS_SESSION_TOKEN"],
		)),
	)
	if err != nil {
		t.Fatalf("failed to create AWS config: %v", err)
	}

	// Call GetCallerIdentity - requires no permissions
	stsClient := sts.NewFromConfig(cfg)
	output, err := stsClient.GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatalf("credentials are INVALID - GetCallerIdentity failed: %v", err)
	}

	// Credentials are valid if we got here
	t.Logf("Credentials validated successfully:")
	t.Logf("  Account: %s", aws.ToString(output.Account))
	t.Logf("  ARN: %s", aws.ToString(output.Arn))
	t.Logf("  UserID: %s", aws.ToString(output.UserId))
}

// ============================================================================
// Completion Tests
// ============================================================================

func TestShellExec_CompletionsLoadInBash(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	skipIfNoShell(t, "bash")

	// Get real profiles
	profiles := getTestProfiles(t)
	profile := profiles[0]

	// Generate script
	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatBash)
	scriptPath := writeScriptToTempFile(t, script)

	// Source script and verify completion is registered
	profileName := sanitizeFunctionName(profile.Name)
	commands := fmt.Sprintf("source %s && complete -p %s", scriptPath, profileName)

	stdout, stderr, err := executeInShell(t, "bash", commands, cleanEnv())
	if err != nil {
		t.Errorf("completion not registered in bash: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Verify completion command is shown
	if !strings.Contains(stdout, "complete") {
		t.Errorf("expected 'complete' command in output: %s", stdout)
	}
	if !strings.Contains(stdout, profileName) {
		t.Errorf("expected profile name %q in completion output: %s", profileName, stdout)
	}
}

func TestShellExec_CompletionsLoadInZsh(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	skipIfNoShell(t, "zsh")

	// Get real profiles
	profiles := getTestProfiles(t)

	// Generate script
	script := shell.GenerateScript(profiles, "/sentinel/policies", shell.FormatZsh)
	scriptPath := writeScriptToTempFile(t, script)

	// Source script with compinit and verify no errors
	commands := fmt.Sprintf(`
		autoload -Uz compinit
		compinit
		source %s
	`, scriptPath)

	stdout, stderr, err := executeInShell(t, "zsh", commands, cleanEnv())
	if err != nil {
		t.Errorf("completion loading failed in zsh: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Verify no error messages in stderr
	if strings.Contains(stderr, "error") || strings.Contains(stderr, "command not found") {
		t.Errorf("unexpected errors in stderr: %s", stderr)
	}
}
