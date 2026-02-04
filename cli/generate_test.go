package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

// ============================================================================
// SCP Generate CLI Tests
// ============================================================================

func TestSCPGenerateCommand_DefaultOutput(t *testing.T) {
	ctx := context.Background()

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPGenerateCommandInput{
		TVMLambdaRoleName: "SentinelTvmLambdaRole",
		Stdout:            stdout,
		Stderr:            stderr,
	}

	exitCode := SCPGenerateCommand(ctx, input)

	if exitCode != 0 {
		stderr.Seek(0, 0)
		var buf bytes.Buffer
		buf.ReadFrom(stderr)
		t.Logf("stderr: %s", buf.String())
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	stdout.Seek(0, 0)
	var buf bytes.Buffer
	buf.ReadFrom(stdout)
	output := buf.String()

	// Verify JSON contains expected elements
	if !strings.Contains(output, "DenyConsoleSntlRoles") {
		t.Error("expected JSON to contain DenyConsoleSntlRoles Sid")
	}
	if !strings.Contains(output, "sts:AssumeRole") {
		t.Error("expected JSON to contain sts:AssumeRole action")
	}
	if !strings.Contains(output, "Sntl-") {
		t.Error("expected JSON to contain Sntl-* role pattern")
	}
}

func TestSCPGenerateCommand_StderrWarning(t *testing.T) {
	ctx := context.Background()

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPGenerateCommandInput{
		SkipWarning: true, // Skip countdown for tests
		Stdout:      stdout,
		Stderr:      stderr,
	}

	exitCode := SCPGenerateCommand(ctx, input)

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	// When --yes is used, no warning should appear (countdown skipped)
	// Warning only appears on TTY anyway, and test files aren't TTYs
	// This test verifies command completes successfully with --yes
}

func TestSCPGenerateCommand_OutputToFile(t *testing.T) {
	ctx := context.Background()

	// Create a temp file path (but remove the file so it doesn't exist)
	outputFile, _ := os.CreateTemp("", "scp-generate-*.json")
	outputPath := outputFile.Name()
	outputFile.Close()
	os.Remove(outputPath) // Remove so we can test fresh file creation
	defer os.Remove(outputPath)

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPGenerateCommandInput{
		OutputFile:  outputPath,
		SkipWarning: true,
		Stdout:      stdout,
		Stderr:      stderr,
	}

	exitCode := SCPGenerateCommand(ctx, input)

	if exitCode != 0 {
		stderr.Seek(0, 0)
		var buf bytes.Buffer
		buf.ReadFrom(stderr)
		t.Logf("stderr: %s", buf.String())
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	// Verify stdout shows confirmation message
	stdout.Seek(0, 0)
	var buf bytes.Buffer
	buf.ReadFrom(stdout)
	stdoutContent := buf.String()

	if !strings.Contains(stdoutContent, "Console-deny SCP written to") {
		t.Error("expected stdout to show file written message")
	}
	if !strings.Contains(stdoutContent, outputPath) {
		t.Error("expected stdout to contain output file path")
	}
	if !strings.Contains(stdoutContent, "bytes") {
		t.Error("expected stdout to show byte count")
	}

	// Verify file contents
	fileContent, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read output file: %v", err)
	}

	fileStr := string(fileContent)
	if !strings.Contains(fileStr, "DenyConsoleSntlRoles") {
		t.Error("expected file to contain SCP content")
	}
}

func TestSCPGenerateCommand_OutputFileWriteError(t *testing.T) {
	ctx := context.Background()

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	// Use a path that should fail (directory doesn't exist)
	input := SCPGenerateCommandInput{
		OutputFile: "/nonexistent/path/scp.json",
		Stdout:     stdout,
		Stderr:     stderr,
	}

	exitCode := SCPGenerateCommand(ctx, input)

	if exitCode != 1 {
		t.Errorf("expected exit code 1 for file write error, got %d", exitCode)
	}

	stderr.Seek(0, 0)
	var buf bytes.Buffer
	buf.ReadFrom(stderr)
	stderrContent := buf.String()

	if !strings.Contains(stderrContent, "Error writing to file") {
		t.Error("expected error message about file write failure")
	}
}

func TestSCPGenerateCommand_CustomTVMRoleName(t *testing.T) {
	ctx := context.Background()

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPGenerateCommandInput{
		TVMLambdaRoleName: "CustomTvmRole",
		Stdout:            stdout,
		Stderr:            stderr,
	}

	exitCode := SCPGenerateCommand(ctx, input)

	if exitCode != 0 {
		stderr.Seek(0, 0)
		var buf bytes.Buffer
		buf.ReadFrom(stderr)
		t.Logf("stderr: %s", buf.String())
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	stdout.Seek(0, 0)
	var buf bytes.Buffer
	buf.ReadFrom(stdout)
	output := buf.String()

	// Custom role name is accepted but doesn't change output (TVM excepted via SourceIdentity)
	if !strings.Contains(output, "DenyConsoleSntlRoles") {
		t.Error("expected valid SCP JSON with custom TVM role name")
	}
}

func TestSCPGenerateCommand_OutputIsPureJSON(t *testing.T) {
	ctx := context.Background()

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPGenerateCommandInput{
		Stdout: stdout,
		Stderr: stderr,
	}

	exitCode := SCPGenerateCommand(ctx, input)

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	stdout.Seek(0, 0)
	var buf bytes.Buffer
	buf.ReadFrom(stdout)
	output := strings.TrimSpace(buf.String())

	// Verify stdout is pure JSON
	if !strings.HasPrefix(output, "{") {
		t.Errorf("expected stdout to start with '{', got: %s", output[:10])
	}
	if !strings.HasSuffix(output, "}") {
		t.Errorf("expected stdout to end with '}', got: %s", output[len(output)-10:])
	}

	// Verify no warning messages in stdout
	if strings.Contains(output, "WARNING") {
		t.Error("expected warnings to be in stderr, not stdout")
	}
}

func TestSCPGenerateCommand_FileOverwriteProtection(t *testing.T) {
	ctx := context.Background()

	// Create a temp file that already exists
	existingFile, _ := os.CreateTemp("", "scp-generate-*.json")
	existingPath := existingFile.Name()
	existingFile.WriteString("existing content")
	existingFile.Close()
	defer os.Remove(existingPath)

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	// Try to write without --force (should fail)
	input := SCPGenerateCommandInput{
		OutputFile:  existingPath,
		SkipWarning: true,
		Stdout:      stdout,
		Stderr:      stderr,
	}

	exitCode := SCPGenerateCommand(ctx, input)

	if exitCode != 1 {
		t.Errorf("expected exit code 1 for existing file without --force, got %d", exitCode)
	}

	stderr.Seek(0, 0)
	var buf bytes.Buffer
	buf.ReadFrom(stderr)
	stderrContent := buf.String()

	if !strings.Contains(stderrContent, "already exists") {
		t.Error("expected error message about existing file")
	}
	if !strings.Contains(stderrContent, "--force") {
		t.Error("expected error message to mention --force flag")
	}

	// Verify original content not overwritten
	fileContent, _ := os.ReadFile(existingPath)
	if string(fileContent) != "existing content" {
		t.Error("expected original file content to be preserved")
	}
}

func TestSCPGenerateCommand_ForceOverwrite(t *testing.T) {
	ctx := context.Background()

	// Create a temp file that already exists
	existingFile, _ := os.CreateTemp("", "scp-generate-*.json")
	existingPath := existingFile.Name()
	existingFile.WriteString("existing content")
	existingFile.Close()
	defer os.Remove(existingPath)

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	// Write with --force (should succeed)
	input := SCPGenerateCommandInput{
		OutputFile:     existingPath,
		ForceOverwrite: true,
		SkipWarning:    true,
		Stdout:         stdout,
		Stderr:         stderr,
	}

	exitCode := SCPGenerateCommand(ctx, input)

	if exitCode != 0 {
		stderr.Seek(0, 0)
		var buf bytes.Buffer
		buf.ReadFrom(stderr)
		t.Logf("stderr: %s", buf.String())
		t.Errorf("expected exit code 0 with --force, got %d", exitCode)
	}

	// Verify file was overwritten with SCP content
	fileContent, _ := os.ReadFile(existingPath)
	fileStr := string(fileContent)
	if strings.Contains(fileStr, "existing content") {
		t.Error("expected file to be overwritten")
	}
	if !strings.Contains(fileStr, "DenyConsoleSntlRoles") {
		t.Error("expected file to contain SCP content")
	}
}

func TestSCPGenerateCommand_SkipWarningFlag(t *testing.T) {
	ctx := context.Background()

	stdout, _ := os.CreateTemp("", "stdout")
	stderr, _ := os.CreateTemp("", "stderr")
	defer os.Remove(stdout.Name())
	defer os.Remove(stderr.Name())

	input := SCPGenerateCommandInput{
		SkipWarning: true,
		Stdout:      stdout,
		Stderr:      stderr,
	}

	exitCode := SCPGenerateCommand(ctx, input)

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	// Verify command completes quickly (no 5-second countdown)
	// Note: In tests, warnings are auto-skipped because test files aren't TTYs
	// This test verifies the flag is accepted and doesn't break anything
}
