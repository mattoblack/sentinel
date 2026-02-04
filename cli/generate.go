package cli

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/byteness/aws-vault/v7/scpgen"
	"golang.org/x/term"
)

// SCPGenerateCommandInput contains the input for the scp generate command.
type SCPGenerateCommandInput struct {
	TVMLambdaRoleName string
	OutputFile        string
	ForceOverwrite    bool
	SkipWarning       bool
	Stdout            *os.File
	Stderr            *os.File
}

// showSCPSafetyWarning displays a 5-second countdown safety warning to stderr.
// It automatically skips the countdown if stderr is not a TTY (piped output).
// Returns true if the warning was shown, false if skipped.
func showSCPSafetyWarning(stderr *os.File, skipWarning bool) bool {
	// Skip if --yes flag provided
	if skipWarning {
		return false
	}

	// Skip if stderr is not a TTY (piped/redirected)
	if stderr == nil {
		return false
	}
	fd := int(stderr.Fd())
	if !term.IsTerminal(fd) {
		return false
	}

	// Show warning header
	fmt.Fprintln(stderr, "⚠️  WARNING: Service Control Policy Operation")
	fmt.Fprintln(stderr, "")
	fmt.Fprintln(stderr, "This SCP affects your ENTIRE AWS Organization.")
	fmt.Fprintln(stderr, "")
	fmt.Fprintln(stderr, "ALWAYS test in a staging OU before applying organization-wide.")
	fmt.Fprintln(stderr, "SCPs do NOT apply to the management account.")
	fmt.Fprintln(stderr, "")

	// 5-second countdown
	for i := 5; i > 0; i-- {
		fmt.Fprintf(stderr, "Continuing in %d second(s)... (Ctrl+C to cancel)\n", i)
		time.Sleep(1 * time.Second)
	}
	fmt.Fprintln(stderr, "")

	return true
}

// SCPGenerateCommand executes the scp generate command logic.
// It outputs the console-deny SCP in JSON format.
// Returns exit code: 0=success, 1=failure.
func SCPGenerateCommand(ctx context.Context, input SCPGenerateCommandInput) int {
	// Set up I/O
	stdout := input.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := input.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	// Check if output file exists (without --force)
	if input.OutputFile != "" && !input.ForceOverwrite {
		if _, err := os.Stat(input.OutputFile); err == nil {
			fmt.Fprintf(stderr, "Error: File %s already exists. Use --force to overwrite.\n", input.OutputFile)
			return 1
		}
	}

	// Show 5-second safety warning (auto-skipped if piped or --yes)
	showSCPSafetyWarning(stderr, input.SkipWarning)

	// Generate the console-deny SCP
	output, err := scpgen.Generate(scpgen.GenerateInput{
		TVMLambdaRoleName: input.TVMLambdaRoleName,
	})
	if err != nil {
		// Check if it's a size limit error
		if sizeLimitErr, ok := err.(*scpgen.SizeLimitError); ok {
			fmt.Fprintf(stderr, "Error: %v\n", sizeLimitErr)
			return 1
		}
		fmt.Fprintf(stderr, "Error generating SCP: %v\n", err)
		return 1
	}

	// Write output
	if input.OutputFile != "" {
		// Write to file
		err := os.WriteFile(input.OutputFile, []byte(output.PolicyJSON), 0644)
		if err != nil {
			fmt.Fprintf(stderr, "Error writing to file %s: %v\n", input.OutputFile, err)
			return 1
		}
		fmt.Fprintf(stdout, "Console-deny SCP written to %s (%d bytes)\n", input.OutputFile, len(output.PolicyJSON))
	} else {
		// Write pure JSON to stdout
		fmt.Fprint(stdout, output.PolicyJSON)
	}

	return 0
}
