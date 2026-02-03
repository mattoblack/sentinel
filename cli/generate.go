package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/byteness/aws-vault/v7/scpgen"
)

// SCPGenerateCommandInput contains the input for the scp generate command.
type SCPGenerateCommandInput struct {
	TVMLambdaRoleName string
	OutputFile        string
	Stdout            *os.File
	Stderr            *os.File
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

	// Print safety warning to stderr
	fmt.Fprintln(stderr, "WARNING: This SCP affects your ENTIRE AWS Organization.")
	fmt.Fprintln(stderr, "Review the generated policy carefully before deploying.")
	fmt.Fprintln(stderr, "Deploy to a staging OU first before applying organization-wide.")
	fmt.Fprintln(stderr, "SCPs do NOT apply to the management account.")
	fmt.Fprintln(stderr, "")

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
