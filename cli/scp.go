package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/alecthomas/kingpin/v2"
	"github.com/byteness/aws-vault/v7/deploy"
)

// SCPTemplateCommandInput contains the input for the scp template command.
type SCPTemplateCommandInput struct {
	Format     string   // json, yaml, terraform, cloudformation
	OutputFile string   // "" means stdout
	Stdout     *os.File
	Stderr     *os.File
}

// ConfigureSCPCommands sets up the scp command group with template and discover subcommands.
func ConfigureSCPCommands(app *kingpin.Application, s *Sentinel) {
	// Create scp command group (shared between template and discover)
	scpCmd := app.Command("scp", "Service Control Policy operations")

	// =========================================================================
	// Template subcommand
	// =========================================================================
	templateInput := SCPTemplateCommandInput{}
	templateCmd := scpCmd.Command("template", "Output Sentinel SCP policy template for manual deployment")

	templateCmd.Flag("format", "Output format: json, yaml, terraform, cloudformation").
		Default("json").
		EnumVar(&templateInput.Format, "json", "yaml", "terraform", "cloudformation")

	templateCmd.Flag("output", "Output file (default: stdout)").
		Short('o').
		StringVar(&templateInput.OutputFile)

	templateCmd.Action(func(c *kingpin.ParseContext) error {
		exitCode := SCPTemplateCommand(context.Background(), templateInput)
		if exitCode != 0 {
			os.Exit(exitCode)
		}
		return nil
	})

	// =========================================================================
	// Discover subcommand
	// =========================================================================
	discoverInput := SCPDiscoverCommandInput{}
	discoverCmd := scpCmd.Command("discover", "Scan AWS environment for SCP console access enforcement status")

	discoverCmd.Flag("region", "AWS region for API operations").
		StringVar(&discoverInput.Region)

	discoverCmd.Flag("aws-profile", "AWS profile for credentials").
		StringVar(&discoverInput.AWSProfile)

	discoverCmd.Flag("json", "Output in JSON format").
		BoolVar(&discoverInput.JSONOutput)

	discoverCmd.Action(func(c *kingpin.ParseContext) error {
		exitCode := SCPDiscoverCommand(context.Background(), discoverInput)
		if exitCode != 0 {
			os.Exit(exitCode)
		}
		return nil
	})

	// =========================================================================
	// Generate subcommand
	// =========================================================================
	generateInput := SCPGenerateCommandInput{}
	generateCmd := scpCmd.Command("generate", "Generate console-deny SCP for Sentinel-managed roles")

	generateCmd.Flag("tvm-role-name", "TVM Lambda execution role name").
		Default("SentinelTvmLambdaRole").
		StringVar(&generateInput.TVMLambdaRoleName)

	generateCmd.Flag("output", "Output file (default: stdout)").
		Short('o').
		StringVar(&generateInput.OutputFile)

	generateCmd.Flag("force", "Overwrite existing output file").
		BoolVar(&generateInput.ForceOverwrite)

	generateCmd.Flag("yes", "Skip 5-second safety warning").
		Short('y').
		BoolVar(&generateInput.SkipWarning)

	generateCmd.Action(func(c *kingpin.ParseContext) error {
		exitCode := SCPGenerateCommand(context.Background(), generateInput)
		if exitCode != 0 {
			os.Exit(exitCode)
		}
		return nil
	})

	// =========================================================================
	// Validate subcommand
	// =========================================================================
	validateInput := SCPValidateCommandInput{}
	validateCmd := scpCmd.Command("validate", "Verify deployed SCP matches expected console-deny enforcement")

	validateCmd.Flag("region", "AWS region for API operations").
		StringVar(&validateInput.Region)

	validateCmd.Flag("aws-profile", "AWS profile for credentials").
		StringVar(&validateInput.AWSProfile)

	validateCmd.Flag("json", "Output in JSON format").
		BoolVar(&validateInput.JSONOutput)

	validateCmd.Flag("yes", "Skip 5-second safety warning").
		Short('y').
		BoolVar(&validateInput.SkipWarning)

	validateCmd.Action(func(c *kingpin.ParseContext) error {
		exitCode := SCPValidateCommand(context.Background(), validateInput)
		if exitCode != 0 {
			os.Exit(exitCode)
		}
		return nil
	})

	// =========================================================================
	// Status subcommand
	// =========================================================================
	statusInput := SCPStatusCommandInput{}
	statusCmd := scpCmd.Command("status", "Show current SCP deployment state and enforcement status")

	statusCmd.Flag("region", "AWS region for API operations").
		StringVar(&statusInput.Region)

	statusCmd.Flag("aws-profile", "AWS profile for credentials").
		StringVar(&statusInput.AWSProfile)

	statusCmd.Flag("json", "Output in JSON format").
		BoolVar(&statusInput.JSONOutput)

	statusCmd.Action(func(c *kingpin.ParseContext) error {
		exitCode := SCPStatusCommand(context.Background(), statusInput)
		if exitCode != 0 {
			os.Exit(exitCode)
		}
		return nil
	})

	// =========================================================================
	// Hidden deploy command (deprecated)
	// =========================================================================
	deployCmd := scpCmd.Command("deploy", "DEPRECATED: Use 'scp template' instead").Hidden()
	deployCmd.Action(func(c *kingpin.ParseContext) error {
		fmt.Fprintln(os.Stderr, "Error: The 'sentinel scp deploy' command has been removed for security reasons (SCP-T-01).")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "SCPs can lock out entire AWS Organizations including management accounts.")
		fmt.Fprintln(os.Stderr, "Use 'sentinel scp template' to generate the SCP policy, then deploy through")
		fmt.Fprintln(os.Stderr, "your organization's change management process.")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Example: sentinel scp template --format terraform > sentinel-scp.tf")
		os.Exit(1)
		return nil
	})
}

// SCPTemplateCommand executes the scp template command logic.
// It outputs the Sentinel SCP policy in the requested format.
// Returns exit code: 0=success, 1=failure.
func SCPTemplateCommand(ctx context.Context, input SCPTemplateCommandInput) int {
	// Set up I/O
	stdout := input.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := input.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	// Generate output based on format
	var output string
	var err error

	switch input.Format {
	case "json":
		output = deploy.GetSCPPolicyJSON()
	case "yaml":
		output, err = deploy.GetSCPPolicyYAML()
		if err != nil {
			fmt.Fprintf(stderr, "Error generating YAML output: %v\n", err)
			return 1
		}
	case "terraform":
		output = deploy.GetSCPTerraform()
	case "cloudformation":
		output = deploy.GetSCPCloudFormation()
	default:
		fmt.Fprintf(stderr, "Error: unknown format %q\n", input.Format)
		return 1
	}

	// Write output
	if input.OutputFile != "" {
		// Write to file
		err := os.WriteFile(input.OutputFile, []byte(output), 0644)
		if err != nil {
			fmt.Fprintf(stderr, "Error writing to file %s: %v\n", input.OutputFile, err)
			return 1
		}
		fmt.Fprintf(stdout, "SCP template written to %s\n", input.OutputFile)
	} else {
		// Write to stdout
		fmt.Fprint(stdout, output)
	}

	return 0
}
