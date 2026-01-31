package cli

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"os"
	"time"

	"github.com/alecthomas/kingpin/v2"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/byteness/aws-vault/v7/device"
)

// SentinelExecCommandInput contains the input for the sentinel exec command.
// Note: Classic mode and CLI server mode have been removed in v1.22.
// Only --remote-server (Lambda TVM) mode is supported.
type SentinelExecCommandInput struct {
	ProfileName  string   // AWS profile to request from TVM
	Command      string   // Command to execute
	Args         []string // Command arguments
	Region       string   // AWS region (passed to subprocess environment)
	RemoteServer string   // Remote TVM URL for credential vending (required)
}

// ConfigureSentinelExecCommand sets up the sentinel exec command with kingpin.
// Note: Classic mode and CLI server mode have been removed in v1.22.
// Only --remote-server (Lambda TVM) mode is supported.
func ConfigureSentinelExecCommand(app *kingpin.Application, s *Sentinel) {
	input := SentinelExecCommandInput{}

	cmd := app.Command("exec", "Execute a command with TVM-vended AWS credentials. Uses Lambda Token Vending Machine (TVM) for server-side credential vending.")

	cmd.Flag("profile", "Name of the AWS profile to request from TVM").
		Required().
		StringVar(&input.ProfileName)

	cmd.Flag("remote-server", "TVM Lambda Function URL (e.g., https://xxx.lambda-url.region.on.aws). Deploy with: sentinel tvm deploy").
		Required().
		StringVar(&input.RemoteServer)

	cmd.Flag("region", "The AWS region (passed to subprocess environment)").
		StringVar(&input.Region)

	cmd.Arg("cmd", "Command to execute, defaults to $SHELL").
		StringVar(&input.Command)

	cmd.Arg("args", "Command arguments").
		StringsVar(&input.Args)

	cmd.Action(func(c *kingpin.ParseContext) error {
		exitcode, err := SentinelExecCommand(context.Background(), input, s)
		app.FatalIfError(err, "exec")
		if exitcode != 0 {
			os.Exit(exitcode)
		}
		return nil
	})
}

// SentinelExecCommand executes the sentinel exec command logic.
// It evaluates policy before spawning a subprocess with credentials.
// Returns exit code and error.
func SentinelExecCommand(ctx context.Context, input SentinelExecCommandInput, s *Sentinel) (int, error) {
	// 0. Check if already in a sentinel subshell
	if os.Getenv("AWS_SENTINEL") != "" {
		return 0, fmt.Errorf("running in an existing sentinel subshell; 'exit' from the subshell or unset AWS_SENTINEL to force")
	}

	// 0.5. Require --remote-server - TVM is the only supported mode
	if input.RemoteServer == "" {
		tvmErr := fmt.Errorf(`sentinel exec requires --remote-server <url>

Classic mode has been removed in v1.22. Sentinel now requires server-side
credential vending through Lambda TVM for verified security.

To set up TVM:
1. Deploy the Lambda TVM: sentinel tvm deploy --region us-east-1
2. Configure your profile: sentinel config set tvm-url <url>
3. Run: sentinel exec --remote-server <url> --profile %s -- <command>

See: https://github.com/avishayil/sentinel/blob/main/docs/TVM_SETUP.md`, input.ProfileName)
		fmt.Fprintf(os.Stderr, "Error: %v\n", tvmErr)
		return 1, tvmErr
	}

	// Handle remote TVM mode - the only supported credential vending path
	{
		// Remote TVM mode - credentials come from external TVM
		// TVM handles policy evaluation, so skip local profile validation
		// The profile parameter specifies which profile to request from TVM

		// Resolve signing region for SigV4 (TVM API Gateway region)
		// Priority: SENTINEL_TVM_REGION > input.Region > AWS_REGION > AWS_DEFAULT_REGION > us-east-1
		signingRegion := resolveTVMSigningRegion(input.Region)

		// Load AWS config for signing TVM requests
		cfg, err := config.LoadDefaultConfig(ctx,
			config.WithRegion(signingRegion),
		)
		if err != nil {
			return 0, fmt.Errorf("failed to load AWS config for TVM signing: %w", err)
		}

		// Collect device ID for MDM-based posture verification
		// TVM will use this to query MDM for actual device posture
		deviceID, deviceErr := device.GetDeviceID()
		if deviceErr != nil {
			log.Printf("Warning: failed to collect device ID: %v (continuing without device posture)", deviceErr)
		}

		// Build TVM URL with profile parameter
		tvmURL := buildTVMURL(input.RemoteServer, input.ProfileName)

		// Create credential client
		client := NewRemoteCredentialClient(tvmURL, "")
		client.DeviceID = deviceID
		client.AWSConfig = &cfg

		// Fetch credentials from TVM
		creds, err := client.GetCredentials(ctx)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch credentials from TVM: %w", err)
		}

		log.Printf("Successfully fetched credentials from TVM for profile %s (expires: %s)",
			input.ProfileName, creds.Expiration.Format(time.RFC3339))

		// Default to shell if no command specified
		command := input.Command
		if command == "" {
			command = getDefaultShell()
		}

		// Prepare subprocess environment
		cmdEnv := createEnv(input.ProfileName, input.Region, "")

		// Set AWS credentials directly as environment variables
		cmdEnv.Set("AWS_ACCESS_KEY_ID", creds.AccessKeyID)
		cmdEnv.Set("AWS_SECRET_ACCESS_KEY", creds.SecretAccessKey)
		cmdEnv.Set("AWS_SESSION_TOKEN", creds.SessionToken)
		if input.Region != "" {
			cmdEnv.Set("AWS_REGION", input.Region)
		}

		return runSubProcess(command, input.Args, cmdEnv)
	}
}

// buildTVMURL constructs the TVM URL with profile parameter.
// Device ID is set separately via RemoteCredentialClient.DeviceID.
func buildTVMURL(baseURL, profile string) string {
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		// Return baseURL if parsing fails - will error later
		return baseURL
	}

	queryParams := parsedURL.Query()
	queryParams.Set("profile", profile)
	// Note: deviceID is handled by RemoteCredentialClient.DeviceID field
	// to avoid duplication
	parsedURL.RawQuery = queryParams.Encode()

	return parsedURL.String()
}

// resolveTVMSigningRegion resolves the signing region for TVM SigV4 requests.
// Priority: SENTINEL_TVM_REGION > inputRegion > AWS_REGION > AWS_DEFAULT_REGION > us-east-1
func resolveTVMSigningRegion(inputRegion string) string {
	signingRegion := os.Getenv("SENTINEL_TVM_REGION")
	if signingRegion == "" && inputRegion != "" {
		signingRegion = inputRegion
	}
	if signingRegion == "" {
		signingRegion = os.Getenv("AWS_REGION")
	}
	if signingRegion == "" {
		signingRegion = os.Getenv("AWS_DEFAULT_REGION")
	}
	if signingRegion == "" {
		signingRegion = "us-east-1" // Default TVM region
	}
	return signingRegion
}
