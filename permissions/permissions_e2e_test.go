package permissions

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/iam"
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

	// Validate credentials by attempting a lightweight DynamoDB operation
	ddbClient := dynamodb.NewFromConfig(cfg)
	_, err = ddbClient.ListTables(ctx, &dynamodb.ListTablesInput{
		Limit: aws.Int32(1),
	})
	if err != nil {
		t.Skipf("AWS credentials invalid or insufficient permissions: %v", err)
	}

	return cfg
}

// skipIfNoSimulatePermission checks if the current credentials have permission
// to call iam:SimulatePrincipalPolicy. Skips the test if the permission is denied.
func skipIfNoSimulatePermission(t *testing.T, cfg aws.Config) {
	t.Helper()

	ctx := context.Background()
	iamClient := iam.NewFromConfig(cfg)

	// Try a benign SimulatePrincipalPolicy call to check if we have the permission
	// Use a simple test action that won't affect anything
	_, err := iamClient.SimulatePrincipalPolicy(ctx, &iam.SimulatePrincipalPolicyInput{
		PolicySourceArn: aws.String("arn:aws:iam::123456789012:role/test"),
		ActionNames:     []string{"s3:GetObject"},
		ResourceArns:    []string{"arn:aws:s3:::test-bucket/*"},
	})

	// If we get an access denied error, skip the test
	if err != nil && isAccessDeniedError(err) {
		t.Skipf("No permission to call iam:SimulatePrincipalPolicy: %v", err)
	}
}

// TestE2E_Detection_RealAWS tests the Detector against real AWS resources.
func TestE2E_Detection_RealAWS(t *testing.T) {
	cfg := skipIfNoAWS(t)

	detector := NewDetector(cfg)
	result, err := detector.Detect(context.Background())

	if err != nil {
		t.Fatalf("Detect returned fatal error: %v", err)
	}

	// Verify always-detected features are present
	alwaysDetected := []Feature{
		FeatureCredentialIssue,
		FeatureAuditVerify,
		FeatureEnforceAnalyze,
	}

	for _, expected := range alwaysDetected {
		found := false
		for _, f := range result.Features {
			if f == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("always-detected feature %s not found in result", expected)
		}
	}

	// Verify each detected feature has a non-empty detail
	for _, f := range result.Features {
		if result.FeatureDetails[f] == "" {
			t.Errorf("feature %s has empty detail", f)
		}
	}

	// Verify Features and FeatureDetails are consistent
	for feature, detail := range result.FeatureDetails {
		if detail == "" {
			t.Errorf("FeatureDetails has empty detail for feature %s", feature)
		}

		// Check that the feature exists in Features slice
		found := false
		for _, f := range result.Features {
			if f == feature {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("feature %s in FeatureDetails but not in Features slice", feature)
		}
	}

	// Verify every feature has a detail
	for _, feature := range result.Features {
		if _, ok := result.FeatureDetails[feature]; !ok {
			t.Errorf("feature %s in Features slice but not in FeatureDetails map", feature)
		}
	}
}

// TestE2E_Detection_AlwaysDetected_Details verifies the always-detected features
// have the correct detail messages.
func TestE2E_Detection_AlwaysDetected_Details(t *testing.T) {
	cfg := skipIfNoAWS(t)

	detector := NewDetector(cfg)
	result, err := detector.Detect(context.Background())

	if err != nil {
		t.Fatalf("Detect returned fatal error: %v", err)
	}

	// Check expected detail messages
	expectedDetails := map[Feature]string{
		FeatureCredentialIssue: "base feature (always required)",
		FeatureAuditVerify:     "CloudTrail available in all AWS accounts",
		FeatureEnforceAnalyze:  "IAM available in all AWS accounts",
	}

	for feature, expectedDetail := range expectedDetails {
		actualDetail, ok := result.FeatureDetails[feature]
		if !ok {
			t.Errorf("feature %s not found in FeatureDetails", feature)
			continue
		}
		if actualDetail != expectedDetail {
			t.Errorf("feature %s: expected detail %q, got %q", feature, expectedDetail, actualDetail)
		}
	}
}

// TestE2E_Detection_ErrorsAreNonFatal verifies that detection errors are
// captured in result.Errors rather than returned as fatal errors.
func TestE2E_Detection_ErrorsAreNonFatal(t *testing.T) {
	cfg := skipIfNoAWS(t)

	detector := NewDetector(cfg)
	result, err := detector.Detect(context.Background())

	// Detect should never return a fatal error
	if err != nil {
		t.Fatalf("Detect returned fatal error (should be non-fatal): %v", err)
	}

	// Always-detected features should be present regardless of any errors
	alwaysDetected := []Feature{
		FeatureCredentialIssue,
		FeatureAuditVerify,
		FeatureEnforceAnalyze,
	}

	for _, expected := range alwaysDetected {
		found := false
		for _, f := range result.Features {
			if f == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("always-detected feature %s not found despite detection errors", expected)
		}
	}

	// If there are errors, verify they're properly structured
	for _, detErr := range result.Errors {
		if detErr.Feature == "" {
			t.Errorf("detection error has empty Feature")
		}
		if detErr.Message == "" {
			t.Errorf("detection error for feature %s has empty Message", detErr.Feature)
		}
	}
}

// TestE2E_Checker_RealSimulatePrincipalPolicy tests the Checker against real IAM API.
func TestE2E_Checker_RealSimulatePrincipalPolicy(t *testing.T) {
	cfg := skipIfNoAWS(t)
	skipIfNoSimulatePermission(t, cfg)

	checker := NewChecker(cfg)
	summary, err := checker.Check(context.Background(), []Feature{FeatureCredentialIssue})

	if err != nil {
		t.Fatalf("Check returned fatal error: %v", err)
	}

	// Should have at least one result
	if len(summary.Results) == 0 {
		t.Fatal("Check returned no results")
	}

	// All results should be for FeatureCredentialIssue
	for _, result := range summary.Results {
		if result.Feature != FeatureCredentialIssue {
			t.Errorf("expected feature %s, got %s", FeatureCredentialIssue, result.Feature)
		}

		// All results should have non-empty Action and Resource
		if result.Action == "" {
			t.Errorf("result has empty Action")
		}
		if result.Resource == "" {
			t.Errorf("result has empty Resource")
		}

		// No result should have StatusNotChecked after API call
		if result.Status == StatusNotChecked {
			t.Errorf("result has StatusNotChecked after Check call")
		}
	}

	// Summary counts should be consistent
	totalCount := summary.PassCount + summary.FailCount + summary.ErrorCount
	if totalCount != len(summary.Results) {
		t.Errorf("summary counts inconsistent: PassCount=%d + FailCount=%d + ErrorCount=%d != len(Results)=%d",
			summary.PassCount, summary.FailCount, summary.ErrorCount, len(summary.Results))
	}
}

// TestE2E_Checker_MultipleFeatures tests checking multiple features at once.
func TestE2E_Checker_MultipleFeatures(t *testing.T) {
	cfg := skipIfNoAWS(t)
	skipIfNoSimulatePermission(t, cfg)

	checker := NewChecker(cfg)
	features := []Feature{
		FeaturePolicyLoad,
		FeatureCredentialIssue,
		FeatureAuditVerify,
	}
	summary, err := checker.Check(context.Background(), features)

	if err != nil {
		t.Fatalf("Check returned fatal error: %v", err)
	}

	// Should have results
	if len(summary.Results) == 0 {
		t.Fatal("Check returned no results")
	}

	// Count how many different features appear in results
	featuresSeen := make(map[Feature]bool)
	for _, result := range summary.Results {
		featuresSeen[result.Feature] = true
	}

	// Should have results from at least 2 different features
	if len(featuresSeen) < 2 {
		t.Errorf("expected results from at least 2 features, got %d", len(featuresSeen))
	}

	// Summary counts should be consistent
	totalCount := summary.PassCount + summary.FailCount + summary.ErrorCount
	if totalCount != len(summary.Results) {
		t.Errorf("summary counts inconsistent: PassCount=%d + FailCount=%d + ErrorCount=%d != len(Results)=%d",
			summary.PassCount, summary.FailCount, summary.ErrorCount, len(summary.Results))
	}
}

// TestE2E_Checker_ARNConversion_Integration verifies the ARN conversion logic
// works in real-world scenarios with GetCallerIdentity.
func TestE2E_Checker_ARNConversion_Integration(t *testing.T) {
	cfg := skipIfNoAWS(t)
	skipIfNoSimulatePermission(t, cfg)

	checker := NewChecker(cfg)
	_, err := checker.Check(context.Background(), []Feature{FeatureCredentialIssue})

	// If Check completes without error, the ARN conversion worked correctly.
	// We can't assert which ARN format was used without exposing internals,
	// but a successful Check() proves the conversion worked for the current
	// credential type (IAM user, assumed role, or SSO).
	if err != nil {
		// Check if error is related to ARN conversion
		if strings.Contains(err.Error(), "invalid principal ARN") ||
			strings.Contains(err.Error(), "principal") {
			t.Fatalf("Check failed with ARN-related error (conversion may have failed): %v", err)
		}
		// Other errors might be permission-related, which is acceptable for this test
	}
}

// TestRegistry_AllFeaturesHavePermissions verifies every feature has permissions
// registered (except FeatureNotifyWebhook which has no AWS permissions).
func TestRegistry_AllFeaturesHavePermissions(t *testing.T) {
	for _, feature := range AllFeatures() {
		fp, ok := GetFeaturePermissions(feature)
		if !ok {
			t.Errorf("feature %s not found in registry", feature)
			continue
		}

		// FeatureNotifyWebhook has no AWS permissions (uses HTTP)
		if feature == FeatureNotifyWebhook {
			if len(fp.Permissions) != 0 {
				t.Errorf("feature %s should have no permissions, got %d", feature, len(fp.Permissions))
			}
			continue
		}

		// All other features should have at least one permission
		if len(fp.Permissions) == 0 {
			t.Errorf("feature %s has no permissions", feature)
			continue
		}

		// Verify each permission has non-empty Actions and Resource
		for i, perm := range fp.Permissions {
			if len(perm.Actions) == 0 {
				t.Errorf("feature %s permission %d has no actions", feature, i)
			}
			if perm.Resource == "" {
				t.Errorf("feature %s permission %d has empty resource", feature, i)
			}
			for j, action := range perm.Actions {
				if action == "" {
					t.Errorf("feature %s permission %d action %d is empty", feature, i, j)
				}
			}
		}
	}
}

// TestRegistry_AllSubsystemsHaveFeatures verifies every subsystem has at least
// one feature, and all features are in AllFeatures().
func TestRegistry_AllSubsystemsHaveFeatures(t *testing.T) {
	allFeatures := AllFeatures()
	allFeaturesMap := make(map[Feature]bool)
	for _, f := range allFeatures {
		allFeaturesMap[f] = true
	}

	for _, subsystem := range AllSubsystems() {
		features := subsystem.Features()

		// Each subsystem should have at least one feature
		if len(features) == 0 {
			t.Errorf("subsystem %s has no features", subsystem)
			continue
		}

		// Each feature should be in AllFeatures()
		for _, feature := range features {
			if !allFeaturesMap[feature] {
				t.Errorf("subsystem %s has feature %s which is not in AllFeatures()", subsystem, feature)
			}
		}
	}
}

// TestRegistry_UniqueActionsAreUnique verifies UniqueActions returns no duplicates
// and at least 10 unique actions across all features.
func TestRegistry_UniqueActionsAreUnique(t *testing.T) {
	allPerms := GetAllPermissions()
	uniqueActions := UniqueActions(allPerms)

	// Verify no duplicates
	seen := make(map[string]bool)
	for _, action := range uniqueActions {
		if seen[action] {
			t.Errorf("duplicate action in UniqueActions: %s", action)
		}
		seen[action] = true
	}

	// Verify at least 10 unique actions across all features
	if len(uniqueActions) < 10 {
		t.Errorf("expected at least 10 unique actions, got %d", len(uniqueActions))
	}
}

// TestFormat_AllFormats_NonEmpty verifies all format functions produce non-empty
// output with expected markers.
func TestFormat_AllFormats_NonEmpty(t *testing.T) {
	allPerms := GetAllPermissions()

	// Test FormatHuman
	human := FormatHuman(allPerms)
	if human == "" {
		t.Error("FormatHuman returned empty string")
	}
	if !strings.Contains(human, "Sentinel IAM Permissions") {
		t.Error("FormatHuman output missing 'Sentinel IAM Permissions' header")
	}
	if !strings.Contains(human, "[core]") {
		t.Error("FormatHuman output missing '[core]' subsystem marker")
	}

	// Test FormatJSON
	jsonStr, err := FormatJSON(allPerms)
	if err != nil {
		t.Fatalf("FormatJSON returned error: %v", err)
	}
	if jsonStr == "" {
		t.Error("FormatJSON returned empty string")
	}
	if !strings.Contains(jsonStr, `"Version": "2012-10-17"`) {
		t.Error("FormatJSON output missing Version field")
	}
	if !strings.Contains(jsonStr, `"Statement"`) {
		t.Error("FormatJSON output missing Statement field")
	}

	// Test FormatTerraform
	terraform := FormatTerraform(allPerms)
	if terraform == "" {
		t.Error("FormatTerraform returned empty string")
	}
	if !strings.Contains(terraform, `data "aws_iam_policy_document" "sentinel"`) {
		t.Error("FormatTerraform output missing data source declaration")
	}
	if !strings.Contains(terraform, "statement {") {
		t.Error("FormatTerraform output missing statement block")
	}

	// Test FormatCloudFormation
	cf := FormatCloudFormation(allPerms)
	if cf == "" {
		t.Error("FormatCloudFormation returned empty string")
	}
	if !strings.Contains(cf, "Type: AWS::IAM::ManagedPolicy") {
		t.Error("FormatCloudFormation output missing Type declaration")
	}
	if !strings.Contains(cf, "PolicyDocument:") {
		t.Error("FormatCloudFormation output missing PolicyDocument field")
	}
}

// TestFormat_JSON_ValidParsing verifies FormatJSON produces valid, parseable JSON.
func TestFormat_JSON_ValidParsing(t *testing.T) {
	allPerms := GetAllPermissions()
	jsonStr, err := FormatJSON(allPerms)
	if err != nil {
		t.Fatalf("FormatJSON returned error: %v", err)
	}

	// Parse the JSON
	var doc IAMPolicyDocument
	if err := json.Unmarshal([]byte(jsonStr), &doc); err != nil {
		t.Fatalf("FormatJSON produced invalid JSON: %v", err)
	}

	// Verify structure
	if doc.Version != "2012-10-17" {
		t.Errorf("expected Version 2012-10-17, got %s", doc.Version)
	}

	// Verify each statement has required fields
	for i, stmt := range doc.Statement {
		if stmt.Sid == "" {
			t.Errorf("statement %d has empty Sid", i)
		}
		if stmt.Effect != "Allow" {
			t.Errorf("statement %d has Effect %s, expected Allow", i, stmt.Effect)
		}
		if len(stmt.Action) == 0 {
			t.Errorf("statement %d has no Actions", i)
		}
		if len(stmt.Resource) == 0 {
			t.Errorf("statement %d has no Resources", i)
		}
	}
}

// TestFormat_RequiredOnly_ExcludesOptional verifies GetRequiredPermissions
// excludes optional features and FormatHuman doesn't show them.
func TestFormat_RequiredOnly_ExcludesOptional(t *testing.T) {
	requiredPerms := GetRequiredPermissions()

	// Verify none have Optional==true
	for _, fp := range requiredPerms {
		if fp.Optional {
			t.Errorf("feature %s is in RequiredPermissions but has Optional=true", fp.Feature)
		}
	}

	// Format as Human and verify optional features are not present
	human := FormatHuman(requiredPerms)

	// notify_sns and notify_webhook are optional, should not appear
	if strings.Contains(human, "notify_sns") {
		t.Error("FormatHuman of required permissions contains optional feature notify_sns")
	}
	if strings.Contains(human, "notify_webhook") {
		t.Error("FormatHuman of required permissions contains optional feature notify_webhook")
	}
}

// TestFormat_SubsystemFilter_Isolation verifies GetSubsystemPermissions returns
// only features from that subsystem.
func TestFormat_SubsystemFilter_Isolation(t *testing.T) {
	// Map features to their subsystems for validation
	featureSubsystem := make(map[Feature]Subsystem)
	for _, fp := range GetAllPermissions() {
		featureSubsystem[fp.Feature] = fp.Subsystem
	}

	for _, subsystem := range AllSubsystems() {
		perms := GetSubsystemPermissions(subsystem)
		if len(perms) == 0 {
			// Already tested in TestRegistry_AllSubsystemsHaveFeatures
			continue
		}

		human := FormatHuman(perms)

		// Check that only features from this subsystem appear
		for feature, featSubsystem := range featureSubsystem {
			if featSubsystem == subsystem {
				// This feature should appear (or at least its subsystem)
				continue
			}

			// Feature from different subsystem should not appear
			// (check the feature name string representation)
			if strings.Contains(human, string(feature)) {
				t.Errorf("subsystem %s output contains feature %s from subsystem %s",
					subsystem, feature, featSubsystem)
			}
		}
	}
}

// TestFormat_EmptyPermissions_HandledGracefully verifies all format functions
// handle empty permission lists gracefully.
func TestFormat_EmptyPermissions_HandledGracefully(t *testing.T) {
	emptyPerms := []FeaturePermissions{}

	// Test FormatHuman
	human := FormatHuman(emptyPerms)
	if !strings.Contains(human, "No permissions to display.") {
		t.Errorf("FormatHuman with empty permissions should show 'No permissions to display.', got: %s", human)
	}

	// Test FormatJSON
	jsonStr, err := FormatJSON(emptyPerms)
	if err != nil {
		t.Fatalf("FormatJSON with empty permissions returned error: %v", err)
	}
	var doc IAMPolicyDocument
	if err := json.Unmarshal([]byte(jsonStr), &doc); err != nil {
		t.Fatalf("FormatJSON with empty permissions produced invalid JSON: %v", err)
	}
	if len(doc.Statement) != 0 {
		t.Errorf("FormatJSON with empty permissions should have empty Statement array, got %d statements", len(doc.Statement))
	}

	// Test FormatTerraform
	terraform := FormatTerraform(emptyPerms)
	if !strings.Contains(terraform, `data "aws_iam_policy_document" "sentinel"`) {
		t.Error("FormatTerraform with empty permissions missing data source declaration")
	}
	// Should have empty data block
	if strings.Contains(terraform, "statement {") {
		t.Error("FormatTerraform with empty permissions should not have statement blocks")
	}

	// Test FormatCloudFormation
	cf := FormatCloudFormation(emptyPerms)
	if !strings.Contains(cf, "Type: AWS::IAM::ManagedPolicy") {
		t.Error("FormatCloudFormation with empty permissions missing Type declaration")
	}
	// Should have empty Statement array: []
	if !strings.Contains(cf, "[]") {
		t.Error("FormatCloudFormation with empty permissions should show empty Statement array []")
	}
}
