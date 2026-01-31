package infrastructure_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/byteness/aws-vault/v7/infrastructure"
)

// skipIfNoAWS skips the test if AWS credentials are not available or invalid.
// This allows tests to pass gracefully in CI/CD environments without AWS access.
// It validates credentials by attempting to list DynamoDB tables.
func skipIfNoAWS(t *testing.T) {
	t.Helper()

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Skipf("AWS credentials not available, skipping DynamoDB integration test: %v", err)
	}

	// Validate credentials work by attempting a simple AWS API call
	client := dynamodb.NewFromConfig(cfg)
	_, err = client.ListTables(ctx, &dynamodb.ListTablesInput{
		Limit: aws.Int32(1),
	})
	if err != nil {
		t.Skipf("AWS credentials invalid or insufficient permissions, skipping DynamoDB integration test: %v", err)
	}
}

// createTestTable creates a DynamoDB table for testing with a unique name.
// The table name follows the pattern: sentinel-test-{timestamp}-{random}.
// The table is created using the provided schema function (e.g., infrastructure.ApprovalTableSchema).
// A cleanup handler is registered via t.Cleanup() to delete the table after the test completes.
// Returns the table name and AWS config.
func createTestTable(t *testing.T, ctx context.Context, schemaFn func(string) infrastructure.TableSchema) (string, aws.Config) {
	t.Helper()

	// Generate unique table name with timestamp and random suffix
	randomBytes := make([]byte, 4)
	if _, err := rand.Read(randomBytes); err != nil {
		t.Fatalf("failed to generate random bytes: %v", err)
	}
	tableName := fmt.Sprintf("sentinel-test-%d-%s",
		time.Now().Unix(),
		hex.EncodeToString(randomBytes))

	// Load AWS config
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatalf("unable to load SDK config: %v", err)
	}

	// Get production schema
	schema := schemaFn(tableName)

	// Use provisioner to create table (provisioner handles waiting for ACTIVE)
	provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)
	result, err := provisioner.Create(ctx, schema)
	if err != nil {
		t.Fatalf("failed to create table: %v", err)
	}
	if result.Status != infrastructure.StatusCreated && result.Status != infrastructure.StatusExists {
		t.Fatalf("table creation failed: %v", result.Error)
	}

	// Register cleanup handler
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		client := dynamodb.NewFromConfig(cfg)
		_, _ = client.DeleteTable(cleanupCtx, &dynamodb.DeleteTableInput{
			TableName: aws.String(tableName),
		})
	})

	return tableName, cfg
}

// validateTableSchema validates that the actual table matches the expected schema.
// It verifies partition key, sort key (if any), GSIs, and billing mode.
func validateTableSchema(t *testing.T, client *dynamodb.Client, tableName string, expectedSchema infrastructure.TableSchema) {
	t.Helper()

	ctx := context.Background()
	output, err := client.DescribeTable(ctx, &dynamodb.DescribeTableInput{
		TableName: aws.String(tableName),
	})
	if err != nil {
		t.Fatalf("failed to describe table: %v", err)
	}

	table := output.Table
	if table == nil {
		t.Fatal("DescribeTable returned nil table")
	}

	// Validate partition key
	if len(table.KeySchema) == 0 {
		t.Fatal("table has no key schema")
	}
	partitionKey := table.KeySchema[0]
	if aws.ToString(partitionKey.AttributeName) != expectedSchema.PartitionKey.Name {
		t.Errorf("partition key name: expected %s, got %s",
			expectedSchema.PartitionKey.Name, aws.ToString(partitionKey.AttributeName))
	}
	if partitionKey.KeyType != types.KeyTypeHash {
		t.Errorf("partition key type: expected HASH, got %v", partitionKey.KeyType)
	}

	// Find partition key attribute type
	var partitionKeyType types.ScalarAttributeType
	for _, attr := range table.AttributeDefinitions {
		if aws.ToString(attr.AttributeName) == expectedSchema.PartitionKey.Name {
			partitionKeyType = attr.AttributeType
			break
		}
	}
	if partitionKeyType != types.ScalarAttributeType(expectedSchema.PartitionKey.Type) {
		t.Errorf("partition key attribute type: expected %s, got %s",
			expectedSchema.PartitionKey.Type, partitionKeyType)
	}

	// Validate sort key (if any)
	if expectedSchema.SortKey != nil {
		if len(table.KeySchema) < 2 {
			t.Fatal("expected sort key but table has only partition key")
		}
		sortKey := table.KeySchema[1]
		if aws.ToString(sortKey.AttributeName) != expectedSchema.SortKey.Name {
			t.Errorf("sort key name: expected %s, got %s",
				expectedSchema.SortKey.Name, aws.ToString(sortKey.AttributeName))
		}
		if sortKey.KeyType != types.KeyTypeRange {
			t.Errorf("sort key type: expected RANGE, got %v", sortKey.KeyType)
		}
	}

	// Validate GSI count
	actualGSICount := len(table.GlobalSecondaryIndexes)
	expectedGSICount := len(expectedSchema.GlobalSecondaryIndexes)
	if actualGSICount != expectedGSICount {
		t.Errorf("GSI count: expected %d, got %d", expectedGSICount, actualGSICount)
	}

	// Validate each expected GSI exists
	actualGSIs := make(map[string]types.GlobalSecondaryIndexDescription)
	for _, gsi := range table.GlobalSecondaryIndexes {
		actualGSIs[aws.ToString(gsi.IndexName)] = gsi
	}

	for _, expectedGSI := range expectedSchema.GlobalSecondaryIndexes {
		actualGSI, exists := actualGSIs[expectedGSI.IndexName]
		if !exists {
			t.Errorf("GSI %s not found in actual table", expectedGSI.IndexName)
			continue
		}

		// Validate GSI partition key
		if len(actualGSI.KeySchema) == 0 {
			t.Errorf("GSI %s has no key schema", expectedGSI.IndexName)
			continue
		}
		if aws.ToString(actualGSI.KeySchema[0].AttributeName) != expectedGSI.PartitionKey.Name {
			t.Errorf("GSI %s partition key: expected %s, got %s",
				expectedGSI.IndexName, expectedGSI.PartitionKey.Name,
				aws.ToString(actualGSI.KeySchema[0].AttributeName))
		}

		// Validate GSI sort key (if any)
		if expectedGSI.SortKey != nil {
			if len(actualGSI.KeySchema) < 2 {
				t.Errorf("GSI %s: expected sort key but has only partition key", expectedGSI.IndexName)
				continue
			}
			if aws.ToString(actualGSI.KeySchema[1].AttributeName) != expectedGSI.SortKey.Name {
				t.Errorf("GSI %s sort key: expected %s, got %s",
					expectedGSI.IndexName, expectedGSI.SortKey.Name,
					aws.ToString(actualGSI.KeySchema[1].AttributeName))
			}
		}
	}

	// Validate billing mode
	if table.BillingModeSummary != nil {
		actualBillingMode := table.BillingModeSummary.BillingMode
		expectedBillingMode := types.BillingMode(expectedSchema.BillingMode)
		if actualBillingMode != expectedBillingMode {
			t.Errorf("billing mode: expected %s, got %s", expectedBillingMode, actualBillingMode)
		}
	}
}

// validateTTLEnabled validates that TTL is enabled on the expected attribute.
func validateTTLEnabled(t *testing.T, client *dynamodb.Client, tableName string, expectedAttribute string) {
	t.Helper()

	ctx := context.Background()
	output, err := client.DescribeTimeToLive(ctx, &dynamodb.DescribeTimeToLiveInput{
		TableName: aws.String(tableName),
	})
	if err != nil {
		t.Fatalf("failed to describe TTL: %v", err)
	}

	if output.TimeToLiveDescription == nil {
		t.Fatal("DescribeTimeToLive returned nil description")
	}

	ttl := output.TimeToLiveDescription
	if ttl.TimeToLiveStatus != types.TimeToLiveStatusEnabled && ttl.TimeToLiveStatus != types.TimeToLiveStatusEnabling {
		t.Errorf("TTL status: expected ENABLED or ENABLING, got %v", ttl.TimeToLiveStatus)
	}

	if aws.ToString(ttl.AttributeName) != expectedAttribute {
		t.Errorf("TTL attribute: expected %s, got %s", expectedAttribute, aws.ToString(ttl.AttributeName))
	}
}

// cleanupOldTestTables deletes DynamoDB tables matching the sentinel-test-* pattern
// that are older than the specified duration. This is best-effort cleanup to prevent
// orphaned tables from accumulating costs.
// Errors are logged but don't fail (cleanup should not break tests).
func cleanupOldTestTables(ctx context.Context, cfg aws.Config, olderThan time.Duration) {
	client := dynamodb.NewFromConfig(cfg)

	// List all tables
	result, err := client.ListTables(ctx, &dynamodb.ListTablesInput{})
	if err != nil {
		// Best effort - log but don't fail
		fmt.Fprintf(os.Stderr, "cleanupOldTestTables: failed to list tables: %v\n", err)
		return
	}

	cutoff := time.Now().Add(-olderThan)
	deleted := 0

	for _, tableName := range result.TableNames {
		// Match test table pattern: sentinel-test-{timestamp}-{random}
		if !strings.HasPrefix(tableName, "sentinel-test-") {
			continue
		}

		// Extract timestamp from name
		parts := strings.Split(tableName, "-")
		if len(parts) < 3 {
			continue
		}

		timestamp, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil {
			continue
		}

		tableTime := time.Unix(timestamp, 0)
		if tableTime.Before(cutoff) {
			// Delete old table
			_, err := client.DeleteTable(ctx, &dynamodb.DeleteTableInput{
				TableName: aws.String(tableName),
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "cleanupOldTestTables: failed to delete %s: %v\n", tableName, err)
			} else {
				deleted++
			}
		}
	}

	if deleted > 0 {
		fmt.Fprintf(os.Stderr, "cleanupOldTestTables: deleted %d orphaned test tables\n", deleted)
	}
}

// TestMain runs cleanup before the test suite starts.
// This removes orphaned test tables older than 24 hours.
func TestMain(m *testing.M) {
	ctx := context.Background()

	// Best-effort cleanup - don't fail if no AWS credentials
	cfg, err := config.LoadDefaultConfig(ctx)
	if err == nil {
		// Cleanup tables older than 24 hours
		cleanupOldTestTables(ctx, cfg, 24*time.Hour)
	}

	// Run tests
	os.Exit(m.Run())
}
