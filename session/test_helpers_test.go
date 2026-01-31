package session_test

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
	"github.com/byteness/aws-vault/v7/session"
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

// createTestSessionTable creates a DynamoDB table for testing with a unique name.
// The table name follows the pattern: sentinel-test-{timestamp}-{random}.
// The table is created using the production schema from infrastructure.SessionTableSchema.
// A cleanup handler is registered via t.Cleanup() to delete the table after the test completes.
// Returns the table name and AWS config.
func createTestSessionTable(t *testing.T, ctx context.Context) (string, aws.Config) {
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
	schema := infrastructure.SessionTableSchema(tableName)

	// Create DynamoDB client
	client := dynamodb.NewFromConfig(cfg)

	// Build attribute definitions from schema
	// Use a map to deduplicate attributes (multiple GSIs may share the same sort key)
	attrMap := make(map[string]types.AttributeDefinition)

	// Add partition key
	attrMap[schema.PartitionKey.Name] = types.AttributeDefinition{
		AttributeName: aws.String(schema.PartitionKey.Name),
		AttributeType: types.ScalarAttributeType(schema.PartitionKey.Type),
	}

	// Add GSI partition key and sort key attributes
	for _, gsi := range schema.GlobalSecondaryIndexes {
		attrMap[gsi.PartitionKey.Name] = types.AttributeDefinition{
			AttributeName: aws.String(gsi.PartitionKey.Name),
			AttributeType: types.ScalarAttributeType(gsi.PartitionKey.Type),
		}
		if gsi.SortKey != nil {
			attrMap[gsi.SortKey.Name] = types.AttributeDefinition{
				AttributeName: aws.String(gsi.SortKey.Name),
				AttributeType: types.ScalarAttributeType(gsi.SortKey.Type),
			}
		}
	}

	// Convert map to slice
	attrDefs := make([]types.AttributeDefinition, 0, len(attrMap))
	for _, attr := range attrMap {
		attrDefs = append(attrDefs, attr)
	}

	// Build key schema
	keySchema := []types.KeySchemaElement{
		{
			AttributeName: aws.String(schema.PartitionKey.Name),
			KeyType:       types.KeyTypeHash,
		},
	}
	if schema.SortKey != nil {
		keySchema = append(keySchema, types.KeySchemaElement{
			AttributeName: aws.String(schema.SortKey.Name),
			KeyType:       types.KeyTypeRange,
		})
	}

	// Build GSIs
	var gsis []types.GlobalSecondaryIndex
	for _, gsiSchema := range schema.GlobalSecondaryIndexes {
		gsiKeySchema := []types.KeySchemaElement{
			{
				AttributeName: aws.String(gsiSchema.PartitionKey.Name),
				KeyType:       types.KeyTypeHash,
			},
		}
		if gsiSchema.SortKey != nil {
			gsiKeySchema = append(gsiKeySchema, types.KeySchemaElement{
				AttributeName: aws.String(gsiSchema.SortKey.Name),
				KeyType:       types.KeyTypeRange,
			})
		}

		gsis = append(gsis, types.GlobalSecondaryIndex{
			IndexName: aws.String(gsiSchema.IndexName),
			KeySchema: gsiKeySchema,
			Projection: &types.Projection{
				ProjectionType: types.ProjectionType(gsiSchema.Projection),
			},
		})
	}

	// Create table
	_, err = client.CreateTable(ctx, &dynamodb.CreateTableInput{
		TableName:              aws.String(tableName),
		AttributeDefinitions:   attrDefs,
		KeySchema:              keySchema,
		GlobalSecondaryIndexes: gsis,
		BillingMode:            types.BillingMode(schema.BillingMode),
	})
	if err != nil {
		t.Fatalf("failed to create table: %v", err)
	}

	// Wait for table to become active (2 minute timeout)
	waiter := dynamodb.NewTableExistsWaiter(client)
	if err := waiter.Wait(ctx, &dynamodb.DescribeTableInput{
		TableName: aws.String(tableName),
	}, 2*time.Minute); err != nil {
		t.Fatalf("failed waiting for table to become active: %v", err)
	}

	// Enable TTL if specified in schema
	if schema.TTLAttribute != "" {
		_, err = client.UpdateTimeToLive(ctx, &dynamodb.UpdateTimeToLiveInput{
			TableName: aws.String(tableName),
			TimeToLiveSpecification: &types.TimeToLiveSpecification{
				AttributeName: aws.String(schema.TTLAttribute),
				Enabled:       aws.Bool(true),
			},
		})
		if err != nil {
			t.Logf("warning: failed to enable TTL (may not affect tests): %v", err)
		}
	}

	// Register cleanup handler
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		_, _ = client.DeleteTable(cleanupCtx, &dynamodb.DeleteTableInput{
			TableName: aws.String(tableName),
		})
	})

	return tableName, cfg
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

// testSession returns a valid ServerSession for testing.
// The session has all required fields set to valid values.
func testSession() *session.ServerSession {
	now := time.Now().UTC().Truncate(time.Nanosecond)
	return &session.ServerSession{
		ID:               session.NewSessionID(),
		User:             "alice",
		Profile:          "production",
		ServerInstanceID: "server-" + session.NewSessionID()[:8],
		Status:           session.StatusActive,
		StartedAt:        now,
		LastAccessAt:     now,
		ExpiresAt:        now.Add(15 * time.Minute),
		RequestCount:     0,
		SourceIdentity:   "sentinel:alice:direct:" + session.NewSessionID()[:8],
		DeviceID:         "",
		CreatedAt:        now,
		UpdatedAt:        now,
	}
}

// testSessionWithDevice returns a valid ServerSession with a device ID for testing.
// The device ID is a valid 64-character lowercase hex string.
func testSessionWithDevice() *session.ServerSession {
	sess := testSession()
	// Generate valid 64-char hex device ID (32 random bytes)
	deviceBytes := make([]byte, 32)
	if _, err := rand.Read(deviceBytes); err != nil {
		// Fallback to zeros if random fails
		deviceBytes = make([]byte, 32)
	}
	sess.DeviceID = hex.EncodeToString(deviceBytes)
	return sess
}
