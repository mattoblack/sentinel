package infrastructure_test

import (
	"context"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/byteness/aws-vault/v7/infrastructure"
)

// ============================================================================
// TEST-22: Individual table provisioning tests
// ============================================================================

func TestE2E_CreateApprovalTable(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestTable(t, ctx, infrastructure.ApprovalTableSchema)

	// Verify table exists and is ACTIVE
	client := dynamodb.NewFromConfig(cfg)
	output, err := client.DescribeTable(ctx, &dynamodb.DescribeTableInput{
		TableName: aws.String(tableName),
	})
	if err != nil {
		t.Fatalf("failed to describe table: %v", err)
	}
	if output.Table.TableStatus != "ACTIVE" {
		t.Errorf("expected table status ACTIVE, got %v", output.Table.TableStatus)
	}

	// Get expected schema for validation
	expectedSchema := infrastructure.ApprovalTableSchema(tableName)

	// Validate schema matches production definition
	validateTableSchema(t, client, tableName, expectedSchema)

	// Wait 200ms for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// Verify GSI count and names
	if len(output.Table.GlobalSecondaryIndexes) != 3 {
		t.Errorf("expected 3 GSIs, got %d", len(output.Table.GlobalSecondaryIndexes))
	}

	gsiNames := make(map[string]bool)
	for _, gsi := range output.Table.GlobalSecondaryIndexes {
		gsiNames[aws.ToString(gsi.IndexName)] = true
	}

	expectedGSIs := []string{"gsi-requester", "gsi-status", "gsi-profile"}
	for _, expectedGSI := range expectedGSIs {
		if !gsiNames[expectedGSI] {
			t.Errorf("expected GSI %s not found", expectedGSI)
		}
	}

	// Validate each GSI has created_at sort key
	for _, gsi := range output.Table.GlobalSecondaryIndexes {
		if len(gsi.KeySchema) < 2 {
			t.Errorf("GSI %s: expected 2 keys (partition + sort), got %d",
				aws.ToString(gsi.IndexName), len(gsi.KeySchema))
			continue
		}
		sortKey := gsi.KeySchema[1]
		if aws.ToString(sortKey.AttributeName) != "created_at" {
			t.Errorf("GSI %s: expected sort key 'created_at', got %s",
				aws.ToString(gsi.IndexName), aws.ToString(sortKey.AttributeName))
		}
	}

	// Validate TTL enabled on "ttl" attribute
	validateTTLEnabled(t, client, tableName, "ttl")

	// Validate billing mode
	if output.Table.BillingModeSummary == nil {
		t.Error("expected non-nil BillingModeSummary")
	} else if output.Table.BillingModeSummary.BillingMode != "PAY_PER_REQUEST" {
		t.Errorf("expected billing mode PAY_PER_REQUEST, got %v",
			output.Table.BillingModeSummary.BillingMode)
	}

	// Validate encryption (KMS should be enabled)
	if output.Table.SSEDescription == nil {
		t.Error("expected non-nil SSEDescription (KMS encryption)")
	} else {
		if output.Table.SSEDescription.Status != "ENABLED" {
			t.Errorf("expected SSE status ENABLED, got %v", output.Table.SSEDescription.Status)
		}
	}
}

func TestE2E_CreateBreakGlassTable(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestTable(t, ctx, infrastructure.BreakGlassTableSchema)

	// Verify table exists and is ACTIVE
	client := dynamodb.NewFromConfig(cfg)
	output, err := client.DescribeTable(ctx, &dynamodb.DescribeTableInput{
		TableName: aws.String(tableName),
	})
	if err != nil {
		t.Fatalf("failed to describe table: %v", err)
	}
	if output.Table.TableStatus != "ACTIVE" {
		t.Errorf("expected table status ACTIVE, got %v", output.Table.TableStatus)
	}

	// Get expected schema for validation
	expectedSchema := infrastructure.BreakGlassTableSchema(tableName)

	// Validate schema matches production definition
	validateTableSchema(t, client, tableName, expectedSchema)

	// Wait 200ms for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// Verify GSI count and names
	if len(output.Table.GlobalSecondaryIndexes) != 3 {
		t.Errorf("expected 3 GSIs, got %d", len(output.Table.GlobalSecondaryIndexes))
	}

	gsiNames := make(map[string]bool)
	for _, gsi := range output.Table.GlobalSecondaryIndexes {
		gsiNames[aws.ToString(gsi.IndexName)] = true
	}

	expectedGSIs := []string{"gsi-invoker", "gsi-status", "gsi-profile"}
	for _, expectedGSI := range expectedGSIs {
		if !gsiNames[expectedGSI] {
			t.Errorf("expected GSI %s not found", expectedGSI)
		}
	}

	// Validate each GSI has created_at sort key
	for _, gsi := range output.Table.GlobalSecondaryIndexes {
		if len(gsi.KeySchema) < 2 {
			t.Errorf("GSI %s: expected 2 keys (partition + sort), got %d",
				aws.ToString(gsi.IndexName), len(gsi.KeySchema))
			continue
		}
		sortKey := gsi.KeySchema[1]
		if aws.ToString(sortKey.AttributeName) != "created_at" {
			t.Errorf("GSI %s: expected sort key 'created_at', got %s",
				aws.ToString(gsi.IndexName), aws.ToString(sortKey.AttributeName))
		}
	}

	// Validate TTL enabled on "ttl" attribute
	validateTTLEnabled(t, client, tableName, "ttl")

	// Validate billing mode
	if output.Table.BillingModeSummary == nil {
		t.Error("expected non-nil BillingModeSummary")
	} else if output.Table.BillingModeSummary.BillingMode != "PAY_PER_REQUEST" {
		t.Errorf("expected billing mode PAY_PER_REQUEST, got %v",
			output.Table.BillingModeSummary.BillingMode)
	}
}

func TestE2E_CreateSessionTable(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestTable(t, ctx, infrastructure.SessionTableSchema)

	// Verify table exists and is ACTIVE
	client := dynamodb.NewFromConfig(cfg)
	output, err := client.DescribeTable(ctx, &dynamodb.DescribeTableInput{
		TableName: aws.String(tableName),
	})
	if err != nil {
		t.Fatalf("failed to describe table: %v", err)
	}
	if output.Table.TableStatus != "ACTIVE" {
		t.Errorf("expected table status ACTIVE, got %v", output.Table.TableStatus)
	}

	// Get expected schema for validation
	expectedSchema := infrastructure.SessionTableSchema(tableName)

	// Validate schema matches production definition
	validateTableSchema(t, client, tableName, expectedSchema)

	// Wait 200ms for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// Verify GSI count (5 GSIs for session table)
	if len(output.Table.GlobalSecondaryIndexes) != 5 {
		t.Errorf("expected 5 GSIs, got %d", len(output.Table.GlobalSecondaryIndexes))
	}

	gsiNames := make(map[string]bool)
	gsiMap := make(map[string]interface{})
	for _, gsi := range output.Table.GlobalSecondaryIndexes {
		name := aws.ToString(gsi.IndexName)
		gsiNames[name] = true
		gsiMap[name] = gsi
	}

	expectedGSIs := []string{"gsi-user", "gsi-status", "gsi-profile", "gsi-server-instance", "gsi-device-id"}
	for _, expectedGSI := range expectedGSIs {
		if !gsiNames[expectedGSI] {
			t.Errorf("expected GSI %s not found", expectedGSI)
		}
	}

	// Validate gsi-server-instance has "status" sort key (different from others)
	for _, gsi := range output.Table.GlobalSecondaryIndexes {
		name := aws.ToString(gsi.IndexName)
		if name == "gsi-server-instance" {
			if len(gsi.KeySchema) < 2 {
				t.Errorf("GSI %s: expected 2 keys, got %d", name, len(gsi.KeySchema))
				continue
			}
			sortKey := gsi.KeySchema[1]
			if aws.ToString(sortKey.AttributeName) != "status" {
				t.Errorf("GSI %s: expected sort key 'status', got %s",
					name, aws.ToString(sortKey.AttributeName))
			}
		} else if name == "gsi-device-id" || name == "gsi-user" || name == "gsi-status" || name == "gsi-profile" {
			// These GSIs should have created_at sort key
			if len(gsi.KeySchema) < 2 {
				t.Errorf("GSI %s: expected 2 keys, got %d", name, len(gsi.KeySchema))
				continue
			}
			sortKey := gsi.KeySchema[1]
			if aws.ToString(sortKey.AttributeName) != "created_at" {
				t.Errorf("GSI %s: expected sort key 'created_at', got %s",
					name, aws.ToString(sortKey.AttributeName))
			}
		}
	}

	// Validate TTL enabled on "ttl" attribute
	validateTTLEnabled(t, client, tableName, "ttl")

	// Validate billing mode
	if output.Table.BillingModeSummary == nil {
		t.Error("expected non-nil BillingModeSummary")
	} else if output.Table.BillingModeSummary.BillingMode != "PAY_PER_REQUEST" {
		t.Errorf("expected billing mode PAY_PER_REQUEST, got %v",
			output.Table.BillingModeSummary.BillingMode)
	}
}

// ============================================================================
// TEST-21: Table provisioning idempotency and plan mode
// ============================================================================

func TestE2E_IdempotentCreate(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()

	// Create table first time
	tableName, cfg := createTestTable(t, ctx, infrastructure.ApprovalTableSchema)

	// Try to create same table again - should return StatusExists
	schema := infrastructure.ApprovalTableSchema(tableName)
	provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)

	result, err := provisioner.Create(ctx, schema)
	if err != nil {
		t.Fatalf("second Create() failed: %v", err)
	}

	if result.Status != infrastructure.StatusExists {
		t.Errorf("expected status EXISTS on second create, got %v", result.Status)
	}
	if result.TableName != tableName {
		t.Errorf("expected table name %s, got %s", tableName, result.TableName)
	}
	if result.ARN == "" {
		t.Error("expected non-empty ARN")
	}
}

func TestE2E_PlanMode(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()

	// Load AWS config using AWS SDK
	awsCfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Skipf("failed to load AWS config: %v", err)
	}

	provisioner := infrastructure.NewTableProvisioner(awsCfg, awsCfg.Region)

	tests := []struct {
		name       string
		schemaFn   func(string) infrastructure.TableSchema
		expectedGSIs int
		ttlAttr    string
	}{
		{
			name:         "ApprovalTable",
			schemaFn:     infrastructure.ApprovalTableSchema,
			expectedGSIs: 3,
			ttlAttr:      "ttl",
		},
		{
			name:         "BreakGlassTable",
			schemaFn:     infrastructure.BreakGlassTableSchema,
			expectedGSIs: 3,
			ttlAttr:      "ttl",
		},
		{
			name:         "SessionTable",
			schemaFn:     infrastructure.SessionTableSchema,
			expectedGSIs: 5,
			ttlAttr:      "ttl",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			schema := tt.schemaFn("test-plan-table")

			plan, err := provisioner.Plan(ctx, schema)
			if err != nil {
				t.Fatalf("Plan() failed: %v", err)
			}

			// Plan should return non-nil plan with WouldCreate=true
			if plan == nil {
				t.Fatal("expected non-nil plan")
			}
			if !plan.WouldCreate {
				t.Error("expected WouldCreate=true")
			}

			// Validate GSIs
			if len(plan.GSIs) != tt.expectedGSIs {
				t.Errorf("expected %d GSIs, got %d", tt.expectedGSIs, len(plan.GSIs))
			}

			// Validate GSI names match schema
			schemaGSIs := schema.GSINames()
			if len(plan.GSIs) != len(schemaGSIs) {
				t.Errorf("plan GSIs count (%d) != schema GSIs count (%d)",
					len(plan.GSIs), len(schemaGSIs))
			}

			// Validate TTL attribute
			if plan.TTLAttribute != tt.ttlAttr {
				t.Errorf("expected TTL attribute %s, got %s", tt.ttlAttr, plan.TTLAttribute)
			}

			// Validate billing mode
			if plan.BillingMode != string(infrastructure.BillingModePayPerRequest) {
				t.Errorf("expected billing mode PAY_PER_REQUEST, got %s", plan.BillingMode)
			}
		})
	}
}

func TestE2E_TableStatus(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()

	// Create a table
	tableName, cfg := createTestTable(t, ctx, infrastructure.ApprovalTableSchema)

	provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)

	// TableStatus for existing table should return ACTIVE
	status, err := provisioner.TableStatus(ctx, tableName)
	if err != nil {
		t.Fatalf("TableStatus() failed: %v", err)
	}
	if status != "ACTIVE" {
		t.Errorf("expected status ACTIVE, got %s", status)
	}

	// TableStatus for non-existent table should return NOT_FOUND
	nonExistentTable := "sentinel-test-nonexistent-table-999999"
	status, err = provisioner.TableStatus(ctx, nonExistentTable)
	if err != nil {
		t.Fatalf("TableStatus() for non-existent table failed: %v", err)
	}
	if status != "NOT_FOUND" {
		t.Errorf("expected status NOT_FOUND for non-existent table, got %s", status)
	}
}
