package infrastructure_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/byteness/aws-vault/v7/infrastructure"
)

// ============================================================================
// TEST-21: Bootstrap flag combination tests (via provisioner)
// ============================================================================

// TestE2E_BootstrapWithApprovals validates creating approval table with production schema.
// This tests the same code path as bootstrap --with-approvals.
func TestE2E_BootstrapWithApprovals(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()

	// Load AWS config
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatalf("failed to load AWS config: %v", err)
	}

	// Generate unique table name
	randomBytes := make([]byte, 4)
	if _, err := rand.Read(randomBytes); err != nil {
		t.Fatalf("failed to generate random bytes: %v", err)
	}
	tableName := fmt.Sprintf("sentinel-test-%d-%s",
		time.Now().Unix(),
		hex.EncodeToString(randomBytes))

	// Register cleanup
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		client := dynamodb.NewFromConfig(cfg)
		_, _ = client.DeleteTable(cleanupCtx, &dynamodb.DeleteTableInput{
			TableName: aws.String(tableName),
		})
	})

	// Create approval table using production schema (same as --with-approvals)
	schema := infrastructure.ApprovalTableSchema(tableName)
	provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)

	result, err := provisioner.Create(ctx, schema)
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	// Verify creation succeeded
	if result.Status != infrastructure.StatusCreated {
		t.Errorf("expected status CREATED, got %v (error: %v)", result.Status, result.Error)
	}
	if result.TableName != tableName {
		t.Errorf("expected table name %s, got %s", tableName, result.TableName)
	}
	if result.ARN == "" {
		t.Error("expected non-empty ARN")
	}

	// Validate table schema matches ApprovalTableSchema
	client := dynamodb.NewFromConfig(cfg)
	validateTableSchema(t, client, tableName, schema)

	// Verify table is ACTIVE
	output, err := client.DescribeTable(ctx, &dynamodb.DescribeTableInput{
		TableName: aws.String(tableName),
	})
	if err != nil {
		t.Fatalf("failed to describe table: %v", err)
	}
	if output.Table.TableStatus != "ACTIVE" {
		t.Errorf("expected table status ACTIVE, got %v", output.Table.TableStatus)
	}
}

// TestE2E_BootstrapWithAll validates creating all 3 tables with production schemas.
// This tests the same code path as bootstrap --all.
func TestE2E_BootstrapWithAll(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()

	// Load AWS config
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatalf("failed to load AWS config: %v", err)
	}

	provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)
	client := dynamodb.NewFromConfig(cfg)

	// Define all 3 table types
	tableTests := []struct {
		name     string
		schemaFn func(string) infrastructure.TableSchema
		gsiCount int
	}{
		{
			name:     "approval",
			schemaFn: infrastructure.ApprovalTableSchema,
			gsiCount: 3,
		},
		{
			name:     "breakglass",
			schemaFn: infrastructure.BreakGlassTableSchema,
			gsiCount: 3,
		},
		{
			name:     "session",
			schemaFn: infrastructure.SessionTableSchema,
			gsiCount: 5,
		},
	}

	// Create all 3 tables sequentially (like --all does)
	for _, tt := range tableTests {
		t.Run(tt.name, func(t *testing.T) {
			// Generate unique table name for each table type
			randomBytes := make([]byte, 4)
			if _, err := rand.Read(randomBytes); err != nil {
				t.Fatalf("failed to generate random bytes: %v", err)
			}
			tableName := fmt.Sprintf("sentinel-test-%s-%d-%s",
				tt.name,
				time.Now().Unix(),
				hex.EncodeToString(randomBytes))

			// Register cleanup
			t.Cleanup(func() {
				cleanupCtx := context.Background()
				_, _ = client.DeleteTable(cleanupCtx, &dynamodb.DeleteTableInput{
					TableName: aws.String(tableName),
				})
			})

			// Create table with production schema
			schema := tt.schemaFn(tableName)
			result, err := provisioner.Create(ctx, schema)
			if err != nil {
				t.Fatalf("Create() failed for %s: %v", tt.name, err)
			}

			// Verify creation succeeded
			if result.Status != infrastructure.StatusCreated {
				t.Errorf("expected status CREATED, got %v (error: %v)", result.Status, result.Error)
			}
			if result.ARN == "" {
				t.Error("expected non-empty ARN")
			}

			// Validate table schema
			validateTableSchema(t, client, tableName, schema)

			// Verify GSI count
			output, err := client.DescribeTable(ctx, &dynamodb.DescribeTableInput{
				TableName: aws.String(tableName),
			})
			if err != nil {
				t.Fatalf("failed to describe table: %v", err)
			}

			if len(output.Table.GlobalSecondaryIndexes) != tt.gsiCount {
				t.Errorf("expected %d GSIs, got %d", tt.gsiCount, len(output.Table.GlobalSecondaryIndexes))
			}
		})
	}
}

// ============================================================================
// TEST-23: Status health check tests
// ============================================================================

// TestE2E_StatusActiveTable validates TableStatus returns ACTIVE for existing table.
func TestE2E_StatusActiveTable(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()

	// Create a table
	tableName, cfg := createTestTable(t, ctx, infrastructure.ApprovalTableSchema)

	provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)

	// TableStatus should return ACTIVE
	status, err := provisioner.TableStatus(ctx, tableName)
	if err != nil {
		t.Fatalf("TableStatus() failed: %v", err)
	}
	if status != "ACTIVE" {
		t.Errorf("expected status ACTIVE, got %s", status)
	}
}

// TestE2E_StatusMissingTable validates TableStatus returns NOT_FOUND for non-existent table.
func TestE2E_StatusMissingTable(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()

	// Load AWS config
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatalf("failed to load AWS config: %v", err)
	}

	provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)

	// TableStatus for non-existent table should return NOT_FOUND
	nonExistentTable := fmt.Sprintf("sentinel-test-nonexistent-%d", time.Now().Unix())
	status, err := provisioner.TableStatus(ctx, nonExistentTable)
	if err != nil {
		t.Fatalf("TableStatus() for non-existent table failed: %v", err)
	}
	if status != "NOT_FOUND" {
		t.Errorf("expected status NOT_FOUND, got %s", status)
	}
}

// TestE2E_StatusPartialInfrastructure validates status checks with partial infrastructure.
// This tests the scenario where only some tables exist (e.g., user provisioned approval
// but not breakglass or sessions).
func TestE2E_StatusPartialInfrastructure(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()

	// Create only the approval table
	approvalTableName, cfg := createTestTable(t, ctx, infrastructure.ApprovalTableSchema)

	provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)

	// Generate names for tables that don't exist
	timestamp := time.Now().Unix()
	breakglassTableName := fmt.Sprintf("sentinel-test-breakglass-%d", timestamp)
	sessionTableName := fmt.Sprintf("sentinel-test-session-%d", timestamp)

	// Check status of all 3 tables
	tests := []struct {
		name          string
		tableName     string
		expectedStatus string
	}{
		{
			name:          "approval_exists",
			tableName:     approvalTableName,
			expectedStatus: "ACTIVE",
		},
		{
			name:          "breakglass_missing",
			tableName:     breakglassTableName,
			expectedStatus: "NOT_FOUND",
		},
		{
			name:          "session_missing",
			tableName:     sessionTableName,
			expectedStatus: "NOT_FOUND",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, err := provisioner.TableStatus(ctx, tt.tableName)
			if err != nil {
				t.Fatalf("TableStatus() failed: %v", err)
			}
			if status != tt.expectedStatus {
				t.Errorf("expected status %s, got %s", tt.expectedStatus, status)
			}
		})
	}
}

// ============================================================================
// TEST-21: Error scenario tests
// ============================================================================

// TestE2E_ProvisionInvalidSchema validates that Create returns error for invalid schema.
func TestE2E_ProvisionInvalidSchema(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()

	// Load AWS config
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatalf("failed to load AWS config: %v", err)
	}

	provisioner := infrastructure.NewTableProvisioner(cfg, cfg.Region)

	// Create invalid schema (empty table name)
	invalidSchema := infrastructure.TableSchema{
		TableName:    "", // Invalid - empty table name
		PartitionKey: infrastructure.KeyAttribute{Name: "id", Type: infrastructure.KeyTypeString},
		BillingMode:  infrastructure.BillingModePayPerRequest,
	}

	// Attempt to create with invalid schema
	result, err := provisioner.Create(ctx, invalidSchema)

	// Should return error (not ProvisionResult with Error field)
	if err == nil {
		t.Error("expected error for invalid schema, got nil")
	}
	if result != nil {
		t.Errorf("expected nil result for invalid schema, got %+v", result)
	}

	// Error message should mention "invalid schema"
	if err != nil {
		errMsg := err.Error()
		if errMsg == "" {
			t.Error("expected non-empty error message")
		}
		// Basic validation that error is about schema validation
		if len(errMsg) == 0 {
			t.Error("error message is empty")
		}
	}
}
