package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	dynamodbTypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/byteness/aws-vault/v7/infrastructure"
	"github.com/byteness/aws-vault/v7/session"
)

// TestMain with cleanup for old test tables
func TestMain(m *testing.M) {
	// Run tests
	code := m.Run()

	// Cleanup old test tables after tests complete
	cleanupOldTestTables()

	// Exit with test result code
	if code != 0 {
		panic(fmt.Sprintf("tests failed with code %d", code))
	}
}

// cleanupOldTestTables removes DynamoDB tables created by tests that are older than 1 hour.
// This prevents cost accumulation from orphaned test tables.
func cleanupOldTestTables() {
	ctx := context.Background()

	// Load AWS config (skip if no credentials)
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return // No AWS access, skip cleanup
	}

	client := dynamodb.NewFromConfig(cfg)

	// List all tables
	listOutput, err := client.ListTables(ctx, &dynamodb.ListTablesInput{})
	if err != nil {
		return // Can't list tables, skip cleanup
	}

	now := time.Now()
	oneHourAgo := now.Add(-1 * time.Hour)

	// Find and delete old sentinel-test-* tables
	for _, tableName := range listOutput.TableNames {
		if len(tableName) < 14 || tableName[:14] != "sentinel-test-" {
			continue // Not a test table
		}

		// Describe table to get creation time
		descOutput, err := client.DescribeTable(ctx, &dynamodb.DescribeTableInput{
			TableName: aws.String(tableName),
		})
		if err != nil {
			continue // Can't describe, skip
		}

		if descOutput.Table == nil || descOutput.Table.CreationDateTime == nil {
			continue
		}

		// Delete if older than 1 hour
		if descOutput.Table.CreationDateTime.Before(oneHourAgo) {
			_, _ = client.DeleteTable(ctx, &dynamodb.DeleteTableInput{
				TableName: aws.String(tableName),
			})
		}
	}
}

// E2E tests for Verifier.Verify() - audit verify command

func TestE2E_Verify_AllSentinelSessions(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	now := time.Now()

	// Mock CloudTrail with all valid Sentinel SourceIdentity
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", "sentinel:alice:direct:abc123", "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "bob", "sentinel:bob:direct:def456", "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
					createAssumeRoleEvent("event-3", "charlie", "sentinel:charlie:direct:ghi789", "arn:aws:iam::123456789012:role/production", now.Add(-20*time.Minute)),
				},
			}, nil
		},
	}

	verifier := newVerifierWithClient(mockCloudTrail)

	// Run verify
	result, err := verifier.Verify(ctx, &VerifyInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	// Verify all sessions are Sentinel
	if result.TotalSessions != 3 {
		t.Errorf("TotalSessions = %d, want 3", result.TotalSessions)
	}
	if result.SentinelSessions != 3 {
		t.Errorf("SentinelSessions = %d, want 3", result.SentinelSessions)
	}
	if result.NonSentinelSessions != 0 {
		t.Errorf("NonSentinelSessions = %d, want 0", result.NonSentinelSessions)
	}
}

func TestE2E_Verify_MixedSessions(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	now := time.Now()

	// Mock CloudTrail with mixed sessions: 2 Sentinel, 1 empty SourceIdentity, 1 non-Sentinel format
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", "sentinel:alice:direct:abc123", "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "bob", "", "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
					createAssumeRoleEvent("event-3", "charlie", "sentinel:charlie:direct:def456", "arn:aws:iam::123456789012:role/production", now.Add(-20*time.Minute)),
					createAssumeRoleEvent("event-4", "dave", "other:format:xyz", "arn:aws:iam::123456789012:role/production", now.Add(-15*time.Minute)),
				},
			}, nil
		},
	}

	verifier := newVerifierWithClient(mockCloudTrail)

	result, err := verifier.Verify(ctx, &VerifyInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	// Verify mixed counts
	if result.TotalSessions != 4 {
		t.Errorf("TotalSessions = %d, want 4", result.TotalSessions)
	}
	if result.SentinelSessions != 2 {
		t.Errorf("SentinelSessions = %d, want 2", result.SentinelSessions)
	}
	if result.NonSentinelSessions != 2 {
		t.Errorf("NonSentinelSessions = %d, want 2", result.NonSentinelSessions)
	}
}

func TestE2E_Verify_SourceIdentityFormats(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	now := time.Now()

	// Mock CloudTrail with all 3 SourceIdentity formats
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", "sentinel:alice:direct:abc123", "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "bob", "sentinel:bob:approval-xyz:def456", "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
					createAssumeRoleEvent("event-3", "charlie", "sentinel:charlie:legacy789", "arn:aws:iam::123456789012:role/production", now.Add(-20*time.Minute)),
				},
			}, nil
		},
	}

	verifier := newVerifierWithClient(mockCloudTrail)

	result, err := verifier.Verify(ctx, &VerifyInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	// All formats should be identified as Sentinel
	if result.TotalSessions != 3 {
		t.Errorf("TotalSessions = %d, want 3", result.TotalSessions)
	}
	if result.SentinelSessions != 3 {
		t.Errorf("SentinelSessions = %d, want 3 (all formats)", result.SentinelSessions)
	}
	if result.NonSentinelSessions != 0 {
		t.Errorf("NonSentinelSessions = %d, want 0", result.NonSentinelSessions)
	}
}

func TestE2E_Verify_MalformedSourceIdentity(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	now := time.Now()

	// Mock CloudTrail with malformed SourceIdentity formats
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "user1", "sentinel:", "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "user2", "sentinel", "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
					createAssumeRoleEvent("event-3", "user3", "sent:alice:abc", "arn:aws:iam::123456789012:role/production", now.Add(-20*time.Minute)),
					createAssumeRoleEvent("event-4", "user4", "", "arn:aws:iam::123456789012:role/production", now.Add(-15*time.Minute)),
				},
			}, nil
		},
	}

	verifier := newVerifierWithClient(mockCloudTrail)

	result, err := verifier.Verify(ctx, &VerifyInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	// All malformed formats should be NonSentinel
	if result.TotalSessions != 4 {
		t.Errorf("TotalSessions = %d, want 4", result.TotalSessions)
	}
	if result.SentinelSessions != 0 {
		t.Errorf("SentinelSessions = %d, want 0 (all malformed)", result.SentinelSessions)
	}
	if result.NonSentinelSessions != 4 {
		t.Errorf("NonSentinelSessions = %d, want 4", result.NonSentinelSessions)
	}
}

func TestE2E_Verify_Pagination(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	now := time.Now()
	callCount := 0

	// Mock CloudTrail with pagination
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			callCount++
			if callCount == 1 {
				// First page with NextToken
				return &cloudtrail.LookupEventsOutput{
					Events: []types.Event{
						createAssumeRoleEvent("event-1", "alice", "sentinel:alice:direct:abc123", "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
						createAssumeRoleEvent("event-2", "bob", "sentinel:bob:direct:def456", "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
					},
					NextToken: aws.String("page2-token"),
				}, nil
			}
			// Second page without NextToken
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-3", "charlie", "sentinel:charlie:direct:ghi789", "arn:aws:iam::123456789012:role/production", now.Add(-20*time.Minute)),
				},
			}, nil
		},
	}

	verifier := newVerifierWithClient(mockCloudTrail)

	result, err := verifier.Verify(ctx, &VerifyInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	// Verify pagination worked - all events from both pages
	if callCount != 2 {
		t.Errorf("API call count = %d, want 2", callCount)
	}
	if result.TotalSessions != 3 {
		t.Errorf("TotalSessions = %d, want 3 (from both pages)", result.TotalSessions)
	}
	if result.SentinelSessions != 3 {
		t.Errorf("SentinelSessions = %d, want 3", result.SentinelSessions)
	}
}

func TestE2E_Verify_EmptyTimeRange(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	now := time.Now()

	// Mock CloudTrail returning empty events
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{},
			}, nil
		},
	}

	verifier := newVerifierWithClient(mockCloudTrail)

	result, err := verifier.Verify(ctx, &VerifyInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	// Verify zero counts, no errors
	if result.TotalSessions != 0 {
		t.Errorf("TotalSessions = %d, want 0", result.TotalSessions)
	}
	if result.SentinelSessions != 0 {
		t.Errorf("SentinelSessions = %d, want 0", result.SentinelSessions)
	}
	if result.NonSentinelSessions != 0 {
		t.Errorf("NonSentinelSessions = %d, want 0", result.NonSentinelSessions)
	}
}

// E2E tests for Detector.Detect() - audit untracked-sessions command

func TestE2E_Untracked_AllTracked(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()
	sourceIdentity1 := "sentinel:alice:direct:abc12345"
	sourceIdentity2 := "sentinel:bob:direct:def67890"

	// Create tracked sessions in DynamoDB
	sess1 := testSession()
	sess1.User = "alice"
	sess1.Profile = "production"
	sess1.SourceIdentity = sourceIdentity1

	sess2 := testSession()
	sess2.User = "bob"
	sess2.Profile = "production"
	sess2.SourceIdentity = sourceIdentity2

	if err := sessionStore.Create(ctx, sess1); err != nil {
		t.Fatalf("failed to create session 1: %v", err)
	}
	if err := sessionStore.Create(ctx, sess2); err != nil {
		t.Fatalf("failed to create session 2: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Mock CloudTrail with matching events
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", sourceIdentity1, "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "bob", sourceIdentity2, "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
				},
			}, nil
		},
	}

	detector := newDetectorWithClient(mockCloudTrail, sessionStore)

	result, err := detector.Detect(ctx, &UntrackedSessionsInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}

	// All sessions should be tracked
	if result.TotalEvents != 2 {
		t.Errorf("TotalEvents = %d, want 2", result.TotalEvents)
	}
	if result.TrackedEvents != 2 {
		t.Errorf("TrackedEvents = %d, want 2", result.TrackedEvents)
	}
	if result.UntrackedEvents != 0 {
		t.Errorf("UntrackedEvents = %d, want 0", result.UntrackedEvents)
	}
	if result.OrphanedEvents != 0 {
		t.Errorf("OrphanedEvents = %d, want 0", result.OrphanedEvents)
	}
	if len(result.UntrackedSessions) != 0 {
		t.Errorf("len(UntrackedSessions) = %d, want 0", len(result.UntrackedSessions))
	}
}

func TestE2E_Untracked_NoSourceIdentity(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Mock CloudTrail with events that have empty SourceIdentity
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", "", "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "bob", "", "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
				},
			}, nil
		},
	}

	detector := newDetectorWithClient(mockCloudTrail, sessionStore)

	result, err := detector.Detect(ctx, &UntrackedSessionsInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}

	// All should be untracked with CategoryNoSourceIdentity
	if result.TotalEvents != 2 {
		t.Errorf("TotalEvents = %d, want 2", result.TotalEvents)
	}
	if result.UntrackedEvents != 2 {
		t.Errorf("UntrackedEvents = %d, want 2", result.UntrackedEvents)
	}
	if len(result.UntrackedSessions) != 2 {
		t.Fatalf("len(UntrackedSessions) = %d, want 2", len(result.UntrackedSessions))
	}

	for i, untracked := range result.UntrackedSessions {
		if untracked.Category != CategoryNoSourceIdentity {
			t.Errorf("UntrackedSessions[%d].Category = %q, want %q", i, untracked.Category, CategoryNoSourceIdentity)
		}
	}
}

func TestE2E_Untracked_NonSentinelFormat(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Mock CloudTrail with non-Sentinel SourceIdentity format
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", "custom:format:123", "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
				},
			}, nil
		},
	}

	detector := newDetectorWithClient(mockCloudTrail, sessionStore)

	result, err := detector.Detect(ctx, &UntrackedSessionsInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}

	// Should be untracked with CategoryNonSentinel
	if result.UntrackedEvents != 1 {
		t.Errorf("UntrackedEvents = %d, want 1", result.UntrackedEvents)
	}
	if len(result.UntrackedSessions) != 1 {
		t.Fatalf("len(UntrackedSessions) = %d, want 1", len(result.UntrackedSessions))
	}
	if result.UntrackedSessions[0].Category != CategoryNonSentinel {
		t.Errorf("Category = %q, want %q", result.UntrackedSessions[0].Category, CategoryNonSentinel)
	}
}

func TestE2E_Untracked_OrphanedSession(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// NO session in DynamoDB, but CloudTrail has Sentinel SourceIdentity
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", "sentinel:alice:direct:abc12345", "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
				},
			}, nil
		},
	}

	detector := newDetectorWithClient(mockCloudTrail, sessionStore)

	result, err := detector.Detect(ctx, &UntrackedSessionsInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}

	// Should be orphaned (Sentinel format but no DynamoDB match)
	if result.OrphanedEvents != 1 {
		t.Errorf("OrphanedEvents = %d, want 1", result.OrphanedEvents)
	}
	if len(result.UntrackedSessions) != 1 {
		t.Fatalf("len(UntrackedSessions) = %d, want 1", len(result.UntrackedSessions))
	}
	if result.UntrackedSessions[0].Category != CategoryOrphaned {
		t.Errorf("Category = %q, want %q", result.UntrackedSessions[0].Category, CategoryOrphaned)
	}
}

func TestE2E_Untracked_MixedScenarios(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()
	trackedSourceIdentity := "sentinel:alice:direct:abc12345"
	orphanedSourceIdentity := "sentinel:orphan:direct:xyz99999"

	// Create 1 tracked session in DynamoDB
	sessTracked := testSession()
	sessTracked.User = "alice"
	sessTracked.Profile = "production"
	sessTracked.SourceIdentity = trackedSourceIdentity

	if err := sessionStore.Create(ctx, sessTracked); err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Mock CloudTrail with 4 events: 1 tracked, 1 no-source-identity, 1 non-sentinel, 1 orphaned
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", trackedSourceIdentity, "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "bob", "", "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
					createAssumeRoleEvent("event-3", "charlie", "custom:format:123", "arn:aws:iam::123456789012:role/production", now.Add(-20*time.Minute)),
					createAssumeRoleEvent("event-4", "orphan", orphanedSourceIdentity, "arn:aws:iam::123456789012:role/production", now.Add(-15*time.Minute)),
				},
			}, nil
		},
	}

	detector := newDetectorWithClient(mockCloudTrail, sessionStore)

	result, err := detector.Detect(ctx, &UntrackedSessionsInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}

	// Verify counts
	if result.TotalEvents != 4 {
		t.Errorf("TotalEvents = %d, want 4", result.TotalEvents)
	}
	if result.TrackedEvents != 1 {
		t.Errorf("TrackedEvents = %d, want 1", result.TrackedEvents)
	}
	if result.UntrackedEvents != 2 {
		t.Errorf("UntrackedEvents = %d, want 2 (no-source + non-sentinel)", result.UntrackedEvents)
	}
	if result.OrphanedEvents != 1 {
		t.Errorf("OrphanedEvents = %d, want 1", result.OrphanedEvents)
	}

	// Verify 3 untracked sessions (excludes the 1 tracked)
	if len(result.UntrackedSessions) != 3 {
		t.Fatalf("len(UntrackedSessions) = %d, want 3", len(result.UntrackedSessions))
	}

	// Count categories
	categoryCounts := map[UntrackedCategory]int{}
	for _, untracked := range result.UntrackedSessions {
		categoryCounts[untracked.Category]++
	}

	if categoryCounts[CategoryNoSourceIdentity] != 1 {
		t.Errorf("CategoryNoSourceIdentity count = %d, want 1", categoryCounts[CategoryNoSourceIdentity])
	}
	if categoryCounts[CategoryNonSentinel] != 1 {
		t.Errorf("CategoryNonSentinel count = %d, want 1", categoryCounts[CategoryNonSentinel])
	}
	if categoryCounts[CategoryOrphaned] != 1 {
		t.Errorf("CategoryOrphaned count = %d, want 1", categoryCounts[CategoryOrphaned])
	}
}

// createTestSessionTableForAudit creates a DynamoDB table for audit testing.
// This is a wrapper around the existing helper from compliance_e2e_test.go.
func createTestSessionTableForAudit(t *testing.T, ctx context.Context) (string, aws.Config) {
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
	attrMap := make(map[string]dynamodbTypes.AttributeDefinition)

	// Add partition key
	attrMap[schema.PartitionKey.Name] = dynamodbTypes.AttributeDefinition{
		AttributeName: aws.String(schema.PartitionKey.Name),
		AttributeType: dynamodbTypes.ScalarAttributeType(schema.PartitionKey.Type),
	}

	// Add GSI partition key and sort key attributes
	for _, gsi := range schema.GlobalSecondaryIndexes {
		attrMap[gsi.PartitionKey.Name] = dynamodbTypes.AttributeDefinition{
			AttributeName: aws.String(gsi.PartitionKey.Name),
			AttributeType: dynamodbTypes.ScalarAttributeType(gsi.PartitionKey.Type),
		}
		if gsi.SortKey != nil {
			attrMap[gsi.SortKey.Name] = dynamodbTypes.AttributeDefinition{
				AttributeName: aws.String(gsi.SortKey.Name),
				AttributeType: dynamodbTypes.ScalarAttributeType(gsi.SortKey.Type),
			}
		}
	}

	// Convert map to slice
	attrDefs := make([]dynamodbTypes.AttributeDefinition, 0, len(attrMap))
	for _, attr := range attrMap {
		attrDefs = append(attrDefs, attr)
	}

	// Build key schema
	keySchema := []dynamodbTypes.KeySchemaElement{
		{
			AttributeName: aws.String(schema.PartitionKey.Name),
			KeyType:       dynamodbTypes.KeyTypeHash,
		},
	}
	if schema.SortKey != nil {
		keySchema = append(keySchema, dynamodbTypes.KeySchemaElement{
			AttributeName: aws.String(schema.SortKey.Name),
			KeyType:       dynamodbTypes.KeyTypeRange,
		})
	}

	// Build GSIs
	var gsis []dynamodbTypes.GlobalSecondaryIndex
	for _, gsiSchema := range schema.GlobalSecondaryIndexes {
		gsiKeySchema := []dynamodbTypes.KeySchemaElement{
			{
				AttributeName: aws.String(gsiSchema.PartitionKey.Name),
				KeyType:       dynamodbTypes.KeyTypeHash,
			},
		}
		if gsiSchema.SortKey != nil {
			gsiKeySchema = append(gsiKeySchema, dynamodbTypes.KeySchemaElement{
				AttributeName: aws.String(gsiSchema.SortKey.Name),
				KeyType:       dynamodbTypes.KeyTypeRange,
			})
		}

		gsis = append(gsis, dynamodbTypes.GlobalSecondaryIndex{
			IndexName: aws.String(gsiSchema.IndexName),
			KeySchema: gsiKeySchema,
			Projection: &dynamodbTypes.Projection{
				ProjectionType: dynamodbTypes.ProjectionType(gsiSchema.Projection),
			},
		})
	}

	// Create table
	_, err = client.CreateTable(ctx, &dynamodb.CreateTableInput{
		TableName:              aws.String(tableName),
		AttributeDefinitions:   attrDefs,
		KeySchema:              keySchema,
		GlobalSecondaryIndexes: gsis,
		BillingMode:            dynamodbTypes.BillingMode(schema.BillingMode),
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

	// Register cleanup handler
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		_, _ = client.DeleteTable(cleanupCtx, &dynamodb.DeleteTableInput{
			TableName: aws.String(tableName),
		})
	})

	return tableName, cfg
}
