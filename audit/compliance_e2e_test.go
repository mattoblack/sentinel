package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	dynamodbTypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/byteness/aws-vault/v7/infrastructure"
	"github.com/byteness/aws-vault/v7/policy"
	"github.com/byteness/aws-vault/v7/session"
)

// TestE2E_Compliance_AllTrackedSessions tests compliance when all sessions are tracked.
func TestE2E_Compliance_AllTrackedSessions(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	// Create tracked sessions in DynamoDB
	now := time.Now()
	sourceIdentity1 := "sentinel:alice:direct:abc12345"
	sourceIdentity2 := "sentinel:bob:direct:def67890"

	sess1 := testSession()
	sess1.User = "alice"
	sess1.Profile = "production"
	sess1.SourceIdentity = sourceIdentity1
	sess1.StartedAt = now.Add(-30 * time.Minute)

	sess2 := testSession()
	sess2.User = "bob"
	sess2.Profile = "production"
	sess2.SourceIdentity = sourceIdentity2
	sess2.StartedAt = now.Add(-25 * time.Minute)

	if err := sessionStore.Create(ctx, sess1); err != nil {
		t.Fatalf("failed to create session 1: %v", err)
	}
	if err := sessionStore.Create(ctx, sess2); err != nil {
		t.Fatalf("failed to create session 2: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Mock CloudTrail with matching AssumeRole events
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

	// Create policy that requires session tracking for production
	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules: []policy.Rule{
			{
				Effect: policy.EffectRequireServerSession,
				Conditions: policy.Condition{
					Profiles: []string{"production"},
				},
			},
		},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	// Run compliance report
	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// Verify no compliance gaps
	if result.HasComplianceGaps() {
		t.Errorf("HasComplianceGaps = true, want false (all sessions tracked)")
	}
	if result.ProfilesWithGaps != 0 {
		t.Errorf("ProfilesWithGaps = %d, want 0", result.ProfilesWithGaps)
	}

	// Find production profile
	var prodCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "production" {
			prodCompliance = &result.Profiles[i]
			break
		}
	}
	if prodCompliance == nil {
		t.Fatal("production profile not found in results")
	}

	if prodCompliance.TrackedCount != 2 {
		t.Errorf("TrackedCount = %d, want 2", prodCompliance.TrackedCount)
	}
	if prodCompliance.UntrackedCount != 0 {
		t.Errorf("UntrackedCount = %d, want 0", prodCompliance.UntrackedCount)
	}
	if prodCompliance.ComplianceRate != 100.0 {
		t.Errorf("ComplianceRate = %.1f, want 100.0", prodCompliance.ComplianceRate)
	}
	if prodCompliance.HasGap {
		t.Error("HasGap = true, want false")
	}
}

// TestE2E_Compliance_MixedTrackedUntracked tests compliance with mixed tracked/untracked sessions.
func TestE2E_Compliance_MixedTrackedUntracked(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	// Create only one tracked session (alice)
	now := time.Now()
	sourceIdentityTracked := "sentinel:alice:direct:abc12345"

	sessTracked := testSession()
	sessTracked.User = "alice"
	sessTracked.Profile = "production"
	sessTracked.SourceIdentity = sourceIdentityTracked

	if err := sessionStore.Create(ctx, sessTracked); err != nil {
		t.Fatalf("failed to create tracked session: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Mock CloudTrail with 3 events: 1 tracked (alice), 2 untracked (bob, charlie)
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", sourceIdentityTracked, "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "bob", "", "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),        // No source identity
					createAssumeRoleEvent("event-3", "charlie", "other:format", "arn:aws:iam::123456789012:role/production", now.Add(-20*time.Minute)), // Non-Sentinel format
				},
			}, nil
		},
	}

	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules: []policy.Rule{
			{
				Effect: policy.EffectRequireServerSession,
				Conditions: policy.Condition{
					Profiles: []string{"production"},
				},
			},
		},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// Verify compliance gaps exist
	if !result.HasComplianceGaps() {
		t.Error("HasComplianceGaps = false, want true (has untracked sessions)")
	}
	if result.ProfilesWithGaps != 1 {
		t.Errorf("ProfilesWithGaps = %d, want 1", result.ProfilesWithGaps)
	}

	// Find production profile
	var prodCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "production" {
			prodCompliance = &result.Profiles[i]
			break
		}
	}
	if prodCompliance == nil {
		t.Fatal("production profile not found in results")
	}

	if prodCompliance.TrackedCount != 1 {
		t.Errorf("TrackedCount = %d, want 1", prodCompliance.TrackedCount)
	}
	if prodCompliance.UntrackedCount != 2 {
		t.Errorf("UntrackedCount = %d, want 2", prodCompliance.UntrackedCount)
	}
	if prodCompliance.ComplianceRate < 33.0 || prodCompliance.ComplianceRate > 34.0 {
		t.Errorf("ComplianceRate = %.1f, want ~33.3", prodCompliance.ComplianceRate)
	}
	if !prodCompliance.HasGap {
		t.Error("HasGap = false, want true")
	}
}

// TestE2E_Compliance_AllUntracked tests compliance when all sessions are untracked.
func TestE2E_Compliance_AllUntracked(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	// No tracked sessions in DynamoDB
	now := time.Now()

	// Mock CloudTrail with untracked events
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

	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules: []policy.Rule{
			{
				Effect: policy.EffectRequireServerSession,
				Conditions: policy.Condition{
					Profiles: []string{"production"},
				},
			},
		},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// Verify compliance gaps
	if !result.HasComplianceGaps() {
		t.Error("HasComplianceGaps = false, want true (all sessions untracked)")
	}

	var prodCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "production" {
			prodCompliance = &result.Profiles[i]
			break
		}
	}
	if prodCompliance == nil {
		t.Fatal("production profile not found in results")
	}

	if prodCompliance.TrackedCount != 0 {
		t.Errorf("TrackedCount = %d, want 0", prodCompliance.TrackedCount)
	}
	if prodCompliance.UntrackedCount != 2 {
		t.Errorf("UntrackedCount = %d, want 2", prodCompliance.UntrackedCount)
	}
	if prodCompliance.ComplianceRate != 0.0 {
		t.Errorf("ComplianceRate = %.1f, want 0.0", prodCompliance.ComplianceRate)
	}
	if !prodCompliance.HasGap {
		t.Error("HasGap = false, want true")
	}
}

// TestE2E_Compliance_PolicyRequiredGaps tests policy-required gaps detection.
func TestE2E_Compliance_PolicyRequiredGaps(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Mock CloudTrail with untracked production access
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", "", "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
				},
			}, nil
		},
	}

	// Policy requires session tracking for production
	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules: []policy.Rule{
			{
				Effect: policy.EffectRequireServerSession,
				Conditions: policy.Condition{
					Profiles: []string{"production"},
				},
			},
		},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// Verify gap is detected because policy requires tracking
	if !result.HasComplianceGaps() {
		t.Error("HasComplianceGaps = false, want true (policy requires tracking)")
	}

	var prodCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "production" {
			prodCompliance = &result.Profiles[i]
			break
		}
	}
	if prodCompliance == nil {
		t.Fatal("production profile not found in results")
	}

	if !prodCompliance.PolicyRequired {
		t.Error("PolicyRequired = false, want true")
	}
	if !prodCompliance.HasGap {
		t.Error("HasGap = false, want true (policy required + untracked)")
	}
}

// TestE2E_Compliance_PolicyNotRequired tests no gap when policy doesn't require tracking.
func TestE2E_Compliance_PolicyNotRequired(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Mock CloudTrail with untracked dev access
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", "", "arn:aws:iam::123456789012:role/dev", now.Add(-30*time.Minute)),
				},
			}, nil
		},
	}

	// Policy does NOT require session tracking for dev
	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules: []policy.Rule{
			{
				Effect: policy.EffectAllow,
				Conditions: policy.Condition{
					Profiles: []string{"dev"},
				},
			},
		},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// Verify no gap because policy doesn't require tracking
	if result.HasComplianceGaps() {
		t.Error("HasComplianceGaps = true, want false (policy doesn't require tracking)")
	}

	var devCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "dev" {
			devCompliance = &result.Profiles[i]
			break
		}
	}
	if devCompliance == nil {
		t.Fatal("dev profile not found in results")
	}

	if devCompliance.PolicyRequired {
		t.Error("PolicyRequired = true, want false")
	}
	if devCompliance.HasGap {
		t.Error("HasGap = true, want false (not required)")
	}
}

// TestE2E_Compliance_EmptyTimeRange tests compliance report with no events.
func TestE2E_Compliance_EmptyTimeRange(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Mock CloudTrail returning no events
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{},
			}, nil
		},
	}

	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules:   []policy.Rule{},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// Verify zero counts, no errors
	if len(result.Profiles) != 0 {
		t.Errorf("len(Profiles) = %d, want 0", len(result.Profiles))
	}
	if result.RequiredProfiles != 0 {
		t.Errorf("RequiredProfiles = %d, want 0", result.RequiredProfiles)
	}
	if result.ProfilesWithGaps != 0 {
		t.Errorf("ProfilesWithGaps = %d, want 0", result.ProfilesWithGaps)
	}
	if result.HasComplianceGaps() {
		t.Error("HasComplianceGaps = true, want false (no events)")
	}
}

// TestE2E_Compliance_SourceIdentityCorrelation tests various SourceIdentity formats.
func TestE2E_Compliance_SourceIdentityCorrelation(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Create sessions with different SourceIdentity formats
	sourceIdentityDirect := "sentinel:alice:direct:abc123"
	sourceIdentityApproval := "sentinel:bob:approval-xyz:def456"
	sourceIdentityLegacy := "sentinel:charlie:legacy789" // 2-part format

	sessAlice := testSession()
	sessAlice.User = "alice"
	sessAlice.Profile = "production"
	sessAlice.SourceIdentity = sourceIdentityDirect

	sessBob := testSession()
	sessBob.User = "bob"
	sessBob.Profile = "production"
	sessBob.SourceIdentity = sourceIdentityApproval

	sessCharlie := testSession()
	sessCharlie.User = "charlie"
	sessCharlie.Profile = "production"
	sessCharlie.SourceIdentity = sourceIdentityLegacy

	if err := sessionStore.Create(ctx, sessAlice); err != nil {
		t.Fatalf("failed to create alice session: %v", err)
	}
	if err := sessionStore.Create(ctx, sessBob); err != nil {
		t.Fatalf("failed to create bob session: %v", err)
	}
	if err := sessionStore.Create(ctx, sessCharlie); err != nil {
		t.Fatalf("failed to create charlie session: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Mock CloudTrail with matching events in different SourceIdentity formats
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", sourceIdentityDirect, "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "bob", sourceIdentityApproval, "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
					createAssumeRoleEvent("event-3", "charlie", sourceIdentityLegacy, "arn:aws:iam::123456789012:role/production", now.Add(-20*time.Minute)),
				},
			}, nil
		},
	}

	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules: []policy.Rule{
			{
				Effect: policy.EffectRequireServerSession,
				Conditions: policy.Condition{
					Profiles: []string{"production"},
				},
			},
		},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// Verify all 3 formats were tracked correctly
	var prodCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "production" {
			prodCompliance = &result.Profiles[i]
			break
		}
	}
	if prodCompliance == nil {
		t.Fatal("production profile not found in results")
	}

	if prodCompliance.TrackedCount != 3 {
		t.Errorf("TrackedCount = %d, want 3 (all SourceIdentity formats)", prodCompliance.TrackedCount)
	}
	if prodCompliance.UntrackedCount != 0 {
		t.Errorf("UntrackedCount = %d, want 0", prodCompliance.UntrackedCount)
	}
	if prodCompliance.ComplianceRate != 100.0 {
		t.Errorf("ComplianceRate = %.1f, want 100.0", prodCompliance.ComplianceRate)
	}
}

// TestE2E_Compliance_Pagination tests CloudTrail pagination handling.
func TestE2E_Compliance_Pagination(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()
	sourceIdentity1 := "sentinel:alice:direct:abc12345"
	sourceIdentity2 := "sentinel:bob:direct:def67890"
	sourceIdentity3 := "sentinel:charlie:direct:ghi78901"

	// Create 3 tracked sessions
	sess1 := testSession()
	sess1.User = "alice"
	sess1.Profile = "production"
	sess1.SourceIdentity = sourceIdentity1

	sess2 := testSession()
	sess2.User = "bob"
	sess2.Profile = "production"
	sess2.SourceIdentity = sourceIdentity2

	sess3 := testSession()
	sess3.User = "charlie"
	sess3.Profile = "production"
	sess3.SourceIdentity = sourceIdentity3

	if err := sessionStore.Create(ctx, sess1); err != nil {
		t.Fatalf("failed to create session 1: %v", err)
	}
	if err := sessionStore.Create(ctx, sess2); err != nil {
		t.Fatalf("failed to create session 2: %v", err)
	}
	if err := sessionStore.Create(ctx, sess3); err != nil {
		t.Fatalf("failed to create session 3: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Mock CloudTrail with pagination: first page has 2 events, second page has 1 event
	callCount := 0
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			callCount++
			if callCount == 1 {
				// First page with NextToken
				return &cloudtrail.LookupEventsOutput{
					Events: []types.Event{
						createAssumeRoleEvent("event-1", "alice", sourceIdentity1, "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
						createAssumeRoleEvent("event-2", "bob", sourceIdentity2, "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
					},
					NextToken: aws.String("page2"),
				}, nil
			}
			// Second page without NextToken
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-3", "charlie", sourceIdentity3, "arn:aws:iam::123456789012:role/production", now.Add(-20*time.Minute)),
				},
			}, nil
		},
	}

	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules: []policy.Rule{
			{
				Effect: policy.EffectRequireServerSession,
				Conditions: policy.Condition{
					Profiles: []string{"production"},
				},
			},
		},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// Verify pagination worked - should have called CloudTrail twice
	if callCount != 2 {
		t.Errorf("CloudTrail API call count = %d, want 2 (pagination)", callCount)
	}

	// Find production profile
	var prodCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "production" {
			prodCompliance = &result.Profiles[i]
			break
		}
	}
	if prodCompliance == nil {
		t.Fatal("production profile not found in results")
	}

	// All 3 events from both pages should be tracked
	if prodCompliance.TrackedCount != 3 {
		t.Errorf("TrackedCount = %d, want 3 (all events from both pages)", prodCompliance.TrackedCount)
	}
	if prodCompliance.UntrackedCount != 0 {
		t.Errorf("UntrackedCount = %d, want 0", prodCompliance.UntrackedCount)
	}
	if prodCompliance.ComplianceRate != 100.0 {
		t.Errorf("ComplianceRate = %.1f, want 100.0", prodCompliance.ComplianceRate)
	}
}

// TestE2E_Compliance_MultipleProfiles tests compliance across multiple profiles.
func TestE2E_Compliance_MultipleProfiles(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Create tracked sessions for production and staging only
	sourceIdentityProd := "sentinel:alice:direct:abc12345"
	sourceIdentityStaging := "sentinel:bob:direct:def67890"

	sessProd := testSession()
	sessProd.User = "alice"
	sessProd.Profile = "production"
	sessProd.SourceIdentity = sourceIdentityProd

	sessStaging := testSession()
	sessStaging.User = "bob"
	sessStaging.Profile = "staging"
	sessStaging.SourceIdentity = sourceIdentityStaging

	if err := sessionStore.Create(ctx, sessProd); err != nil {
		t.Fatalf("failed to create production session: %v", err)
	}
	if err := sessionStore.Create(ctx, sessStaging); err != nil {
		t.Fatalf("failed to create staging session: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Mock CloudTrail with events for 3 profiles: production (1 tracked), staging (1 tracked), dev (1 untracked)
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", sourceIdentityProd, "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "bob", sourceIdentityStaging, "arn:aws:iam::123456789012:role/staging", now.Add(-25*time.Minute)),
					createAssumeRoleEvent("event-3", "charlie", "", "arn:aws:iam::123456789012:role/dev", now.Add(-20*time.Minute)), // Untracked dev
				},
			}, nil
		},
	}

	// Policy requires tracking for production and staging, but NOT dev
	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules: []policy.Rule{
			{
				Effect: policy.EffectRequireServerSession,
				Conditions: policy.Condition{
					Profiles: []string{"production", "staging"},
				},
			},
			{
				Effect: policy.EffectAllow,
				Conditions: policy.Condition{
					Profiles: []string{"dev"},
				},
			},
		},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// Should have 3 profiles in results
	if len(result.Profiles) != 3 {
		t.Errorf("len(Profiles) = %d, want 3 (production, staging, dev)", len(result.Profiles))
	}

	// Check production: tracked, required, no gap
	var prodCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "production" {
			prodCompliance = &result.Profiles[i]
			break
		}
	}
	if prodCompliance == nil {
		t.Fatal("production profile not found")
	}
	if !prodCompliance.PolicyRequired {
		t.Error("production.PolicyRequired = false, want true")
	}
	if prodCompliance.TrackedCount != 1 {
		t.Errorf("production.TrackedCount = %d, want 1", prodCompliance.TrackedCount)
	}
	if prodCompliance.UntrackedCount != 0 {
		t.Errorf("production.UntrackedCount = %d, want 0", prodCompliance.UntrackedCount)
	}
	if prodCompliance.HasGap {
		t.Error("production.HasGap = true, want false (fully tracked)")
	}

	// Check staging: tracked, required, no gap
	var stagingCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "staging" {
			stagingCompliance = &result.Profiles[i]
			break
		}
	}
	if stagingCompliance == nil {
		t.Fatal("staging profile not found")
	}
	if !stagingCompliance.PolicyRequired {
		t.Error("staging.PolicyRequired = false, want true")
	}
	if stagingCompliance.TrackedCount != 1 {
		t.Errorf("staging.TrackedCount = %d, want 1", stagingCompliance.TrackedCount)
	}
	if stagingCompliance.UntrackedCount != 0 {
		t.Errorf("staging.UntrackedCount = %d, want 0", stagingCompliance.UntrackedCount)
	}
	if stagingCompliance.HasGap {
		t.Error("staging.HasGap = true, want false (fully tracked)")
	}

	// Check dev: untracked, NOT required, no gap (because not required)
	var devCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "dev" {
			devCompliance = &result.Profiles[i]
			break
		}
	}
	if devCompliance == nil {
		t.Fatal("dev profile not found")
	}
	if devCompliance.PolicyRequired {
		t.Error("dev.PolicyRequired = true, want false")
	}
	if devCompliance.TrackedCount != 0 {
		t.Errorf("dev.TrackedCount = %d, want 0", devCompliance.TrackedCount)
	}
	if devCompliance.UntrackedCount != 1 {
		t.Errorf("dev.UntrackedCount = %d, want 1", devCompliance.UntrackedCount)
	}
	if devCompliance.HasGap {
		t.Error("dev.HasGap = true, want false (not required)")
	}

	// Overall: no compliance gaps (dev is not required)
	if result.HasComplianceGaps() {
		t.Error("HasComplianceGaps = true, want false (dev not required)")
	}
}

// TestE2E_Compliance_CloudTrailError tests error handling when CloudTrail API fails.
func TestE2E_Compliance_CloudTrailError(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Mock CloudTrail that returns an error
	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return nil, fmt.Errorf("AccessDenied: User is not authorized to perform cloudtrail:LookupEvents")
		},
	}

	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules:   []policy.Rule{},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})

	// Should return an error, not panic
	if err == nil {
		t.Fatal("Report() error = nil, want error when CloudTrail fails")
	}

	// Error should mention CloudTrail
	if !strings.Contains(err.Error(), "CloudTrail") {
		t.Errorf("error should mention CloudTrail, got: %v", err)
	}

	// Result should be nil when error occurs
	if result != nil {
		t.Errorf("result = %+v, want nil when error occurs", result)
	}
}

// TestE2E_Compliance_OrphanedSentinelSession tests orphaned Sentinel session detection.
func TestE2E_Compliance_OrphanedSentinelSession(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	sessionStore := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Create a tracked session for alice
	sourceIdentityAlice := "sentinel:alice:direct:abc12345"
	sessAlice := testSession()
	sessAlice.User = "alice"
	sessAlice.Profile = "production"
	sessAlice.SourceIdentity = sourceIdentityAlice

	if err := sessionStore.Create(ctx, sessAlice); err != nil {
		t.Fatalf("failed to create alice session: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Mock CloudTrail with events:
	// - alice: has matching session in DynamoDB (tracked)
	// - bob: has Sentinel SourceIdentity but NO matching session (orphaned)
	sourceIdentityBobOrphaned := "sentinel:bob:direct:orphaned123"

	mockCloudTrail := &mockCloudTrailClient{
		lookupEventsFunc: func(ctx context.Context, params *cloudtrail.LookupEventsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
			return &cloudtrail.LookupEventsOutput{
				Events: []types.Event{
					createAssumeRoleEvent("event-1", "alice", sourceIdentityAlice, "arn:aws:iam::123456789012:role/production", now.Add(-30*time.Minute)),
					createAssumeRoleEvent("event-2", "bob", sourceIdentityBobOrphaned, "arn:aws:iam::123456789012:role/production", now.Add(-25*time.Minute)),
				},
			}, nil
		},
	}

	pol := &policy.Policy{
		Version: "2025-01-01",
		Rules: []policy.Rule{
			{
				Effect: policy.EffectRequireServerSession,
				Conditions: policy.Condition{
					Profiles: []string{"production"},
				},
			},
		},
	}

	reporter := newReporterWithClient(mockCloudTrail, sessionStore, pol)

	result, err := reporter.Report(ctx, &SessionComplianceInput{
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now,
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// Find production profile
	var prodCompliance *ProfileCompliance
	for i := range result.Profiles {
		if result.Profiles[i].Profile == "production" {
			prodCompliance = &result.Profiles[i]
			break
		}
	}
	if prodCompliance == nil {
		t.Fatal("production profile not found")
	}

	// alice is tracked, bob is orphaned (counts as untracked)
	if prodCompliance.TrackedCount != 1 {
		t.Errorf("TrackedCount = %d, want 1 (only alice)", prodCompliance.TrackedCount)
	}
	if prodCompliance.UntrackedCount != 1 {
		t.Errorf("UntrackedCount = %d, want 1 (bob orphaned)", prodCompliance.UntrackedCount)
	}

	// Compliance gap should exist (policy required + orphaned session)
	if !prodCompliance.HasGap {
		t.Error("HasGap = false, want true (orphaned session)")
	}
	if !result.HasComplianceGaps() {
		t.Error("HasComplianceGaps = false, want true (orphaned session)")
	}

	// Compliance rate should be 50%
	if prodCompliance.ComplianceRate < 49.0 || prodCompliance.ComplianceRate > 51.0 {
		t.Errorf("ComplianceRate = %.1f, want ~50.0", prodCompliance.ComplianceRate)
	}
}

// Helper functions for E2E compliance tests

// createAssumeRoleEvent creates a mock CloudTrail AssumeRole event.
func createAssumeRoleEvent(eventID, username, sourceIdentity, roleARN string, eventTime time.Time) types.Event {
	// Build CloudTrail event JSON
	payload := map[string]interface{}{
		"userIdentity": map[string]interface{}{
			"sourceIdentity": sourceIdentity,
			"sessionContext": map[string]interface{}{
				"sessionIssuer": map[string]interface{}{
					"arn": roleARN,
				},
			},
		},
		"eventName":   "AssumeRole",
		"eventSource": "sts.amazonaws.com",
	}

	payloadJSON, _ := json.Marshal(payload)

	return types.Event{
		EventId:         aws.String(eventID),
		EventName:       aws.String("AssumeRole"),
		EventSource:     aws.String("sts.amazonaws.com"),
		EventTime:       aws.Time(eventTime),
		Username:        aws.String(username),
		CloudTrailEvent: aws.String(string(payloadJSON)),
	}
}

// Test infrastructure helpers for compliance E2E tests

// skipIfNoAWS skips the test if AWS credentials are not available.
func skipIfNoAWS(t *testing.T) {
	t.Helper()

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Skipf("AWS credentials not available, skipping E2E test: %v", err)
	}

	// Validate credentials work by attempting a simple AWS API call
	client := dynamodb.NewFromConfig(cfg)
	_, err = client.ListTables(ctx, &dynamodb.ListTablesInput{
		Limit: aws.Int32(1),
	})
	if err != nil {
		t.Skipf("AWS credentials invalid or insufficient permissions, skipping E2E test: %v", err)
	}
}

// createTestSessionTable creates a DynamoDB table for testing with a unique name.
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

// testSession returns a valid ServerSession for testing.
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
