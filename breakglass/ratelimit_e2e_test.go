package breakglass_test

import (
	"context"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/breakglass"
)

// baseTime is the deterministic base timestamp for all rate limit tests.
// This enables predictable time-based testing without real delays.
var baseTime = time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)

// TestE2E_RateLimit_CooldownBlocks verifies that cooldown enforcement prevents
// break-glass requests within the cooldown period and allows after elapsed.
func TestE2E_RateLimit_CooldownBlocks(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Define rate limit policy with 30-minute cooldown
	policy := &breakglass.RateLimitPolicy{
		Version: "1",
		Rules: []breakglass.RateLimitRule{
			{
				Name:        "production-cooldown",
				Cooldown:    30 * time.Minute,
				MaxPerUser:  10, // High enough not to trigger
				QuotaWindow: 24 * time.Hour,
			},
		},
	}

	// Create an event at baseTime
	event := testEvent()
	event.ID = breakglass.NewBreakGlassID()
	event.Invoker = "alice"
	event.Profile = "production"
	event.CreatedAt = baseTime
	event.UpdatedAt = baseTime
	event.ExpiresAt = baseTime.Add(breakglass.DefaultBreakGlassTTL)

	if err := store.Create(ctx, event); err != nil {
		t.Fatalf("failed to create event: %v", err)
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Check rate limit at baseTime + 5 minutes (within cooldown)
	result, err := breakglass.CheckRateLimit(ctx, store, policy, "alice", "production", baseTime.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("CheckRateLimit failed: %v", err)
	}

	// Should be blocked by cooldown
	if result.Allowed {
		t.Errorf("expected Allowed=false within cooldown period, got true")
	}
	if result.Reason != "cooldown period not elapsed" {
		t.Errorf("expected cooldown reason, got: %s", result.Reason)
	}
	if result.RetryAfter == 0 {
		t.Errorf("expected RetryAfter > 0 for cooldown, got 0")
	}

	// Check rate limit at baseTime + 31 minutes (after cooldown elapsed)
	result, err = breakglass.CheckRateLimit(ctx, store, policy, "alice", "production", baseTime.Add(31*time.Minute))
	if err != nil {
		t.Fatalf("CheckRateLimit failed: %v", err)
	}

	// Should be allowed after cooldown
	if !result.Allowed {
		t.Errorf("expected Allowed=true after cooldown, got false: %s", result.Reason)
	}
}

// TestE2E_RateLimit_CooldownDifferentProfile verifies that cooldown is
// per user+profile, not just per user. Different profiles don't interfere.
func TestE2E_RateLimit_CooldownDifferentProfile(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Define rate limit policy with 30-minute cooldown
	policy := &breakglass.RateLimitPolicy{
		Version: "1",
		Rules: []breakglass.RateLimitRule{
			{
				Name:        "global-cooldown",
				Cooldown:    30 * time.Minute,
				MaxPerUser:  10,
				QuotaWindow: 24 * time.Hour,
			},
		},
	}

	// Create event for "production" profile at baseTime
	event := testEvent()
	event.ID = breakglass.NewBreakGlassID()
	event.Invoker = "alice"
	event.Profile = "production"
	event.CreatedAt = baseTime
	event.UpdatedAt = baseTime
	event.ExpiresAt = baseTime.Add(breakglass.DefaultBreakGlassTTL)

	if err := store.Create(ctx, event); err != nil {
		t.Fatalf("failed to create event: %v", err)
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Check rate limit for "staging" profile at baseTime + 5 minutes
	// Should be allowed because cooldown is per user+profile
	result, err := breakglass.CheckRateLimit(ctx, store, policy, "alice", "staging", baseTime.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("CheckRateLimit failed: %v", err)
	}

	if !result.Allowed {
		t.Errorf("expected Allowed=true for different profile, got false: %s", result.Reason)
	}
}

// TestE2E_RateLimit_UserQuotaBlocks verifies that per-user quota blocks
// when the user exceeds MaxPerUser within the QuotaWindow.
func TestE2E_RateLimit_UserQuotaBlocks(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Define policy with user quota
	policy := &breakglass.RateLimitPolicy{
		Version: "1",
		Rules: []breakglass.RateLimitRule{
			{
				Name:          "user-quota",
				Cooldown:      0, // Disabled
				MaxPerUser:    3,
				MaxPerProfile: 10, // High enough not to trigger
				QuotaWindow:   24 * time.Hour,
			},
		},
	}

	// Create 3 events for "alice" with sequential timestamps
	for i := 0; i < 3; i++ {
		event := testEvent()
		event.ID = breakglass.NewBreakGlassID()
		event.Invoker = "alice"
		event.Profile = "production"
		event.CreatedAt = baseTime.Add(time.Duration(i) * time.Minute)
		event.UpdatedAt = baseTime.Add(time.Duration(i) * time.Minute)
		event.ExpiresAt = baseTime.Add(time.Duration(i)*time.Minute + breakglass.DefaultBreakGlassTTL)

		if err := store.Create(ctx, event); err != nil {
			t.Fatalf("failed to create event %d: %v", i, err)
		}
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Check rate limit at baseTime + 10 minutes (within 24h window)
	result, err := breakglass.CheckRateLimit(ctx, store, policy, "alice", "production", baseTime.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("CheckRateLimit failed: %v", err)
	}

	// Should be blocked by user quota
	if result.Allowed {
		t.Errorf("expected Allowed=false when user quota exceeded, got true")
	}
	if result.Reason != "user quota exceeded" {
		t.Errorf("expected user quota reason, got: %s", result.Reason)
	}
	if result.UserCount != 3 {
		t.Errorf("expected UserCount=3, got %d", result.UserCount)
	}
}

// TestE2E_RateLimit_UserQuotaWindowExpiry verifies that events outside
// the quota window are not counted toward the quota.
func TestE2E_RateLimit_UserQuotaWindowExpiry(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Define policy with user quota
	policy := &breakglass.RateLimitPolicy{
		Version: "1",
		Rules: []breakglass.RateLimitRule{
			{
				Name:        "user-quota",
				MaxPerUser:  3,
				QuotaWindow: 24 * time.Hour,
			},
		},
	}

	// Create 3 events at baseTime
	for i := 0; i < 3; i++ {
		event := testEvent()
		event.ID = breakglass.NewBreakGlassID()
		event.Invoker = "alice"
		event.Profile = "production"
		event.CreatedAt = baseTime.Add(time.Duration(i) * time.Minute)
		event.UpdatedAt = baseTime.Add(time.Duration(i) * time.Minute)
		event.ExpiresAt = baseTime.Add(time.Duration(i)*time.Minute + breakglass.DefaultBreakGlassTTL)

		if err := store.Create(ctx, event); err != nil {
			t.Fatalf("failed to create event %d: %v", i, err)
		}
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Check rate limit at baseTime + 25 hours (past the 24h window)
	result, err := breakglass.CheckRateLimit(ctx, store, policy, "alice", "production", baseTime.Add(25*time.Hour))
	if err != nil {
		t.Fatalf("CheckRateLimit failed: %v", err)
	}

	// Should be allowed because events are outside the quota window
	if !result.Allowed {
		t.Errorf("expected Allowed=true when quota window expired, got false: %s", result.Reason)
	}
}

// TestE2E_RateLimit_ProfileQuotaBlocks verifies that per-profile quota blocks
// when the profile exceeds MaxPerProfile within the QuotaWindow.
func TestE2E_RateLimit_ProfileQuotaBlocks(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Define policy with profile quota
	policy := &breakglass.RateLimitPolicy{
		Version: "1",
		Rules: []breakglass.RateLimitRule{
			{
				Name:          "profile-quota",
				Cooldown:      0, // Disabled
				MaxPerUser:    10, // High enough not to trigger
				MaxPerProfile: 2,
				QuotaWindow:   24 * time.Hour,
			},
		},
	}

	// Create 2 events for "production" from different invokers
	invokers := []string{"alice", "bob"}
	for i, invoker := range invokers {
		event := testEvent()
		event.ID = breakglass.NewBreakGlassID()
		event.Invoker = invoker
		event.Profile = "production"
		event.CreatedAt = baseTime.Add(time.Duration(i) * time.Minute)
		event.UpdatedAt = baseTime.Add(time.Duration(i) * time.Minute)
		event.ExpiresAt = baseTime.Add(time.Duration(i)*time.Minute + breakglass.DefaultBreakGlassTTL)

		if err := store.Create(ctx, event); err != nil {
			t.Fatalf("failed to create event for %s: %v", invoker, err)
		}
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Check rate limit for "charlie" (third user) on "production"
	result, err := breakglass.CheckRateLimit(ctx, store, policy, "charlie", "production", baseTime.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("CheckRateLimit failed: %v", err)
	}

	// Should be blocked by profile quota
	if result.Allowed {
		t.Errorf("expected Allowed=false when profile quota exceeded, got true")
	}
	if result.Reason != "profile quota exceeded" {
		t.Errorf("expected profile quota reason, got: %s", result.Reason)
	}
	if result.ProfileCount != 2 {
		t.Errorf("expected ProfileCount=2, got %d", result.ProfileCount)
	}
}

// TestE2E_RateLimit_EscalationThreshold verifies that the escalation threshold
// flags ShouldEscalate without blocking the request.
func TestE2E_RateLimit_EscalationThreshold(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Define policy with escalation threshold
	policy := &breakglass.RateLimitPolicy{
		Version: "1",
		Rules: []breakglass.RateLimitRule{
			{
				Name:                "escalation-test",
				Cooldown:            0, // Disabled
				MaxPerUser:          5,
				QuotaWindow:         24 * time.Hour,
				EscalationThreshold: 2,
			},
		},
	}

	// Create 2 events for "alice"
	for i := 0; i < 2; i++ {
		event := testEvent()
		event.ID = breakglass.NewBreakGlassID()
		event.Invoker = "alice"
		event.Profile = "production"
		event.CreatedAt = baseTime.Add(time.Duration(i) * time.Minute)
		event.UpdatedAt = baseTime.Add(time.Duration(i) * time.Minute)
		event.ExpiresAt = baseTime.Add(time.Duration(i)*time.Minute + breakglass.DefaultBreakGlassTTL)

		if err := store.Create(ctx, event); err != nil {
			t.Fatalf("failed to create event %d: %v", i, err)
		}
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Check rate limit at baseTime + 10 minutes
	result, err := breakglass.CheckRateLimit(ctx, store, policy, "alice", "production", baseTime.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("CheckRateLimit failed: %v", err)
	}

	// Should be allowed but with escalation flag
	if !result.Allowed {
		t.Errorf("expected Allowed=true with escalation, got false: %s", result.Reason)
	}
	if !result.ShouldEscalate {
		t.Errorf("expected ShouldEscalate=true, got false")
	}
	if result.UserCount != 2 {
		t.Errorf("expected UserCount=2, got %d", result.UserCount)
	}
}

// TestE2E_RateLimit_NilPolicyAllows verifies that nil policy allows all requests.
func TestE2E_RateLimit_NilPolicyAllows(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Call CheckRateLimit with nil policy
	result, err := breakglass.CheckRateLimit(ctx, store, nil, "alice", "production", time.Now())
	if err != nil {
		t.Fatalf("CheckRateLimit failed: %v", err)
	}

	// Should be allowed
	if !result.Allowed {
		t.Errorf("expected Allowed=true with nil policy, got false: %s", result.Reason)
	}
}

// TestE2E_RateLimit_NoMatchingRuleAllows verifies that no matching rule allows all requests.
func TestE2E_RateLimit_NoMatchingRuleAllows(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Define policy with rule for "staging" only
	policy := &breakglass.RateLimitPolicy{
		Version: "1",
		Rules: []breakglass.RateLimitRule{
			{
				Name:        "staging-only",
				Profiles:    []string{"staging"},
				MaxPerUser:  1,
				QuotaWindow: 24 * time.Hour,
			},
		},
	}

	// Check rate limit for "production" (not matching)
	result, err := breakglass.CheckRateLimit(ctx, store, policy, "alice", "production", time.Now())
	if err != nil {
		t.Fatalf("CheckRateLimit failed: %v", err)
	}

	// Should be allowed
	if !result.Allowed {
		t.Errorf("expected Allowed=true with no matching rule, got false: %s", result.Reason)
	}
}

// TestE2E_RateLimit_CooldownCheckedBeforeQuota verifies that cooldown is checked
// before quotas, following the documented check order.
func TestE2E_RateLimit_CooldownCheckedBeforeQuota(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Define policy with both cooldown and quota
	policy := &breakglass.RateLimitPolicy{
		Version: "1",
		Rules: []breakglass.RateLimitRule{
			{
				Name:        "cooldown-and-quota",
				Cooldown:    30 * time.Minute,
				MaxPerUser:  3,
				QuotaWindow: 24 * time.Hour,
			},
		},
	}

	// Create 1 event at baseTime
	event := testEvent()
	event.ID = breakglass.NewBreakGlassID()
	event.Invoker = "alice"
	event.Profile = "production"
	event.CreatedAt = baseTime
	event.UpdatedAt = baseTime
	event.ExpiresAt = baseTime.Add(breakglass.DefaultBreakGlassTTL)

	if err := store.Create(ctx, event); err != nil {
		t.Fatalf("failed to create event: %v", err)
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Check at baseTime + 5 minutes (within cooldown)
	result, err := breakglass.CheckRateLimit(ctx, store, policy, "alice", "production", baseTime.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("CheckRateLimit failed: %v", err)
	}

	// Should fail with cooldown reason (not quota), confirming check order
	if result.Allowed {
		t.Errorf("expected Allowed=false, got true")
	}
	if result.Reason != "cooldown period not elapsed" {
		t.Errorf("expected cooldown reason (not quota), got: %s", result.Reason)
	}
}
