package breakglass_test

import (
	"context"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/breakglass"
)

// TestE2E_ExpirationBoundaryConditions tests edge cases in expiration detection
func TestE2E_ExpirationBoundaryConditions(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	testCases := []struct {
		name           string
		expiresAtDelta time.Duration // relative to now
		shouldBeActive bool
	}{
		{
			name:           "expired 1 hour ago - not active",
			expiresAtDelta: -1 * time.Hour,
			shouldBeActive: false,
		},
		{
			name:           "expired 1 second ago - not active",
			expiresAtDelta: -1 * time.Second,
			shouldBeActive: false,
		},
		{
			name:           "expires in 1 second - still active",
			expiresAtDelta: 1 * time.Second,
			shouldBeActive: true,
		},
		{
			name:           "expires in 1 hour - still active",
			expiresAtDelta: 1 * time.Hour,
			shouldBeActive: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			event := testEvent()
			event.ID = breakglass.NewBreakGlassID()
			event.Invoker = "test-user-" + tc.name // unique per test
			event.ExpiresAt = time.Now().UTC().Add(tc.expiresAtDelta)

			// Create event
			err := store.Create(ctx, event)
			if err != nil {
				t.Fatalf("Create failed: %v", err)
			}

			// Wait for GSI consistency
			time.Sleep(200 * time.Millisecond)

			// Check if FindActiveBreakGlass finds it
			active, err := breakglass.FindActiveBreakGlass(ctx, store, event.Invoker, event.Profile)
			if err != nil {
				t.Fatalf("FindActiveBreakGlass failed: %v", err)
			}

			if tc.shouldBeActive {
				if active == nil {
					t.Errorf("Expected FindActiveBreakGlass to return event (expires in %v), got nil", tc.expiresAtDelta)
				} else if active.ID != event.ID {
					t.Errorf("Expected event ID %s, got %s", event.ID, active.ID)
				}
			} else {
				if active != nil {
					t.Errorf("Expected FindActiveBreakGlass to return nil (expired %v ago), got event: %v", -tc.expiresAtDelta, active.ID)
				}
			}

			// Get should always return the event (TTL hasn't deleted it)
			retrieved, err := store.Get(ctx, event.ID)
			if err != nil {
				t.Fatalf("Get failed: %v", err)
			}
			if retrieved == nil {
				t.Error("Expected Get to return event regardless of expiration")
			}
		})
	}
}
