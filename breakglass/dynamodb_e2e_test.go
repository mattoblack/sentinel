package breakglass_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/breakglass"
)

// TestE2E_AllReasonCodes tests break-glass event creation with all 5 reason codes.
// Validates that each reason code can be successfully stored in real DynamoDB
// and retrieved via Get and ListByInvoker.
func TestE2E_AllReasonCodes(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	reasonCodes := []breakglass.ReasonCode{
		breakglass.ReasonIncident,
		breakglass.ReasonMaintenance,
		breakglass.ReasonSecurity,
		breakglass.ReasonRecovery,
		breakglass.ReasonOther,
	}

	for _, rc := range reasonCodes {
		t.Run(string(rc), func(t *testing.T) {
			event := testEvent()
			event.ReasonCode = rc
			event.ID = breakglass.NewBreakGlassID() // unique ID per event

			// Create event
			err := store.Create(ctx, event)
			if err != nil {
				t.Fatalf("Create with reason %s failed: %v", rc, err)
			}

			// Verify Get returns correct reason code
			retrieved, err := store.Get(ctx, event.ID)
			if err != nil {
				t.Fatalf("Get failed: %v", err)
			}
			if retrieved.ReasonCode != rc {
				t.Errorf("Expected reason code %s, got %s", rc, retrieved.ReasonCode)
			}
		})
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Verify all 5 events can be listed by invoker
	events, err := store.ListByInvoker(ctx, "alice", 10)
	if err != nil {
		t.Fatalf("ListByInvoker failed: %v", err)
	}
	if len(events) < 5 {
		t.Errorf("Expected at least 5 events from ListByInvoker, got %d", len(events))
	}
}

// TestE2E_CreateAndGetEvent tests the full create-get round-trip for a break-glass event.
// Validates that all fields are preserved correctly through DynamoDB storage.
func TestE2E_CreateAndGetEvent(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	event := testEvent()

	// Create event
	err := store.Create(ctx, event)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Get event
	retrieved, err := store.Get(ctx, event.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	// Verify all fields match
	if retrieved.ID != event.ID {
		t.Errorf("ID mismatch: expected %s, got %s", event.ID, retrieved.ID)
	}
	if retrieved.Invoker != event.Invoker {
		t.Errorf("Invoker mismatch: expected %s, got %s", event.Invoker, retrieved.Invoker)
	}
	if retrieved.Profile != event.Profile {
		t.Errorf("Profile mismatch: expected %s, got %s", event.Profile, retrieved.Profile)
	}
	if retrieved.ReasonCode != event.ReasonCode {
		t.Errorf("ReasonCode mismatch: expected %s, got %s", event.ReasonCode, retrieved.ReasonCode)
	}
	if retrieved.Justification != event.Justification {
		t.Errorf("Justification mismatch: expected %s, got %s", event.Justification, retrieved.Justification)
	}
	if retrieved.Duration != event.Duration {
		t.Errorf("Duration mismatch: expected %v, got %v", event.Duration, retrieved.Duration)
	}
	if retrieved.Status != event.Status {
		t.Errorf("Status mismatch: expected %s, got %s", event.Status, retrieved.Status)
	}

	// Time fields - allow 1 second tolerance for DynamoDB round-trip
	if !timesEqual(retrieved.CreatedAt, event.CreatedAt, time.Second) {
		t.Errorf("CreatedAt mismatch: expected %v, got %v", event.CreatedAt, retrieved.CreatedAt)
	}
	if !timesEqual(retrieved.ExpiresAt, event.ExpiresAt, time.Second) {
		t.Errorf("ExpiresAt mismatch: expected %v, got %v", event.ExpiresAt, retrieved.ExpiresAt)
	}
}

// TestE2E_DuplicateCreate tests that creating an event with a duplicate ID fails.
func TestE2E_DuplicateCreate(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	event := testEvent()

	// First create should succeed
	err := store.Create(ctx, event)
	if err != nil {
		t.Fatalf("First Create failed: %v", err)
	}

	// Second create with same ID should fail
	err = store.Create(ctx, event)
	if err == nil {
		t.Fatal("Expected error for duplicate create, got nil")
	}
	if !errors.Is(err, breakglass.ErrEventExists) {
		t.Errorf("Expected ErrEventExists, got: %v", err)
	}
}

// TestE2E_GetNonExistent tests that getting a non-existent event returns ErrEventNotFound.
func TestE2E_GetNonExistent(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Try to get event with random valid ID
	fakeID := breakglass.NewBreakGlassID()
	_, err := store.Get(ctx, fakeID)
	if err == nil {
		t.Fatal("Expected error for non-existent event, got nil")
	}
	if !errors.Is(err, breakglass.ErrEventNotFound) {
		t.Errorf("Expected ErrEventNotFound, got: %v", err)
	}
}

// TestE2E_CloseFlow tests the complete close flow for a break-glass event.
// Validates that status, ClosedBy, ClosedReason, and UpdatedAt are correctly updated.
func TestE2E_CloseFlow(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create active event
	event := testEvent()
	err := store.Create(ctx, event)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Get event (required for optimistic locking)
	retrieved, err := store.Get(ctx, event.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	originalUpdatedAt := retrieved.UpdatedAt

	// Close the event
	retrieved.Status = breakglass.StatusClosed
	retrieved.ClosedBy = "bob"
	retrieved.ClosedReason = "Incident resolved"

	err = store.Update(ctx, retrieved)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	// Get event again to verify changes
	closed, err := store.Get(ctx, event.ID)
	if err != nil {
		t.Fatalf("Get after close failed: %v", err)
	}

	// Verify closed state
	if closed.Status != breakglass.StatusClosed {
		t.Errorf("Expected status closed, got %s", closed.Status)
	}
	if closed.ClosedBy != "bob" {
		t.Errorf("Expected ClosedBy=bob, got %s", closed.ClosedBy)
	}
	if closed.ClosedReason != "Incident resolved" {
		t.Errorf("Expected ClosedReason='Incident resolved', got %s", closed.ClosedReason)
	}
	if !closed.UpdatedAt.After(originalUpdatedAt) {
		t.Errorf("Expected UpdatedAt to change after close, got %v (was %v)", closed.UpdatedAt, originalUpdatedAt)
	}
}

// TestE2E_InvalidStateTransitions tests that invalid state transitions are rejected.
func TestE2E_InvalidStateTransitions(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	testCases := []struct {
		name        string
		fromStatus  breakglass.BreakGlassStatus
		toStatus    breakglass.BreakGlassStatus
		shouldFail  bool
	}{
		{"closed_to_active", breakglass.StatusClosed, breakglass.StatusActive, true},
		{"expired_to_active", breakglass.StatusExpired, breakglass.StatusActive, true},
		{"closed_to_expired", breakglass.StatusClosed, breakglass.StatusExpired, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Create active event
			event := testEvent()
			event.ID = breakglass.NewBreakGlassID() // unique per test
			err := store.Create(ctx, event)
			if err != nil {
				t.Fatalf("Create failed: %v", err)
			}

			// Transition to intermediate state (fromStatus)
			retrieved, err := store.Get(ctx, event.ID)
			if err != nil {
				t.Fatalf("Get failed: %v", err)
			}
			retrieved.Status = tc.fromStatus
			err = store.Update(ctx, retrieved)
			if err != nil {
				t.Fatalf("Update to %s failed: %v", tc.fromStatus, err)
			}

			// Attempt invalid transition
			retrieved, err = store.Get(ctx, event.ID) // Get fresh copy with current UpdatedAt
			if err != nil {
				t.Fatalf("Get before invalid transition failed: %v", err)
			}
			retrieved.Status = tc.toStatus
			err = store.Update(ctx, retrieved)

			if tc.shouldFail {
				if err == nil {
					t.Errorf("Expected error for %s -> %s transition, got nil", tc.fromStatus, tc.toStatus)
				}
				if !errors.Is(err, breakglass.ErrInvalidStateTransition) {
					t.Errorf("Expected ErrInvalidStateTransition, got: %v", err)
				}
			} else {
				if err != nil {
					t.Errorf("Expected %s -> %s transition to succeed, got error: %v", tc.fromStatus, tc.toStatus, err)
				}
			}
		})
	}
}

// TestE2E_ConcurrentModification tests that concurrent modification is detected via optimistic locking.
func TestE2E_ConcurrentModification(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create active event
	event := testEvent()
	err := store.Create(ctx, event)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Get event twice (simulating two concurrent readers)
	copy1, err := store.Get(ctx, event.ID)
	if err != nil {
		t.Fatalf("Get copy1 failed: %v", err)
	}

	copy2, err := store.Get(ctx, event.ID)
	if err != nil {
		t.Fatalf("Get copy2 failed: %v", err)
	}

	// Update copy1 (should succeed)
	copy1.Status = breakglass.StatusClosed
	copy1.ClosedBy = "alice"
	copy1.ClosedReason = "First close"
	err = store.Update(ctx, copy1)
	if err != nil {
		t.Fatalf("Update copy1 failed: %v", err)
	}

	// Attempt to update copy2 (should fail - stale UpdatedAt)
	copy2.Status = breakglass.StatusClosed
	copy2.ClosedBy = "bob"
	copy2.ClosedReason = "Second close"
	err = store.Update(ctx, copy2)
	if err == nil {
		t.Fatal("Expected error for concurrent modification, got nil")
	}
	if !errors.Is(err, breakglass.ErrConcurrentModification) {
		t.Errorf("Expected ErrConcurrentModification, got: %v", err)
	}
}

// TestE2E_ExpirationDetection tests application-level expiration checking.
// Expired events should not be returned by FindActiveBreakGlass even if
// they still exist in DynamoDB (TTL deletion is asynchronous).
func TestE2E_ExpirationDetection(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create event that's already expired (ExpiresAt in the past)
	event := testEvent()
	event.ExpiresAt = time.Now().UTC().Add(-1 * time.Hour) // expired 1 hour ago
	err := store.Create(ctx, event)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// FindActiveBreakGlass should return nil (expired events are not "active")
	active, err := breakglass.FindActiveBreakGlass(ctx, store, event.Invoker, event.Profile)
	if err != nil {
		t.Fatalf("FindActiveBreakGlass failed: %v", err)
	}
	if active != nil {
		t.Errorf("Expected FindActiveBreakGlass to return nil for expired event, got: %v", active)
	}

	// But Get should still return the event (DynamoDB hasn't TTL-deleted it yet)
	retrieved, err := store.Get(ctx, event.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if retrieved == nil {
		t.Error("Expected Get to return expired event (TTL not yet processed)")
	}
}

// TestE2E_FindActiveBreakGlass tests the FindActiveBreakGlass function.
func TestE2E_FindActiveBreakGlass(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create active event with ExpiresAt in the future
	event := testEvent()
	event.Profile = "production"
	event.Invoker = "alice"
	err := store.Create(ctx, event)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// FindActiveBreakGlass should return the event
	active, err := breakglass.FindActiveBreakGlass(ctx, store, "alice", "production")
	if err != nil {
		t.Fatalf("FindActiveBreakGlass failed: %v", err)
	}
	if active == nil {
		t.Fatal("Expected FindActiveBreakGlass to return the active event, got nil")
	}
	if active.ID != event.ID {
		t.Errorf("Expected event ID %s, got %s", event.ID, active.ID)
	}

	// Create closed event for different profile
	closedEvent := testEvent()
	closedEvent.ID = breakglass.NewBreakGlassID()
	closedEvent.Profile = "staging"
	closedEvent.Invoker = "alice"
	err = store.Create(ctx, closedEvent)
	if err != nil {
		t.Fatalf("Create closed event failed: %v", err)
	}

	// Close it
	retrieved, err := store.Get(ctx, closedEvent.ID)
	if err != nil {
		t.Fatalf("Get closed event failed: %v", err)
	}
	retrieved.Status = breakglass.StatusClosed
	retrieved.ClosedBy = "alice"
	retrieved.ClosedReason = "Test close"
	err = store.Update(ctx, retrieved)
	if err != nil {
		t.Fatalf("Update to close failed: %v", err)
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// FindActiveBreakGlass for closed event's profile should return nil
	active, err = breakglass.FindActiveBreakGlass(ctx, store, "alice", "staging")
	if err != nil {
		t.Fatalf("FindActiveBreakGlass for closed event failed: %v", err)
	}
	if active != nil {
		t.Errorf("Expected FindActiveBreakGlass to return nil for closed event, got: %v", active)
	}
}

// TestE2E_ListByStatus tests the ListByStatus GSI query.
func TestE2E_ListByStatus(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create 2 active events
	event1 := testEvent()
	event1.ID = breakglass.NewBreakGlassID()
	err := store.Create(ctx, event1)
	if err != nil {
		t.Fatalf("Create event1 failed: %v", err)
	}

	event2 := testEvent()
	event2.ID = breakglass.NewBreakGlassID()
	err = store.Create(ctx, event2)
	if err != nil {
		t.Fatalf("Create event2 failed: %v", err)
	}

	// Close one of them
	retrieved, err := store.Get(ctx, event1.ID)
	if err != nil {
		t.Fatalf("Get event1 failed: %v", err)
	}
	retrieved.Status = breakglass.StatusClosed
	retrieved.ClosedBy = "alice"
	retrieved.ClosedReason = "Test close"
	err = store.Update(ctx, retrieved)
	if err != nil {
		t.Fatalf("Update to close failed: %v", err)
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// List active events
	activeEvents, err := store.ListByStatus(ctx, breakglass.StatusActive, 10)
	if err != nil {
		t.Fatalf("ListByStatus(active) failed: %v", err)
	}
	if len(activeEvents) < 1 {
		t.Errorf("Expected at least 1 active event, got %d", len(activeEvents))
	}

	// List closed events
	closedEvents, err := store.ListByStatus(ctx, breakglass.StatusClosed, 10)
	if err != nil {
		t.Fatalf("ListByStatus(closed) failed: %v", err)
	}
	if len(closedEvents) < 1 {
		t.Errorf("Expected at least 1 closed event, got %d", len(closedEvents))
	}
}

// TestE2E_ListByProfile tests the ListByProfile GSI query.
func TestE2E_ListByProfile(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create 2 events for "production"
	event1 := testEvent()
	event1.ID = breakglass.NewBreakGlassID()
	event1.Profile = "production"
	err := store.Create(ctx, event1)
	if err != nil {
		t.Fatalf("Create event1 failed: %v", err)
	}

	event2 := testEvent()
	event2.ID = breakglass.NewBreakGlassID()
	event2.Profile = "production"
	err = store.Create(ctx, event2)
	if err != nil {
		t.Fatalf("Create event2 failed: %v", err)
	}

	// Create 1 event for "staging"
	event3 := testEvent()
	event3.ID = breakglass.NewBreakGlassID()
	event3.Profile = "staging"
	err = store.Create(ctx, event3)
	if err != nil {
		t.Fatalf("Create event3 failed: %v", err)
	}

	// Add delay for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// List production events
	prodEvents, err := store.ListByProfile(ctx, "production", 10)
	if err != nil {
		t.Fatalf("ListByProfile(production) failed: %v", err)
	}
	if len(prodEvents) != 2 {
		t.Errorf("Expected 2 production events, got %d", len(prodEvents))
	}

	// List staging events
	stagingEvents, err := store.ListByProfile(ctx, "staging", 10)
	if err != nil {
		t.Fatalf("ListByProfile(staging) failed: %v", err)
	}
	if len(stagingEvents) != 1 {
		t.Errorf("Expected 1 staging event, got %d", len(stagingEvents))
	}
}

// TestE2E_DeleteEvent tests event deletion.
func TestE2E_DeleteEvent(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create event
	event := testEvent()
	err := store.Create(ctx, event)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Delete event
	err = store.Delete(ctx, event.ID)
	if err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	// Verify Get returns ErrEventNotFound
	_, err = store.Get(ctx, event.ID)
	if err == nil {
		t.Fatal("Expected error after delete, got nil")
	}
	if !errors.Is(err, breakglass.ErrEventNotFound) {
		t.Errorf("Expected ErrEventNotFound after delete, got: %v", err)
	}

	// Delete non-existent event (should be no-op)
	fakeID := breakglass.NewBreakGlassID()
	err = store.Delete(ctx, fakeID)
	if err != nil {
		t.Errorf("Delete of non-existent event should be no-op, got error: %v", err)
	}
}

// timesEqual checks if two times are equal within a tolerance.
func timesEqual(t1, t2 time.Time, tolerance time.Duration) bool {
	diff := t1.Sub(t2)
	if diff < 0 {
		diff = -diff
	}
	return diff <= tolerance
}
