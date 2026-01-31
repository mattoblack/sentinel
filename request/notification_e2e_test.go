package request_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/notification"
	"github.com/byteness/aws-vault/v7/request"
)

// captureNotifier captures notification events in memory for testing.
// It's thread-safe and accumulates all events sent to it.
type captureNotifier struct {
	mu     sync.Mutex
	events []*notification.Event
}

func (c *captureNotifier) Notify(ctx context.Context, event *notification.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, event)
	return nil
}

func (c *captureNotifier) eventCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

func (c *captureNotifier) lastEvent() *notification.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.events) == 0 {
		return nil
	}
	return c.events[len(c.events)-1]
}

func (c *captureNotifier) allEvents() []*notification.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Return a copy to prevent concurrent modification
	copy := make([]*notification.Event, len(c.events))
	for i, e := range c.events {
		copy[i] = e
	}
	return copy
}

func (c *captureNotifier) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = nil
}

// failingNotifier always returns an error to test notification failure handling.
type failingNotifier struct{}

func (f *failingNotifier) Notify(ctx context.Context, event *notification.Event) error {
	return errors.New("notification service unavailable")
}

// TestE2E_NotificationOnCreate verifies that creating a request fires EventRequestCreated.
func TestE2E_NotificationOnCreate(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()

	// Create isolated test table
	tableName, cfg := createTestApprovalTable(t, ctx)

	// Create DynamoDB store and wrap with notification store
	capture := &captureNotifier{}
	dbStore := request.NewDynamoDBStore(cfg, tableName)
	notifyStore := notification.NewNotifyStore(dbStore, capture)

	// Create a pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "alice@example.com",
		Profile:       "prod-admin",
		Justification: "Deploy critical hotfix",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(24 * time.Hour),
	}

	err := notifyStore.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	// Wait for async notification (notifications fire in goroutine)
	time.Sleep(100 * time.Millisecond)

	// Verify notification was sent
	if count := capture.eventCount(); count != 1 {
		t.Fatalf("expected 1 notification, got %d", count)
	}

	event := capture.lastEvent()
	if event.Type != notification.EventRequestCreated {
		t.Errorf("expected event type %s, got %s", notification.EventRequestCreated, event.Type)
	}
	if event.Actor != req.Requester {
		t.Errorf("expected actor %s, got %s", req.Requester, event.Actor)
	}
	if event.Request.ID != req.ID {
		t.Errorf("expected request ID %s, got %s", req.ID, event.Request.ID)
	}
	if event.Request.Profile != req.Profile {
		t.Errorf("expected profile %s, got %s", req.Profile, event.Request.Profile)
	}
}

// TestE2E_NotificationOnApproval verifies that approving a request fires EventRequestApproved.
func TestE2E_NotificationOnApproval(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()

	// Create isolated test table
	tableName, cfg := createTestApprovalTable(t, ctx)

	// Create DynamoDB store and wrap with notification store
	capture := &captureNotifier{}
	dbStore := request.NewDynamoDBStore(cfg, tableName)
	notifyStore := notification.NewNotifyStore(dbStore, capture)

	// Create a pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "alice@example.com",
		Profile:       "prod-admin",
		Justification: "Deploy critical hotfix",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(24 * time.Hour),
	}

	err := notifyStore.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	// Wait for create notification, then reset
	time.Sleep(100 * time.Millisecond)
	capture.reset()

	// Get the request (to get current UpdatedAt for optimistic locking)
	storedReq, err := notifyStore.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get() failed: %v", err)
	}

	// Approve the request
	storedReq.Status = request.StatusApproved
	storedReq.Approver = "manager@example.com"
	storedReq.ApproverComment = "Approved for production deploy"
	storedReq.UpdatedAt = time.Now()

	err = notifyStore.Update(ctx, storedReq)
	if err != nil {
		t.Fatalf("Update() failed: %v", err)
	}

	// Wait for approval notification
	time.Sleep(100 * time.Millisecond)

	// Verify notification was sent
	if count := capture.eventCount(); count != 1 {
		t.Fatalf("expected 1 notification (approval only), got %d", count)
	}

	event := capture.lastEvent()
	if event.Type != notification.EventRequestApproved {
		t.Errorf("expected event type %s, got %s", notification.EventRequestApproved, event.Type)
	}
	if event.Actor != "manager@example.com" {
		t.Errorf("expected actor manager@example.com, got %s", event.Actor)
	}
	if event.Request.ID != req.ID {
		t.Errorf("expected request ID %s, got %s", req.ID, event.Request.ID)
	}
}

// TestE2E_NotificationOnDenial verifies that denying a request fires EventRequestDenied.
func TestE2E_NotificationOnDenial(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()

	// Create isolated test table
	tableName, cfg := createTestApprovalTable(t, ctx)

	// Create DynamoDB store and wrap with notification store
	capture := &captureNotifier{}
	dbStore := request.NewDynamoDBStore(cfg, tableName)
	notifyStore := notification.NewNotifyStore(dbStore, capture)

	// Create a pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "alice@example.com",
		Profile:       "prod-admin",
		Justification: "Need admin access",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(24 * time.Hour),
	}

	err := notifyStore.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	// Wait for create notification, then reset
	time.Sleep(100 * time.Millisecond)
	capture.reset()

	// Get the request (to get current UpdatedAt for optimistic locking)
	storedReq, err := notifyStore.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get() failed: %v", err)
	}

	// Deny the request
	storedReq.Status = request.StatusDenied
	storedReq.Approver = "security@example.com"
	storedReq.ApproverComment = "Insufficient justification"
	storedReq.UpdatedAt = time.Now()

	err = notifyStore.Update(ctx, storedReq)
	if err != nil {
		t.Fatalf("Update() failed: %v", err)
	}

	// Wait for denial notification
	time.Sleep(100 * time.Millisecond)

	// Verify notification was sent
	if count := capture.eventCount(); count != 1 {
		t.Fatalf("expected 1 notification (denial only), got %d", count)
	}

	event := capture.lastEvent()
	if event.Type != notification.EventRequestDenied {
		t.Errorf("expected event type %s, got %s", notification.EventRequestDenied, event.Type)
	}
	if event.Actor != "security@example.com" {
		t.Errorf("expected actor security@example.com, got %s", event.Actor)
	}
	if event.Request.ID != req.ID {
		t.Errorf("expected request ID %s, got %s", req.ID, event.Request.ID)
	}
}

// TestE2E_NotificationOnCancellation verifies that cancelling a request fires EventRequestCancelled.
func TestE2E_NotificationOnCancellation(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()

	// Create isolated test table
	tableName, cfg := createTestApprovalTable(t, ctx)

	// Create DynamoDB store and wrap with notification store
	capture := &captureNotifier{}
	dbStore := request.NewDynamoDBStore(cfg, tableName)
	notifyStore := notification.NewNotifyStore(dbStore, capture)

	// Create a pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "alice@example.com",
		Profile:       "prod-admin",
		Justification: "Need admin access",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(24 * time.Hour),
	}

	err := notifyStore.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	// Wait for create notification, then reset
	time.Sleep(100 * time.Millisecond)
	capture.reset()

	// Get the request (to get current UpdatedAt for optimistic locking)
	storedReq, err := notifyStore.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get() failed: %v", err)
	}

	// Cancel the request (requester cancels their own request)
	storedReq.Status = request.StatusCancelled
	storedReq.UpdatedAt = time.Now()

	err = notifyStore.Update(ctx, storedReq)
	if err != nil {
		t.Fatalf("Update() failed: %v", err)
	}

	// Wait for cancellation notification
	time.Sleep(100 * time.Millisecond)

	// Verify notification was sent
	if count := capture.eventCount(); count != 1 {
		t.Fatalf("expected 1 notification (cancellation only), got %d", count)
	}

	event := capture.lastEvent()
	if event.Type != notification.EventRequestCancelled {
		t.Errorf("expected event type %s, got %s", notification.EventRequestCancelled, event.Type)
	}
	// Requester cancels their own request - actor should be requester
	if event.Actor != req.Requester {
		t.Errorf("expected actor %s (requester), got %s", req.Requester, event.Actor)
	}
	if event.Request.ID != req.ID {
		t.Errorf("expected request ID %s, got %s", req.ID, event.Request.ID)
	}
}

// TestE2E_NotificationOnExpiration verifies that expiring a request fires EventRequestExpired.
func TestE2E_NotificationOnExpiration(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()

	// Create isolated test table
	tableName, cfg := createTestApprovalTable(t, ctx)

	// Create DynamoDB store and wrap with notification store
	capture := &captureNotifier{}
	dbStore := request.NewDynamoDBStore(cfg, tableName)
	notifyStore := notification.NewNotifyStore(dbStore, capture)

	// Create a pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "alice@example.com",
		Profile:       "prod-admin",
		Justification: "Need admin access",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(24 * time.Hour),
	}

	err := notifyStore.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	// Wait for create notification, then reset
	time.Sleep(100 * time.Millisecond)
	capture.reset()

	// Get the request (to get current UpdatedAt for optimistic locking)
	storedReq, err := notifyStore.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get() failed: %v", err)
	}

	// Expire the request (system expires, not a user action)
	storedReq.Status = request.StatusExpired
	storedReq.UpdatedAt = time.Now()

	err = notifyStore.Update(ctx, storedReq)
	if err != nil {
		t.Fatalf("Update() failed: %v", err)
	}

	// Wait for expiration notification
	time.Sleep(100 * time.Millisecond)

	// Verify notification was sent
	if count := capture.eventCount(); count != 1 {
		t.Fatalf("expected 1 notification (expiration only), got %d", count)
	}

	event := capture.lastEvent()
	if event.Type != notification.EventRequestExpired {
		t.Errorf("expected event type %s, got %s", notification.EventRequestExpired, event.Type)
	}
	// System expires requests - actor should be "system"
	if event.Actor != "system" {
		t.Errorf("expected actor 'system', got %s", event.Actor)
	}
	if event.Request.ID != req.ID {
		t.Errorf("expected request ID %s, got %s", req.ID, event.Request.ID)
	}
}

// TestE2E_MultiNotifier_AllReceive verifies that MultiNotifier delivers to all backends.
func TestE2E_MultiNotifier_AllReceive(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()

	// Create isolated test table
	tableName, cfg := createTestApprovalTable(t, ctx)

	// Create 3 separate capture notifiers
	capture1 := &captureNotifier{}
	capture2 := &captureNotifier{}
	capture3 := &captureNotifier{}

	// Create multi-notifier that delivers to all 3
	multi := notification.NewMultiNotifier(capture1, capture2, capture3)

	// Create DynamoDB store and wrap with notification store using multi-notifier
	dbStore := request.NewDynamoDBStore(cfg, tableName)
	notifyStore := notification.NewNotifyStore(dbStore, multi)

	// Create a pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "alice@example.com",
		Profile:       "prod-admin",
		Justification: "Deploy critical hotfix",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(24 * time.Hour),
	}

	err := notifyStore.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	// Wait for async notification delivery
	time.Sleep(100 * time.Millisecond)

	// Verify all 3 notifiers received the event
	if count := capture1.eventCount(); count != 1 {
		t.Errorf("capture1: expected 1 event, got %d", count)
	}
	if count := capture2.eventCount(); count != 1 {
		t.Errorf("capture2: expected 1 event, got %d", count)
	}
	if count := capture3.eventCount(); count != 1 {
		t.Errorf("capture3: expected 1 event, got %d", count)
	}

	// Verify all events have same type and request ID
	event1 := capture1.lastEvent()
	event2 := capture2.lastEvent()
	event3 := capture3.lastEvent()

	if event1 == nil || event2 == nil || event3 == nil {
		t.Fatal("one or more notifiers did not receive event")
	}

	if event1.Type != notification.EventRequestCreated {
		t.Errorf("capture1: expected event type %s, got %s", notification.EventRequestCreated, event1.Type)
	}
	if event2.Type != notification.EventRequestCreated {
		t.Errorf("capture2: expected event type %s, got %s", notification.EventRequestCreated, event2.Type)
	}
	if event3.Type != notification.EventRequestCreated {
		t.Errorf("capture3: expected event type %s, got %s", notification.EventRequestCreated, event3.Type)
	}

	if event1.Request.ID != req.ID {
		t.Errorf("capture1: expected request ID %s, got %s", req.ID, event1.Request.ID)
	}
	if event2.Request.ID != req.ID {
		t.Errorf("capture2: expected request ID %s, got %s", req.ID, event2.Request.ID)
	}
	if event3.Request.ID != req.ID {
		t.Errorf("capture3: expected request ID %s, got %s", req.ID, event3.Request.ID)
	}
}

// TestE2E_NotificationFailure_DoesNotBlockStore verifies that notification failures don't block store operations.
func TestE2E_NotificationFailure_DoesNotBlockStore(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()

	// Create isolated test table
	tableName, cfg := createTestApprovalTable(t, ctx)

	// Create DynamoDB store and wrap with failing notifier
	failing := &failingNotifier{}
	dbStore := request.NewDynamoDBStore(cfg, tableName)
	notifyStore := notification.NewNotifyStore(dbStore, failing)

	// Create a pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "alice@example.com",
		Profile:       "prod-admin",
		Justification: "Deploy critical hotfix",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(24 * time.Hour),
	}

	// Create should SUCCEED even though notifier fails
	err := notifyStore.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create() failed: %v (notification failure should not block store operation)", err)
	}

	// Wait for async notification attempt
	time.Sleep(100 * time.Millisecond)

	// Verify request was actually stored in DynamoDB
	storedReq, err := notifyStore.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get() failed: %v (request should be stored despite notification failure)", err)
	}

	if storedReq.ID != req.ID {
		t.Errorf("expected request ID %s, got %s", req.ID, storedReq.ID)
	}
	if storedReq.Status != request.StatusPending {
		t.Errorf("expected status %s, got %s", request.StatusPending, storedReq.Status)
	}
}

// TestE2E_FullLifecycleNotifications verifies notification ordering across complete workflow.
func TestE2E_FullLifecycleNotifications(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()

	// Create isolated test table
	tableName, cfg := createTestApprovalTable(t, ctx)

	// Create DynamoDB store and wrap with notification store
	capture := &captureNotifier{}
	dbStore := request.NewDynamoDBStore(cfg, tableName)
	notifyStore := notification.NewNotifyStore(dbStore, capture)

	// Create a pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "alice@example.com",
		Profile:       "prod-admin",
		Justification: "Deploy critical hotfix",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(24 * time.Hour),
	}

	err := notifyStore.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	// Wait for create notification
	time.Sleep(100 * time.Millisecond)

	// Verify create notification
	if count := capture.eventCount(); count != 1 {
		t.Fatalf("after create: expected 1 notification, got %d", count)
	}

	event := capture.lastEvent()
	if event.Type != notification.EventRequestCreated {
		t.Errorf("create: expected event type %s, got %s", notification.EventRequestCreated, event.Type)
	}
	if event.Actor != req.Requester {
		t.Errorf("create: expected actor %s, got %s", req.Requester, event.Actor)
	}

	// Get the request (to get current UpdatedAt for optimistic locking)
	storedReq, err := notifyStore.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get() failed: %v", err)
	}

	// Approve the request
	storedReq.Status = request.StatusApproved
	storedReq.Approver = "manager@example.com"
	storedReq.ApproverComment = "Approved for production deploy"
	storedReq.UpdatedAt = time.Now()

	err = notifyStore.Update(ctx, storedReq)
	if err != nil {
		t.Fatalf("Update() failed: %v", err)
	}

	// Wait for approval notification
	time.Sleep(100 * time.Millisecond)

	// Verify total of 2 notifications (create + approval)
	if count := capture.eventCount(); count != 2 {
		t.Fatalf("after approval: expected 2 notifications total, got %d", count)
	}

	// Get all events and verify order
	events := capture.allEvents()
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(events))
	}

	// First event should be create
	if events[0].Type != notification.EventRequestCreated {
		t.Errorf("event[0]: expected type %s, got %s", notification.EventRequestCreated, events[0].Type)
	}
	if events[0].Actor != req.Requester {
		t.Errorf("event[0]: expected actor %s, got %s", req.Requester, events[0].Actor)
	}

	// Second event should be approval
	if events[1].Type != notification.EventRequestApproved {
		t.Errorf("event[1]: expected type %s, got %s", notification.EventRequestApproved, events[1].Type)
	}
	if events[1].Actor != "manager@example.com" {
		t.Errorf("event[1]: expected actor manager@example.com, got %s", events[1].Actor)
	}

	// Both events should reference the same request
	if events[0].Request.ID != req.ID {
		t.Errorf("event[0]: expected request ID %s, got %s", req.ID, events[0].Request.ID)
	}
	if events[1].Request.ID != req.ID {
		t.Errorf("event[1]: expected request ID %s, got %s", req.ID, events[1].Request.ID)
	}
}
