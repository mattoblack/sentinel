// Package request_test contains end-to-end tests for the request package
// against real AWS DynamoDB. These tests validate the complete approval workflow
// lifecycle with actual AWS infrastructure.
package request_test

import (
	"context"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/request"
)

// ============================================================================
// TEST-06: Full approval flow (request -> list -> approve -> exec)
// ============================================================================

func TestE2E_FullApprovalFlow(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestApprovalTable(t, ctx)
	store := request.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// STEP 1 (Request): Create a pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "alice",
		Profile:       "production",
		Justification: "Deploy hotfix for incident INC-123",
		Duration:      2 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     now,
		UpdatedAt:     now,
		ExpiresAt:     now.Add(request.DefaultRequestTTL),
	}

	err := store.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// STEP 2 (List): Verify request appears in list by requester
	requests, err := store.ListByRequester(ctx, "alice", 10)
	if err != nil {
		t.Fatalf("ListByRequester failed: %v", err)
	}
	if len(requests) != 1 {
		t.Errorf("expected 1 request, got %d", len(requests))
	}

	// STEP 3 (List by status): Verify request appears in pending list
	pendingReqs, err := store.ListByStatus(ctx, request.StatusPending, 10)
	if err != nil {
		t.Fatalf("ListByStatus failed: %v", err)
	}
	if len(pendingReqs) != 1 {
		t.Errorf("expected 1 pending request, got %d", len(pendingReqs))
	}

	// STEP 4 (Get): Retrieve by ID and verify all fields
	retrieved, err := store.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if retrieved.Requester != "alice" {
		t.Errorf("requester = %s, want alice", retrieved.Requester)
	}
	if retrieved.Profile != "production" {
		t.Errorf("profile = %s, want production", retrieved.Profile)
	}
	if retrieved.Justification != "Deploy hotfix for incident INC-123" {
		t.Errorf("justification mismatch")
	}
	if retrieved.Duration != 2*time.Hour {
		t.Errorf("duration = %v, want 2h", retrieved.Duration)
	}
	if retrieved.Status != request.StatusPending {
		t.Errorf("status = %s, want pending", retrieved.Status)
	}

	// STEP 5 (Approve): Update status to approved
	retrieved.Status = request.StatusApproved
	retrieved.Approver = "manager"
	retrieved.ApproverComment = "Approved for hotfix deployment"

	err = store.Update(ctx, retrieved)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	// STEP 6 (Verify approval): Get again and verify status changed
	approved, err := store.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get after approval failed: %v", err)
	}
	if approved.Status != request.StatusApproved {
		t.Errorf("status = %s, want approved", approved.Status)
	}
	if approved.Approver != "manager" {
		t.Errorf("approver = %s, want manager", approved.Approver)
	}
	if approved.ApproverComment != "Approved for hotfix deployment" {
		t.Errorf("approver_comment mismatch")
	}
	if !approved.UpdatedAt.After(now) {
		t.Error("UpdatedAt should have changed after approval")
	}

	// STEP 7 (Exec check): Verify FindApprovedRequest finds the approved request
	found, err := request.FindApprovedRequest(ctx, store, "alice", "production")
	if err != nil {
		t.Fatalf("FindApprovedRequest failed: %v", err)
	}
	if found == nil {
		t.Fatal("expected to find approved request")
	}
	if found.ID != req.ID {
		t.Errorf("found request ID = %s, want %s", found.ID, req.ID)
	}
}

func TestE2E_ListByProfile(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestApprovalTable(t, ctx)
	store := request.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Create 2 requests for "production"
	for i := 0; i < 2; i++ {
		req := &request.Request{
			ID:            request.NewRequestID(),
			Requester:     "user",
			Profile:       "production",
			Justification: "Production access",
			Duration:      1 * time.Hour,
			Status:        request.StatusPending,
			CreatedAt:     now,
			UpdatedAt:     now,
			ExpiresAt:     now.Add(request.DefaultRequestTTL),
		}
		if err := store.Create(ctx, req); err != nil {
			t.Fatalf("Create failed: %v", err)
		}
		// Small delay to ensure different timestamps
		time.Sleep(10 * time.Millisecond)
	}

	// Create 1 request for "staging"
	stagingReq := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "user",
		Profile:       "staging",
		Justification: "Staging access",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     now,
		UpdatedAt:     now,
		ExpiresAt:     now.Add(request.DefaultRequestTTL),
	}
	if err := store.Create(ctx, stagingReq); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Query by profile
	prodRequests, err := store.ListByProfile(ctx, "production", 10)
	if err != nil {
		t.Fatalf("ListByProfile(production) failed: %v", err)
	}
	if len(prodRequests) != 2 {
		t.Errorf("production requests: got %d, want 2", len(prodRequests))
	}

	stagingRequests, err := store.ListByProfile(ctx, "staging", 10)
	if err != nil {
		t.Fatalf("ListByProfile(staging) failed: %v", err)
	}
	if len(stagingRequests) != 1 {
		t.Errorf("staging requests: got %d, want 1", len(stagingRequests))
	}
}

// ============================================================================
// TEST-07: Denial path and cancellation
// ============================================================================

func TestE2E_DenialPath(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestApprovalTable(t, ctx)
	store := request.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Create pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "bob",
		Profile:       "production",
		Justification: "Need access",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     now,
		UpdatedAt:     now,
		ExpiresAt:     now.Add(request.DefaultRequestTTL),
	}
	if err := store.Create(ctx, req); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Get request for update
	retrieved, err := store.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	// Deny the request
	retrieved.Status = request.StatusDenied
	retrieved.Approver = "security-lead"
	retrieved.ApproverComment = "Denied - insufficient justification"

	err = store.Update(ctx, retrieved)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	// Verify denial
	denied, err := store.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get after denial failed: %v", err)
	}
	if denied.Status != request.StatusDenied {
		t.Errorf("status = %s, want denied", denied.Status)
	}
	if denied.Approver != "security-lead" {
		t.Errorf("approver = %s, want security-lead", denied.Approver)
	}

	// Verify FindApprovedRequest returns nil (denied != approved)
	found, err := request.FindApprovedRequest(ctx, store, "bob", "production")
	if err != nil {
		t.Fatalf("FindApprovedRequest failed: %v", err)
	}
	if found != nil {
		t.Error("denied request should not be found as approved")
	}
}

func TestE2E_CancellationPath(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestApprovalTable(t, ctx)
	store := request.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Create pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "charlie",
		Profile:       "production",
		Justification: "Need access",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     now,
		UpdatedAt:     now,
		ExpiresAt:     now.Add(request.DefaultRequestTTL),
	}
	if err := store.Create(ctx, req); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Get request for cancellation
	retrieved, err := store.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	// Cancel the request
	retrieved.Status = request.StatusCancelled

	err = store.Update(ctx, retrieved)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	// Verify cancellation
	cancelled, err := store.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get after cancellation failed: %v", err)
	}
	if cancelled.Status != request.StatusCancelled {
		t.Errorf("status = %s, want cancelled", cancelled.Status)
	}
}

func TestE2E_InvalidStateTransitions(t *testing.T) {
	skipIfNoAWS(t)

	tests := []struct {
		name          string
		initialStatus request.RequestStatus
		targetStatus  request.RequestStatus
	}{
		{
			name:          "approved to denied",
			initialStatus: request.StatusApproved,
			targetStatus:  request.StatusDenied,
		},
		{
			name:          "approved to pending",
			initialStatus: request.StatusApproved,
			targetStatus:  request.StatusPending,
		},
		{
			name:          "denied to approved",
			initialStatus: request.StatusDenied,
			targetStatus:  request.StatusApproved,
		},
		{
			name:          "cancelled to approved",
			initialStatus: request.StatusCancelled,
			targetStatus:  request.StatusApproved,
		},
		{
			name:          "expired to approved",
			initialStatus: request.StatusExpired,
			targetStatus:  request.StatusApproved,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			tableName, cfg := createTestApprovalTable(t, ctx)
			store := request.NewDynamoDBStore(cfg, tableName)

			now := time.Now()

			// Create pending request
			req := &request.Request{
				ID:            request.NewRequestID(),
				Requester:     "user",
				Profile:       "production",
				Justification: "Testing state transitions",
				Duration:      1 * time.Hour,
				Status:        request.StatusPending,
				CreatedAt:     now,
				UpdatedAt:     now,
				ExpiresAt:     now.Add(request.DefaultRequestTTL),
			}
			if err := store.Create(ctx, req); err != nil {
				t.Fatalf("Create failed: %v", err)
			}

			// Transition to initial terminal state
			retrieved, err := store.Get(ctx, req.ID)
			if err != nil {
				t.Fatalf("Get failed: %v", err)
			}
			retrieved.Status = tt.initialStatus
			if err := store.Update(ctx, retrieved); err != nil {
				t.Fatalf("Update to initial state failed: %v", err)
			}

			// Get fresh copy with correct UpdatedAt
			current, err := store.Get(ctx, req.ID)
			if err != nil {
				t.Fatalf("Get after initial transition failed: %v", err)
			}

			// Attempt invalid transition
			current.Status = tt.targetStatus
			err = store.Update(ctx, current)
			if err == nil {
				t.Errorf("expected error for invalid transition %s -> %s", tt.initialStatus, tt.targetStatus)
			}
			if err != nil && !isInvalidStateTransitionError(err) {
				t.Errorf("expected ErrInvalidStateTransition, got: %v", err)
			}
		})
	}
}

func TestE2E_ConcurrentModification(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestApprovalTable(t, ctx)
	store := request.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Create pending request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "user",
		Profile:       "production",
		Justification: "Testing concurrent modification",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     now,
		UpdatedAt:     now,
		ExpiresAt:     now.Add(request.DefaultRequestTTL),
	}
	if err := store.Create(ctx, req); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Get request twice (simulating two processes reading same request)
	copy1, err := store.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get copy1 failed: %v", err)
	}

	copy2, err := store.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get copy2 failed: %v", err)
	}

	// Update first copy to approved (should succeed)
	copy1.Status = request.StatusApproved
	copy1.Approver = "manager1"
	if err := store.Update(ctx, copy1); err != nil {
		t.Fatalf("Update copy1 failed: %v", err)
	}

	// Update second copy to denied (should fail - UpdatedAt changed)
	copy2.Status = request.StatusDenied
	copy2.Approver = "manager2"
	err = store.Update(ctx, copy2)
	if err == nil {
		t.Error("expected concurrent modification error")
	}
	if err != nil && !isConcurrentModificationError(err) {
		t.Errorf("expected ErrConcurrentModification, got: %v", err)
	}
}

func TestE2E_DuplicateCreate(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestApprovalTable(t, ctx)
	store := request.NewDynamoDBStore(cfg, tableName)

	now := time.Now()
	requestID := request.NewRequestID()

	// Create request with specific ID
	req := &request.Request{
		ID:            requestID,
		Requester:     "user",
		Profile:       "production",
		Justification: "First request",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     now,
		UpdatedAt:     now,
		ExpiresAt:     now.Add(request.DefaultRequestTTL),
	}
	if err := store.Create(ctx, req); err != nil {
		t.Fatalf("Create first request failed: %v", err)
	}

	// Attempt to create another request with same ID
	duplicate := &request.Request{
		ID:            requestID,
		Requester:     "other-user",
		Profile:       "staging",
		Justification: "Duplicate request",
		Duration:      2 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     now,
		UpdatedAt:     now,
		ExpiresAt:     now.Add(request.DefaultRequestTTL),
	}
	err := store.Create(ctx, duplicate)
	if err == nil {
		t.Error("expected error for duplicate ID")
	}
	if err != nil && !isRequestExistsError(err) {
		t.Errorf("expected ErrRequestExists, got: %v", err)
	}
}

func TestE2E_GetNonExistent(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestApprovalTable(t, ctx)
	store := request.NewDynamoDBStore(cfg, tableName)

	// Get request with random ID that doesn't exist
	_, err := store.Get(ctx, "0000000000000000")
	if err == nil {
		t.Error("expected error for non-existent request")
	}
	if err != nil && !isRequestNotFoundError(err) {
		t.Errorf("expected ErrRequestNotFound, got: %v", err)
	}
}

func TestE2E_DeleteRequest(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestApprovalTable(t, ctx)
	store := request.NewDynamoDBStore(cfg, tableName)

	now := time.Now()

	// Create request
	req := &request.Request{
		ID:            request.NewRequestID(),
		Requester:     "user",
		Profile:       "production",
		Justification: "Test deletion",
		Duration:      1 * time.Hour,
		Status:        request.StatusPending,
		CreatedAt:     now,
		UpdatedAt:     now,
		ExpiresAt:     now.Add(request.DefaultRequestTTL),
	}
	if err := store.Create(ctx, req); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Delete the request
	if err := store.Delete(ctx, req.ID); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	// Verify it's gone
	_, err := store.Get(ctx, req.ID)
	if err == nil {
		t.Error("expected error after deletion")
	}
	if err != nil && !isRequestNotFoundError(err) {
		t.Errorf("expected ErrRequestNotFound, got: %v", err)
	}

	// Delete non-existent ID (should be no-op, no error)
	if err := store.Delete(ctx, "0000000000000000"); err != nil {
		t.Errorf("Delete non-existent should not error: %v", err)
	}
}

// ============================================================================
// Helper Functions
// ============================================================================

// isInvalidStateTransitionError checks if the error is ErrInvalidStateTransition
func isInvalidStateTransitionError(err error) bool {
	return err != nil && (err == request.ErrInvalidStateTransition ||
		err.Error() == request.ErrInvalidStateTransition.Error() ||
		containsError(err, request.ErrInvalidStateTransition))
}

// isConcurrentModificationError checks if the error is ErrConcurrentModification
func isConcurrentModificationError(err error) bool {
	return err != nil && (err == request.ErrConcurrentModification ||
		err.Error() == request.ErrConcurrentModification.Error() ||
		containsError(err, request.ErrConcurrentModification))
}

// isRequestExistsError checks if the error is ErrRequestExists
func isRequestExistsError(err error) bool {
	return err != nil && (err == request.ErrRequestExists ||
		err.Error() == request.ErrRequestExists.Error() ||
		containsError(err, request.ErrRequestExists))
}

// isRequestNotFoundError checks if the error is ErrRequestNotFound
func isRequestNotFoundError(err error) bool {
	return err != nil && (err == request.ErrRequestNotFound ||
		err.Error() == request.ErrRequestNotFound.Error() ||
		containsError(err, request.ErrRequestNotFound))
}

// containsError checks if err contains target error in its error chain
func containsError(err, target error) bool {
	if err == nil || target == nil {
		return false
	}
	// Simple string match for wrapped errors
	return err.Error() != "" && target.Error() != "" &&
		len(err.Error()) >= len(target.Error()) &&
		err.Error()[len(err.Error())-len(target.Error()):] == target.Error()
}
