package session_test

import (
	"context"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/session"
)

// TestE2E_Revoke_ActiveToRevoked tests successful revocation of an active session.
// Validates that status transitions to revoked and metadata is persisted.
func TestE2E_Revoke_ActiveToRevoked(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create an active session
	sess := testSession()
	if err := store.Create(ctx, sess); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Revoke the session
	input := session.RevokeInput{
		SessionID: sess.ID,
		RevokedBy: "admin@example.com",
		Reason:    "security policy violation",
	}

	revoked, err := session.Revoke(ctx, store, input)
	if err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}

	// Verify status changed
	if revoked.Status != session.StatusRevoked {
		t.Errorf("expected status %s, got %s", session.StatusRevoked, revoked.Status)
	}

	// Verify metadata persisted
	if revoked.RevokedBy != input.RevokedBy {
		t.Errorf("expected RevokedBy %s, got %s", input.RevokedBy, revoked.RevokedBy)
	}
	if revoked.RevokedReason != input.Reason {
		t.Errorf("expected RevokedReason %s, got %s", input.Reason, revoked.RevokedReason)
	}

	// Verify UpdatedAt was updated (should be recent)
	if time.Since(revoked.UpdatedAt) > 5*time.Second {
		t.Errorf("UpdatedAt not updated: %v", revoked.UpdatedAt)
	}

	// Verify persisted in store
	fetched, err := store.Get(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Get failed after revoke: %v", err)
	}
	if fetched.Status != session.StatusRevoked {
		t.Errorf("status not persisted, got %s", fetched.Status)
	}
	if fetched.RevokedBy != input.RevokedBy {
		t.Errorf("RevokedBy not persisted, got %s", fetched.RevokedBy)
	}
	if fetched.RevokedReason != input.Reason {
		t.Errorf("RevokedReason not persisted, got %s", fetched.RevokedReason)
	}
}

// TestE2E_IsSessionRevoked_AccessBlocking tests that IsSessionRevoked returns true
// after revocation, confirming that credentials will be blocked.
// This is critical for TEST-17 (revocation blocks credentials).
func TestE2E_IsSessionRevoked_AccessBlocking(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create an active session
	sess := testSession()
	if err := store.Create(ctx, sess); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Before revocation: should not be revoked
	isRevoked, err := session.IsSessionRevoked(ctx, store, sess.ID)
	if err != nil {
		t.Fatalf("IsSessionRevoked failed: %v", err)
	}
	if isRevoked {
		t.Error("session should not be revoked before Revoke()")
	}

	// Revoke the session
	input := session.RevokeInput{
		SessionID: sess.ID,
		RevokedBy: "security-team",
		Reason:    "compromised credentials",
	}
	if _, err := session.Revoke(ctx, store, input); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}

	// After revocation: should be revoked
	isRevoked, err = session.IsSessionRevoked(ctx, store, sess.ID)
	if err != nil {
		t.Fatalf("IsSessionRevoked failed after revoke: %v", err)
	}
	if !isRevoked {
		t.Error("session should be revoked after Revoke()")
	}
}

// TestE2E_Revoke_AlreadyRevoked tests that double-revoke returns ErrSessionAlreadyRevoked.
// This validates idempotency handling.
func TestE2E_Revoke_AlreadyRevoked(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create and revoke a session
	sess := testSession()
	if err := store.Create(ctx, sess); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	input := session.RevokeInput{
		SessionID: sess.ID,
		RevokedBy: "admin",
		Reason:    "first revoke",
	}
	if _, err := session.Revoke(ctx, store, input); err != nil {
		t.Fatalf("first Revoke failed: %v", err)
	}

	// Try to revoke again
	input2 := session.RevokeInput{
		SessionID: sess.ID,
		RevokedBy: "admin",
		Reason:    "second revoke attempt",
	}
	_, err := session.Revoke(ctx, store, input2)
	if err == nil {
		t.Fatal("expected error for double-revoke, got nil")
	}
	if err != session.ErrSessionAlreadyRevoked {
		t.Errorf("expected ErrSessionAlreadyRevoked, got %v", err)
	}
}

// TestE2E_Revoke_ExpiredSession tests that revoking an expired session returns ErrSessionExpired.
func TestE2E_Revoke_ExpiredSession(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create an expired session
	sess := testSession()
	sess.Status = session.StatusExpired
	if err := store.Create(ctx, sess); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Try to revoke expired session
	input := session.RevokeInput{
		SessionID: sess.ID,
		RevokedBy: "admin",
		Reason:    "attempting to revoke expired",
	}
	_, err := session.Revoke(ctx, store, input)
	if err == nil {
		t.Fatal("expected error for revoking expired session, got nil")
	}
	if err != session.ErrSessionExpired {
		t.Errorf("expected ErrSessionExpired, got %v", err)
	}
}

// TestE2E_Revoke_ValidationErrors tests input validation for revocation.
// Covers empty SessionID, RevokedBy, Reason, and malformed SessionID.
func TestE2E_Revoke_ValidationErrors(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	testCases := []struct {
		name  string
		input session.RevokeInput
	}{
		{
			name: "empty SessionID",
			input: session.RevokeInput{
				SessionID: "",
				RevokedBy: "admin",
				Reason:    "test",
			},
		},
		{
			name: "empty RevokedBy",
			input: session.RevokeInput{
				SessionID: "0123456789abcdef",
				RevokedBy: "",
				Reason:    "test",
			},
		},
		{
			name: "empty Reason",
			input: session.RevokeInput{
				SessionID: "0123456789abcdef",
				RevokedBy: "admin",
				Reason:    "",
			},
		},
		{
			name: "malformed SessionID",
			input: session.RevokeInput{
				SessionID: "not-a-valid-id",
				RevokedBy: "admin",
				Reason:    "test",
			},
		},
		{
			name: "SessionID too short",
			input: session.RevokeInput{
				SessionID: "abc123",
				RevokedBy: "admin",
				Reason:    "test",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := session.Revoke(ctx, store, tc.input)
			if err == nil {
				t.Fatal("expected validation error, got nil")
			}
			if err != session.ErrInvalidRevokeInput {
				t.Errorf("expected ErrInvalidRevokeInput, got %v", err)
			}
		})
	}
}

// TestE2E_Revoke_NonExistentSession tests that revoking a non-existent session
// returns ErrSessionNotFound.
func TestE2E_Revoke_NonExistentSession(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Try to revoke a session that doesn't exist
	input := session.RevokeInput{
		SessionID: "0123456789abcdef",
		RevokedBy: "admin",
		Reason:    "test",
	}
	_, err := session.Revoke(ctx, store, input)
	if err == nil {
		t.Fatal("expected error for non-existent session, got nil")
	}
	if err != session.ErrSessionNotFound {
		t.Errorf("expected ErrSessionNotFound, got %v", err)
	}
}

// TestE2E_Revoke_BulkUserRevocation tests bulk revocation of all sessions for a user.
// This pattern is used for security incidents: list all user sessions, then revoke each.
func TestE2E_Revoke_BulkUserRevocation(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create multiple sessions for the same user
	user := "bob"
	sess1 := testSession()
	sess1.User = user
	sess2 := testSession()
	sess2.User = user
	sess3 := testSession()
	sess3.User = user

	// Also create a session for a different user (should not be affected)
	otherSess := testSession()
	otherSess.User = "alice"

	for _, sess := range []*session.ServerSession{sess1, sess2, sess3, otherSess} {
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("Create failed for %s: %v", sess.ID, err)
		}
	}

	// Wait for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// List all sessions for the target user
	sessions, err := store.ListByUser(ctx, user, 0)
	if err != nil {
		t.Fatalf("ListByUser failed: %v", err)
	}
	if len(sessions) != 3 {
		t.Fatalf("expected 3 sessions for user %s, got %d", user, len(sessions))
	}

	// Bulk revoke all sessions for the user
	revokeCount := 0
	for _, sess := range sessions {
		input := session.RevokeInput{
			SessionID: sess.ID,
			RevokedBy: "security-team",
			Reason:    "user account compromised",
		}
		if _, err := session.Revoke(ctx, store, input); err != nil {
			t.Fatalf("Revoke failed for session %s: %v", sess.ID, err)
		}
		revokeCount++
	}

	if revokeCount != 3 {
		t.Errorf("expected to revoke 3 sessions, revoked %d", revokeCount)
	}

	// Verify all target user sessions are revoked
	for _, sessID := range []string{sess1.ID, sess2.ID, sess3.ID} {
		fetched, err := store.Get(ctx, sessID)
		if err != nil {
			t.Fatalf("Get failed for %s: %v", sessID, err)
		}
		if fetched.Status != session.StatusRevoked {
			t.Errorf("session %s not revoked, status: %s", sessID, fetched.Status)
		}
	}

	// Verify other user's session is still active
	otherFetched, err := store.Get(ctx, otherSess.ID)
	if err != nil {
		t.Fatalf("Get failed for other session: %v", err)
	}
	if otherFetched.Status != session.StatusActive {
		t.Errorf("other user session affected, status: %s", otherFetched.Status)
	}
}

// TestE2E_Revoke_BulkProfileRevocation tests bulk revocation of all sessions for a profile.
// This pattern is used when a specific AWS profile is compromised.
func TestE2E_Revoke_BulkProfileRevocation(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create multiple sessions for the same profile
	profile := "production"
	sess1 := testSession()
	sess1.Profile = profile
	sess2 := testSession()
	sess2.Profile = profile

	// Create a session for a different profile (should not be affected)
	otherSess := testSession()
	otherSess.Profile = "development"

	for _, sess := range []*session.ServerSession{sess1, sess2, otherSess} {
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("Create failed for %s: %v", sess.ID, err)
		}
	}

	// Wait for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// List all sessions for the target profile
	sessions, err := store.ListByProfile(ctx, profile, 0)
	if err != nil {
		t.Fatalf("ListByProfile failed: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions for profile %s, got %d", profile, len(sessions))
	}

	// Bulk revoke all sessions for the profile
	for _, sess := range sessions {
		input := session.RevokeInput{
			SessionID: sess.ID,
			RevokedBy: "incident-response",
			Reason:    "profile credentials rotated",
		}
		if _, err := session.Revoke(ctx, store, input); err != nil {
			t.Fatalf("Revoke failed for session %s: %v", sess.ID, err)
		}
	}

	// Verify all target profile sessions are revoked
	for _, sessID := range []string{sess1.ID, sess2.ID} {
		fetched, err := store.Get(ctx, sessID)
		if err != nil {
			t.Fatalf("Get failed for %s: %v", sessID, err)
		}
		if fetched.Status != session.StatusRevoked {
			t.Errorf("session %s not revoked, status: %s", sessID, fetched.Status)
		}
	}

	// Verify other profile's session is still active
	otherFetched, err := store.Get(ctx, otherSess.ID)
	if err != nil {
		t.Fatalf("Get failed for other session: %v", err)
	}
	if otherFetched.Status != session.StatusActive {
		t.Errorf("other profile session affected, status: %s", otherFetched.Status)
	}
}

// TestE2E_Revoke_MetadataPersistence tests that revocation metadata is correctly
// persisted and retrievable after revocation.
func TestE2E_Revoke_MetadataPersistence(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create an active session
	sess := testSession()
	if err := store.Create(ctx, sess); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Record time before revocation for verification
	beforeRevoke := time.Now().UTC()

	// Revoke with detailed metadata
	input := session.RevokeInput{
		SessionID: sess.ID,
		RevokedBy: "security-officer@example.com",
		Reason:    "detected unauthorized access pattern from IP 10.0.1.50",
	}

	revoked, err := session.Revoke(ctx, store, input)
	if err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}

	// Verify all metadata fields are set
	if revoked.RevokedBy == "" {
		t.Error("RevokedBy field is empty")
	}
	if revoked.RevokedReason == "" {
		t.Error("RevokedReason field is empty")
	}
	if revoked.UpdatedAt.Before(beforeRevoke) {
		t.Error("UpdatedAt not updated during revocation")
	}

	// Re-fetch from store and verify persistence
	fetched, err := store.Get(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if fetched.Status != session.StatusRevoked {
		t.Errorf("status not persisted correctly: %s", fetched.Status)
	}
	if fetched.RevokedBy != input.RevokedBy {
		t.Errorf("RevokedBy not persisted: expected %s, got %s", input.RevokedBy, fetched.RevokedBy)
	}
	if fetched.RevokedReason != input.Reason {
		t.Errorf("RevokedReason not persisted: expected %s, got %s", input.Reason, fetched.RevokedReason)
	}

	// Verify UpdatedAt reflects revocation time (within 2 seconds tolerance)
	timeDiff := fetched.UpdatedAt.Sub(beforeRevoke)
	if timeDiff < 0 || timeDiff > 2*time.Second {
		t.Errorf("UpdatedAt time suspicious: %v (should be within 2s of %v)", fetched.UpdatedAt, beforeRevoke)
	}
}
