package session_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/session"
)

// TestE2E_SessionCRUD tests basic Create, Read, Update, Delete operations.
func TestE2E_SessionCRUD(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create session
	sess := testSession()
	err := store.Create(ctx, sess)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Get session
	retrieved, err := store.Get(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if retrieved.ID != sess.ID {
		t.Errorf("Get() ID = %v, want %v", retrieved.ID, sess.ID)
	}
	if retrieved.User != sess.User {
		t.Errorf("Get() User = %v, want %v", retrieved.User, sess.User)
	}

	// Update session
	retrieved.Status = session.StatusRevoked
	retrieved.RevokedBy = "admin"
	retrieved.RevokedReason = "Test revocation"
	err = store.Update(ctx, retrieved)
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}

	// Verify update
	updated, err := store.Get(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Get() after update error = %v", err)
	}
	if updated.Status != session.StatusRevoked {
		t.Errorf("Updated Status = %v, want %v", updated.Status, session.StatusRevoked)
	}

	// Delete session
	err = store.Delete(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	// Verify deletion
	_, err = store.Get(ctx, sess.ID)
	if !errors.Is(err, session.ErrSessionNotFound) {
		t.Errorf("Get() after delete error = %v, want %v", err, session.ErrSessionNotFound)
	}
}

// TestE2E_CreateDuplicate tests that creating a session with existing ID fails.
func TestE2E_CreateDuplicate(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	sess := testSession()
	err := store.Create(ctx, sess)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Attempt to create duplicate
	duplicate := testSession()
	duplicate.ID = sess.ID
	err = store.Create(ctx, duplicate)
	if !errors.Is(err, session.ErrSessionExists) {
		t.Errorf("Create() duplicate error = %v, want %v", err, session.ErrSessionExists)
	}
}

// TestE2E_OptimisticLocking tests concurrent modification protection.
func TestE2E_OptimisticLocking(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create session
	sess := testSession()
	err := store.Create(ctx, sess)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Get session (first read)
	sess1, err := store.Get(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}

	// Get session again (second read)
	sess2, err := store.Get(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Get() second time error = %v", err)
	}

	// Update via first reference
	sess1.Status = session.StatusRevoked
	err = store.Update(ctx, sess1)
	if err != nil {
		t.Fatalf("Update() first error = %v", err)
	}

	// Attempt to update via second reference (should fail - concurrent modification)
	sess2.RevokedBy = "other-admin"
	err = store.Update(ctx, sess2)
	if !errors.Is(err, session.ErrConcurrentModification) {
		t.Errorf("Update() concurrent error = %v, want %v", err, session.ErrConcurrentModification)
	}
}

// TestE2E_ListByUser tests GSI query for sessions by user.
func TestE2E_ListByUser(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create sessions for two users
	sess1 := testSession()
	sess1.User = "alice"
	sess2 := testSession()
	sess2.User = "alice"
	sess3 := testSession()
	sess3.User = "bob"

	if err := store.Create(ctx, sess1); err != nil {
		t.Fatalf("Create() sess1 error = %v", err)
	}
	if err := store.Create(ctx, sess2); err != nil {
		t.Fatalf("Create() sess2 error = %v", err)
	}
	if err := store.Create(ctx, sess3); err != nil {
		t.Fatalf("Create() sess3 error = %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query by user
	sessions, err := store.ListByUser(ctx, "alice", 100)
	if err != nil {
		t.Fatalf("ListByUser() error = %v", err)
	}

	if len(sessions) != 2 {
		t.Errorf("ListByUser() count = %d, want 2", len(sessions))
	}

	// Verify all sessions belong to alice
	for _, s := range sessions {
		if s.User != "alice" {
			t.Errorf("ListByUser() returned session with User = %v, want alice", s.User)
		}
	}
}

// TestE2E_ListByStatus tests GSI query for sessions by status.
func TestE2E_ListByStatus(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create sessions with different statuses
	sess1 := testSession()
	sess1.Status = session.StatusActive
	sess2 := testSession()
	sess2.Status = session.StatusActive
	sess3 := testSession()
	sess3.Status = session.StatusRevoked
	sess3.RevokedBy = "admin"
	sess3.RevokedReason = "Test"

	if err := store.Create(ctx, sess1); err != nil {
		t.Fatalf("Create() sess1 error = %v", err)
	}
	if err := store.Create(ctx, sess2); err != nil {
		t.Fatalf("Create() sess2 error = %v", err)
	}
	if err := store.Create(ctx, sess3); err != nil {
		t.Fatalf("Create() sess3 error = %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query by status
	activeSessions, err := store.ListByStatus(ctx, session.StatusActive, 100)
	if err != nil {
		t.Fatalf("ListByStatus() error = %v", err)
	}

	if len(activeSessions) != 2 {
		t.Errorf("ListByStatus(active) count = %d, want 2", len(activeSessions))
	}

	// Verify all sessions are active
	for _, s := range activeSessions {
		if s.Status != session.StatusActive {
			t.Errorf("ListByStatus() returned session with Status = %v, want active", s.Status)
		}
	}
}

// TestE2E_ListByProfile tests GSI query for sessions by profile.
func TestE2E_ListByProfile(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create sessions for different profiles
	sess1 := testSession()
	sess1.Profile = "production"
	sess2 := testSession()
	sess2.Profile = "production"
	sess3 := testSession()
	sess3.Profile = "staging"

	if err := store.Create(ctx, sess1); err != nil {
		t.Fatalf("Create() sess1 error = %v", err)
	}
	if err := store.Create(ctx, sess2); err != nil {
		t.Fatalf("Create() sess2 error = %v", err)
	}
	if err := store.Create(ctx, sess3); err != nil {
		t.Fatalf("Create() sess3 error = %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query by profile
	sessions, err := store.ListByProfile(ctx, "production", 100)
	if err != nil {
		t.Fatalf("ListByProfile() error = %v", err)
	}

	if len(sessions) != 2 {
		t.Errorf("ListByProfile() count = %d, want 2", len(sessions))
	}

	// Verify all sessions are for production profile
	for _, s := range sessions {
		if s.Profile != "production" {
			t.Errorf("ListByProfile() returned session with Profile = %v, want production", s.Profile)
		}
	}
}

// TestE2E_FindActiveByServerInstance tests finding active session by server instance.
func TestE2E_FindActiveByServerInstance(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	serverInstanceID := "server-" + session.NewSessionID()[:8]

	// Create active session for server instance
	sess1 := testSession()
	sess1.ServerInstanceID = serverInstanceID
	sess1.Status = session.StatusActive

	// Create revoked session for same server instance
	sess2 := testSession()
	sess2.ServerInstanceID = serverInstanceID
	sess2.Status = session.StatusRevoked
	sess2.RevokedBy = "admin"
	sess2.RevokedReason = "Test"

	if err := store.Create(ctx, sess1); err != nil {
		t.Fatalf("Create() sess1 error = %v", err)
	}
	if err := store.Create(ctx, sess2); err != nil {
		t.Fatalf("Create() sess2 error = %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Find active session
	found, err := store.FindActiveByServerInstance(ctx, serverInstanceID)
	if err != nil {
		t.Fatalf("FindActiveByServerInstance() error = %v", err)
	}

	if found == nil {
		t.Fatal("FindActiveByServerInstance() returned nil, want session")
	}

	if found.ID != sess1.ID {
		t.Errorf("FindActiveByServerInstance() ID = %v, want %v", found.ID, sess1.ID)
	}
	if found.Status != session.StatusActive {
		t.Errorf("FindActiveByServerInstance() Status = %v, want active", found.Status)
	}
}

// TestE2E_Touch tests atomic update of LastAccessAt and RequestCount.
func TestE2E_Touch(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create session
	sess := testSession()
	originalAccessTime := sess.LastAccessAt
	originalCount := sess.RequestCount

	err := store.Create(ctx, sess)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Wait a bit to ensure timestamp changes
	time.Sleep(100 * time.Millisecond)

	// Touch session
	err = store.Touch(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Touch() error = %v", err)
	}

	// Verify touch updated fields
	updated, err := store.Get(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Get() after Touch error = %v", err)
	}

	// LastAccessAt should be more recent
	if !updated.LastAccessAt.After(originalAccessTime) {
		t.Errorf("Touch() LastAccessAt = %v, should be after %v", updated.LastAccessAt, originalAccessTime)
	}

	// RequestCount should be incremented
	if updated.RequestCount != originalCount+1 {
		t.Errorf("Touch() RequestCount = %d, want %d", updated.RequestCount, originalCount+1)
	}

	// Touch again to verify increment
	err = store.Touch(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Touch() second time error = %v", err)
	}

	updated2, err := store.Get(ctx, sess.ID)
	if err != nil {
		t.Fatalf("Get() after second Touch error = %v", err)
	}

	if updated2.RequestCount != originalCount+2 {
		t.Errorf("Touch() second RequestCount = %d, want %d", updated2.RequestCount, originalCount+2)
	}
}

// TestE2E_TouchNonExistent tests Touch on non-existent session.
func TestE2E_TouchNonExistent(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	err := store.Touch(ctx, "nonexistent1234")
	if !errors.Is(err, session.ErrSessionNotFound) {
		t.Errorf("Touch() nonexistent error = %v, want %v", err, session.ErrSessionNotFound)
	}
}

// TestE2E_ListByDeviceID tests GSI query for sessions by device ID.
func TestE2E_ListByDeviceID(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create sessions with different device IDs
	sess1 := testSessionWithDevice()
	deviceID := sess1.DeviceID
	sess2 := testSessionWithDevice()
	sess2.DeviceID = deviceID // Same device
	sess3 := testSessionWithDevice() // Different device

	if err := store.Create(ctx, sess1); err != nil {
		t.Fatalf("Create() sess1 error = %v", err)
	}
	if err := store.Create(ctx, sess2); err != nil {
		t.Fatalf("Create() sess2 error = %v", err)
	}
	if err := store.Create(ctx, sess3); err != nil {
		t.Fatalf("Create() sess3 error = %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query by device ID
	sessions, err := store.ListByDeviceID(ctx, deviceID, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID() error = %v", err)
	}

	if len(sessions) != 2 {
		t.Errorf("ListByDeviceID() count = %d, want 2", len(sessions))
	}

	// Verify all sessions have the correct device ID
	for _, s := range sessions {
		if s.DeviceID != deviceID {
			t.Errorf("ListByDeviceID() returned session with DeviceID = %v, want %v", s.DeviceID, deviceID)
		}
	}
}

// TestE2E_SessionExpiration tests application-level expiration filtering.
func TestE2E_SessionExpiration(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now().UTC()

	// Create active session
	activeSess := testSession()
	activeSess.Status = session.StatusActive
	activeSess.ExpiresAt = now.Add(1 * time.Hour) // Not expired

	// Create expired session
	expiredSess := testSession()
	expiredSess.Status = session.StatusExpired
	expiredSess.ExpiresAt = now.Add(-1 * time.Hour) // Expired

	if err := store.Create(ctx, activeSess); err != nil {
		t.Fatalf("Create() active error = %v", err)
	}
	if err := store.Create(ctx, expiredSess); err != nil {
		t.Fatalf("Create() expired error = %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query active sessions only
	activeSessions, err := store.ListByStatus(ctx, session.StatusActive, 100)
	if err != nil {
		t.Fatalf("ListByStatus(active) error = %v", err)
	}

	// Should only return the active session
	if len(activeSessions) != 1 {
		t.Errorf("ListByStatus(active) count = %d, want 1", len(activeSessions))
	}

	if len(activeSessions) > 0 && activeSessions[0].ID != activeSess.ID {
		t.Errorf("ListByStatus(active) returned wrong session ID = %v, want %v", activeSessions[0].ID, activeSess.ID)
	}

	// Query expired sessions
	expiredSessions, err := store.ListByStatus(ctx, session.StatusExpired, 100)
	if err != nil {
		t.Fatalf("ListByStatus(expired) error = %v", err)
	}

	if len(expiredSessions) != 1 {
		t.Errorf("ListByStatus(expired) count = %d, want 1", len(expiredSessions))
	}
}

// TestE2E_ListByTimeRange tests scanning sessions within a time range.
func TestE2E_ListByTimeRange(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now().UTC()
	past := now.Add(-2 * time.Hour)
	future := now.Add(2 * time.Hour)

	// Create sessions at different times
	sess1 := testSession()
	sess1.CreatedAt = now.Add(-3 * time.Hour) // Before range
	sess2 := testSession()
	sess2.CreatedAt = now.Add(-1 * time.Hour) // In range
	sess3 := testSession()
	sess3.CreatedAt = now // In range

	if err := store.Create(ctx, sess1); err != nil {
		t.Fatalf("Create() sess1 error = %v", err)
	}
	if err := store.Create(ctx, sess2); err != nil {
		t.Fatalf("Create() sess2 error = %v", err)
	}
	if err := store.Create(ctx, sess3); err != nil {
		t.Fatalf("Create() sess3 error = %v", err)
	}

	// Query by time range (past to future)
	sessions, err := store.ListByTimeRange(ctx, past, future, 100)
	if err != nil {
		t.Fatalf("ListByTimeRange() error = %v", err)
	}

	// Should return 2 sessions (sess2 and sess3)
	if len(sessions) != 2 {
		t.Errorf("ListByTimeRange() count = %d, want 2", len(sessions))
	}

	// Verify sessions are within time range
	for _, s := range sessions {
		if s.CreatedAt.Before(past) || s.CreatedAt.After(future) {
			t.Errorf("ListByTimeRange() returned session with CreatedAt = %v, want between %v and %v",
				s.CreatedAt, past, future)
		}
	}
}

// TestE2E_GetBySourceIdentity tests finding session by source identity.
func TestE2E_GetBySourceIdentity(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	sourceIdentity := "sentinel:alice:direct:" + session.NewSessionID()[:8]

	// Create session with specific source identity
	sess := testSession()
	sess.SourceIdentity = sourceIdentity

	if err := store.Create(ctx, sess); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Find by source identity
	found, err := store.GetBySourceIdentity(ctx, sourceIdentity)
	if err != nil {
		t.Fatalf("GetBySourceIdentity() error = %v", err)
	}

	if found == nil {
		t.Fatal("GetBySourceIdentity() returned nil, want session")
	}

	if found.ID != sess.ID {
		t.Errorf("GetBySourceIdentity() ID = %v, want %v", found.ID, sess.ID)
	}
	if found.SourceIdentity != sourceIdentity {
		t.Errorf("GetBySourceIdentity() SourceIdentity = %v, want %v", found.SourceIdentity, sourceIdentity)
	}
}

// TestE2E_GetBySourceIdentityNotFound tests GetBySourceIdentity when not found.
func TestE2E_GetBySourceIdentityNotFound(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	found, err := store.GetBySourceIdentity(ctx, "nonexistent:source:identity")
	if err != nil {
		t.Fatalf("GetBySourceIdentity() error = %v, want nil", err)
	}

	if found != nil {
		t.Error("GetBySourceIdentity() returned session, want nil for not found")
	}
}
