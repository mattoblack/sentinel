package session_test

import (
	"context"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/session"
)

// TestE2E_ListByStatus_AllStatuses tests listing sessions by status for all status types.
// Validates TEST-16 (session list/export filtering).
func TestE2E_ListByStatus_AllStatuses(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create sessions with different statuses
	activeSession := testSession()
	activeSession.Status = session.StatusActive

	revokedSession := testSession()
	revokedSession.Status = session.StatusRevoked
	revokedSession.RevokedBy = "admin"
	revokedSession.RevokedReason = "test"

	expiredSession := testSession()
	expiredSession.Status = session.StatusExpired

	for _, sess := range []*session.ServerSession{activeSession, revokedSession, expiredSession} {
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("Create failed for %s: %v", sess.ID, err)
		}
	}

	// Wait for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// Test active status
	activeSessions, err := store.ListByStatus(ctx, session.StatusActive, 0)
	if err != nil {
		t.Fatalf("ListByStatus(active) failed: %v", err)
	}
	if len(activeSessions) == 0 {
		t.Error("expected at least 1 active session, got 0")
	}
	foundActive := false
	for _, s := range activeSessions {
		if s.ID == activeSession.ID {
			foundActive = true
		}
		if s.Status != session.StatusActive {
			t.Errorf("ListByStatus(active) returned non-active session: %s", s.Status)
		}
	}
	if !foundActive {
		t.Error("active session not found in ListByStatus(active) results")
	}

	// Test revoked status
	revokedSessions, err := store.ListByStatus(ctx, session.StatusRevoked, 0)
	if err != nil {
		t.Fatalf("ListByStatus(revoked) failed: %v", err)
	}
	if len(revokedSessions) == 0 {
		t.Error("expected at least 1 revoked session, got 0")
	}
	foundRevoked := false
	for _, s := range revokedSessions {
		if s.ID == revokedSession.ID {
			foundRevoked = true
		}
		if s.Status != session.StatusRevoked {
			t.Errorf("ListByStatus(revoked) returned non-revoked session: %s", s.Status)
		}
	}
	if !foundRevoked {
		t.Error("revoked session not found in ListByStatus(revoked) results")
	}

	// Test expired status
	expiredSessions, err := store.ListByStatus(ctx, session.StatusExpired, 0)
	if err != nil {
		t.Fatalf("ListByStatus(expired) failed: %v", err)
	}
	if len(expiredSessions) == 0 {
		t.Error("expected at least 1 expired session, got 0")
	}
	foundExpired := false
	for _, s := range expiredSessions {
		if s.ID == expiredSession.ID {
			foundExpired = true
		}
		if s.Status != session.StatusExpired {
			t.Errorf("ListByStatus(expired) returned non-expired session: %s", s.Status)
		}
	}
	if !foundExpired {
		t.Error("expired session not found in ListByStatus(expired) results")
	}
}

// TestE2E_ListByStatus_EmptyResults tests that listing a status with no sessions returns empty slice.
func TestE2E_ListByStatus_EmptyResults(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create only active sessions
	sess := testSession()
	sess.Status = session.StatusActive
	if err := store.Create(ctx, sess); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Wait for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// Query for revoked sessions (should be empty)
	revokedSessions, err := store.ListByStatus(ctx, session.StatusRevoked, 0)
	if err != nil {
		t.Fatalf("ListByStatus(revoked) failed: %v", err)
	}
	if revokedSessions == nil {
		t.Error("expected empty slice, got nil")
	}
	if len(revokedSessions) != 0 {
		t.Errorf("expected 0 revoked sessions, got %d", len(revokedSessions))
	}
}

// TestE2E_ListByUser_MultipleUsers tests listing sessions by user with multiple users.
// Validates that only the target user's sessions are returned.
func TestE2E_ListByUser_MultipleUsers(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create sessions for different users
	alice1 := testSession()
	alice1.User = "alice"
	alice2 := testSession()
	alice2.User = "alice"

	bob1 := testSession()
	bob1.User = "bob"

	for _, sess := range []*session.ServerSession{alice1, alice2, bob1} {
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("Create failed for %s: %v", sess.ID, err)
		}
	}

	// Wait for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// List Alice's sessions
	aliceSessions, err := store.ListByUser(ctx, "alice", 0)
	if err != nil {
		t.Fatalf("ListByUser(alice) failed: %v", err)
	}
	if len(aliceSessions) != 2 {
		t.Errorf("expected 2 sessions for alice, got %d", len(aliceSessions))
	}
	for _, s := range aliceSessions {
		if s.User != "alice" {
			t.Errorf("ListByUser(alice) returned session for user %s", s.User)
		}
	}

	// List Bob's sessions
	bobSessions, err := store.ListByUser(ctx, "bob", 0)
	if err != nil {
		t.Fatalf("ListByUser(bob) failed: %v", err)
	}
	if len(bobSessions) != 1 {
		t.Errorf("expected 1 session for bob, got %d", len(bobSessions))
	}
	if bobSessions[0].User != "bob" {
		t.Errorf("ListByUser(bob) returned session for user %s", bobSessions[0].User)
	}
}

// TestE2E_ListByUser_LimitRespected tests that the limit parameter is respected.
func TestE2E_ListByUser_LimitRespected(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create multiple sessions for the same user
	user := "charlie"
	for i := 0; i < 5; i++ {
		sess := testSession()
		sess.User = user
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("Create failed: %v", err)
		}
		// Small delay to ensure different created_at timestamps
		time.Sleep(10 * time.Millisecond)
	}

	// Wait for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// List with limit of 3
	sessions, err := store.ListByUser(ctx, user, 3)
	if err != nil {
		t.Fatalf("ListByUser failed: %v", err)
	}
	if len(sessions) > 3 {
		t.Errorf("limit not respected: expected max 3 sessions, got %d", len(sessions))
	}

	// Verify all returned sessions are for the correct user
	for _, s := range sessions {
		if s.User != user {
			t.Errorf("wrong user in results: expected %s, got %s", user, s.User)
		}
	}
}

// TestE2E_ListByProfile_MultipleProfiles tests listing sessions by profile.
func TestE2E_ListByProfile_MultipleProfiles(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create sessions for different profiles
	prod1 := testSession()
	prod1.Profile = "production"
	prod2 := testSession()
	prod2.Profile = "production"

	dev1 := testSession()
	dev1.Profile = "development"

	for _, sess := range []*session.ServerSession{prod1, prod2, dev1} {
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("Create failed for %s: %v", sess.ID, err)
		}
	}

	// Wait for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// List production sessions
	prodSessions, err := store.ListByProfile(ctx, "production", 0)
	if err != nil {
		t.Fatalf("ListByProfile(production) failed: %v", err)
	}
	if len(prodSessions) != 2 {
		t.Errorf("expected 2 sessions for production, got %d", len(prodSessions))
	}
	for _, s := range prodSessions {
		if s.Profile != "production" {
			t.Errorf("ListByProfile(production) returned session for profile %s", s.Profile)
		}
	}

	// List development sessions
	devSessions, err := store.ListByProfile(ctx, "development", 0)
	if err != nil {
		t.Fatalf("ListByProfile(development) failed: %v", err)
	}
	if len(devSessions) != 1 {
		t.Errorf("expected 1 session for development, got %d", len(devSessions))
	}
	if devSessions[0].Profile != "development" {
		t.Errorf("ListByProfile(development) returned session for profile %s", devSessions[0].Profile)
	}
}

// TestE2E_ListByTimeRange_FiltersByCreatedAt tests time range filtering.
// Uses CreatedAt-based filtering (not TTL expiration).
func TestE2E_ListByTimeRange_FiltersByCreatedAt(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now().UTC()

	// Create sessions with different CreatedAt times
	oldSession := testSession()
	oldSession.CreatedAt = now.Add(-2 * time.Hour)
	oldSession.UpdatedAt = oldSession.CreatedAt

	recentSession := testSession()
	recentSession.CreatedAt = now.Add(-30 * time.Minute)
	recentSession.UpdatedAt = recentSession.CreatedAt

	newerSession := testSession()
	newerSession.CreatedAt = now.Add(-10 * time.Minute)
	newerSession.UpdatedAt = newerSession.CreatedAt

	for _, sess := range []*session.ServerSession{oldSession, recentSession, newerSession} {
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("Create failed for %s: %v", sess.ID, err)
		}
	}

	// Query for sessions created in the last hour
	startTime := now.Add(-1 * time.Hour)
	endTime := now.Add(1 * time.Minute) // slight buffer for test execution time

	sessions, err := store.ListByTimeRange(ctx, startTime, endTime, 0)
	if err != nil {
		t.Fatalf("ListByTimeRange failed: %v", err)
	}

	// Should find recentSession and newerSession, but not oldSession
	if len(sessions) < 2 {
		t.Errorf("expected at least 2 sessions in time range, got %d", len(sessions))
	}

	foundRecent := false
	foundNewer := false
	foundOld := false
	for _, s := range sessions {
		if s.ID == recentSession.ID {
			foundRecent = true
		}
		if s.ID == newerSession.ID {
			foundNewer = true
		}
		if s.ID == oldSession.ID {
			foundOld = true
		}
	}

	if !foundRecent {
		t.Error("recent session not found in time range results")
	}
	if !foundNewer {
		t.Error("newer session not found in time range results")
	}
	if foundOld {
		t.Error("old session incorrectly included in time range results")
	}
}

// TestE2E_ListByTimeRange_EmptyRange tests that an empty time range returns empty results.
func TestE2E_ListByTimeRange_EmptyRange(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create a session with current time
	sess := testSession()
	if err := store.Create(ctx, sess); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Query for a time range that doesn't include the session
	now := time.Now().UTC()
	startTime := now.Add(-48 * time.Hour)
	endTime := now.Add(-24 * time.Hour)

	sessions, err := store.ListByTimeRange(ctx, startTime, endTime, 0)
	if err != nil {
		t.Fatalf("ListByTimeRange failed: %v", err)
	}

	// Should not find the session
	for _, s := range sessions {
		if s.ID == sess.ID {
			t.Error("session incorrectly included in empty time range")
		}
	}
}

// TestE2E_Listing_CombinedFilters tests combining client-side filters.
// DynamoDB queries use GSIs, then client-side filtering can narrow results.
// This tests querying by status then filtering by user client-side.
func TestE2E_Listing_CombinedFilters(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create active sessions for different users
	aliceActive := testSession()
	aliceActive.User = "alice"
	aliceActive.Status = session.StatusActive

	bobActive := testSession()
	bobActive.User = "bob"
	bobActive.Status = session.StatusActive

	// Create a revoked session for alice (should be excluded by status filter)
	aliceRevoked := testSession()
	aliceRevoked.User = "alice"
	aliceRevoked.Status = session.StatusRevoked
	aliceRevoked.RevokedBy = "admin"
	aliceRevoked.RevokedReason = "test"

	for _, sess := range []*session.ServerSession{aliceActive, bobActive, aliceRevoked} {
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("Create failed for %s: %v", sess.ID, err)
		}
	}

	// Wait for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// Query by status (active), then filter client-side by user (alice)
	activeSessions, err := store.ListByStatus(ctx, session.StatusActive, 0)
	if err != nil {
		t.Fatalf("ListByStatus failed: %v", err)
	}

	// Client-side filter for alice
	var aliceActiveSessions []*session.ServerSession
	for _, s := range activeSessions {
		if s.User == "alice" {
			aliceActiveSessions = append(aliceActiveSessions, s)
		}
	}

	// Should find exactly aliceActive
	if len(aliceActiveSessions) != 1 {
		t.Errorf("expected 1 active session for alice, got %d", len(aliceActiveSessions))
	}
	if len(aliceActiveSessions) > 0 && aliceActiveSessions[0].ID != aliceActive.ID {
		t.Error("wrong session returned for combined filter")
	}

	// Verify aliceRevoked was excluded by status filter
	for _, s := range activeSessions {
		if s.ID == aliceRevoked.ID {
			t.Error("revoked session incorrectly included in active results")
		}
	}
}

// TestE2E_Listing_ApplicationExpiration tests that application-level expiration
// is based on status field, not DynamoDB TTL deletion.
// This validates TEST-19 (session expiration/cleanup).
func TestE2E_Listing_ApplicationExpiration(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	now := time.Now().UTC()

	// Create an expired session (status = expired, but still exists in DynamoDB)
	expiredSess := testSession()
	expiredSess.Status = session.StatusExpired
	expiredSess.ExpiresAt = now.Add(-10 * time.Minute) // already past expiration

	// Create an active session that's technically past ExpiresAt but status is still active
	// (hasn't been marked expired yet by background process)
	activeSess := testSession()
	activeSess.Status = session.StatusActive
	activeSess.ExpiresAt = now.Add(-5 * time.Minute)

	for _, sess := range []*session.ServerSession{expiredSess, activeSess} {
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("Create failed for %s: %v", sess.ID, err)
		}
	}

	// Wait for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// Application-level expiration: query by status = expired
	expiredSessions, err := store.ListByStatus(ctx, session.StatusExpired, 0)
	if err != nil {
		t.Fatalf("ListByStatus(expired) failed: %v", err)
	}

	// Should find expiredSess
	foundExpired := false
	for _, s := range expiredSessions {
		if s.ID == expiredSess.ID {
			foundExpired = true
		}
		if s.Status != session.StatusExpired {
			t.Errorf("non-expired session in expired results: %s", s.Status)
		}
	}
	if !foundExpired {
		t.Error("expired session not found in ListByStatus(expired)")
	}

	// Query by status = active should find activeSess (even though ExpiresAt is past)
	// This demonstrates that status field controls application behavior, not ExpiresAt
	activeSessions, err := store.ListByStatus(ctx, session.StatusActive, 0)
	if err != nil {
		t.Fatalf("ListByStatus(active) failed: %v", err)
	}

	foundActive := false
	for _, s := range activeSessions {
		if s.ID == activeSess.ID {
			foundActive = true
		}
	}
	if !foundActive {
		t.Error("active session (past ExpiresAt) not found in ListByStatus(active)")
	}
}

// TestE2E_Listing_OrderByCreatedAtDesc tests that sessions are ordered by created_at descending.
// All GSI queries should return newest sessions first.
func TestE2E_Listing_OrderByCreatedAtDesc(t *testing.T) {
	skipIfNoAWS(t)
	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	user := "ordering-test-user"

	// Create sessions with different timestamps (oldest to newest)
	sess1 := testSession()
	sess1.User = user
	sess1.CreatedAt = time.Now().UTC().Add(-30 * time.Minute)
	sess1.UpdatedAt = sess1.CreatedAt

	sess2 := testSession()
	sess2.User = user
	sess2.CreatedAt = time.Now().UTC().Add(-20 * time.Minute)
	sess2.UpdatedAt = sess2.CreatedAt

	sess3 := testSession()
	sess3.User = user
	sess3.CreatedAt = time.Now().UTC().Add(-10 * time.Minute)
	sess3.UpdatedAt = sess3.CreatedAt

	for _, sess := range []*session.ServerSession{sess1, sess2, sess3} {
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("Create failed for %s: %v", sess.ID, err)
		}
		// Small delay to ensure different timestamps if clock precision is low
		time.Sleep(10 * time.Millisecond)
	}

	// Wait for GSI eventual consistency
	time.Sleep(200 * time.Millisecond)

	// Query by user
	sessions, err := store.ListByUser(ctx, user, 0)
	if err != nil {
		t.Fatalf("ListByUser failed: %v", err)
	}

	if len(sessions) != 3 {
		t.Fatalf("expected 3 sessions, got %d", len(sessions))
	}

	// Verify descending order: sess3 (newest), sess2, sess1 (oldest)
	if sessions[0].ID != sess3.ID {
		t.Errorf("first session should be newest (sess3), got %s", sessions[0].ID)
	}
	if sessions[1].ID != sess2.ID {
		t.Errorf("second session should be sess2, got %s", sessions[1].ID)
	}
	if sessions[2].ID != sess1.ID {
		t.Errorf("third session should be oldest (sess1), got %s", sessions[2].ID)
	}

	// Verify CreatedAt timestamps are in descending order
	for i := 0; i < len(sessions)-1; i++ {
		if sessions[i].CreatedAt.Before(sessions[i+1].CreatedAt) {
			t.Errorf("sessions not in descending order by CreatedAt: %v before %v",
				sessions[i].CreatedAt, sessions[i+1].CreatedAt)
		}
	}
}
