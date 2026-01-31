package session_test

import (
	"context"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/session"
)

// TestE2E_ListByDeviceID_SingleDevice tests querying sessions for a single device.
func TestE2E_ListByDeviceID_SingleDevice(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create test sessions with device ID
	deviceID := "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"
	sess1 := testSessionWithDevice()
	sess1.DeviceID = deviceID
	sess1.User = "alice"

	sess2 := testSessionWithDevice()
	sess2.DeviceID = deviceID
	sess2.User = "alice"
	sess2.Profile = "staging"

	if err := store.Create(ctx, sess1); err != nil {
		t.Fatalf("failed to create session 1: %v", err)
	}
	if err := store.Create(ctx, sess2); err != nil {
		t.Fatalf("failed to create session 2: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query by device ID
	sessions, err := store.ListByDeviceID(ctx, deviceID, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID failed: %v", err)
	}

	// Verify results
	if len(sessions) != 2 {
		t.Errorf("expected 2 sessions, got %d", len(sessions))
	}

	// Verify all sessions have correct device ID
	for _, s := range sessions {
		if s.DeviceID != deviceID {
			t.Errorf("expected device ID %q, got %q", deviceID, s.DeviceID)
		}
	}
}

// TestE2E_ListByDeviceID_MultipleDevices tests querying sessions across multiple devices.
func TestE2E_ListByDeviceID_MultipleDevices(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create sessions for two different devices
	deviceID1 := "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"
	deviceID2 := "f9e8d7c6b5a4321098765432109876543210fedcba0987654321fedcba098765"

	sess1 := testSessionWithDevice()
	sess1.DeviceID = deviceID1
	sess1.User = "alice"

	sess2 := testSessionWithDevice()
	sess2.DeviceID = deviceID2
	sess2.User = "bob"

	sess3 := testSessionWithDevice()
	sess3.DeviceID = deviceID1
	sess3.User = "alice"
	sess3.Profile = "production"

	if err := store.Create(ctx, sess1); err != nil {
		t.Fatalf("failed to create session 1: %v", err)
	}
	if err := store.Create(ctx, sess2); err != nil {
		t.Fatalf("failed to create session 2: %v", err)
	}
	if err := store.Create(ctx, sess3); err != nil {
		t.Fatalf("failed to create session 3: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query device1 - should get 2 sessions
	sessions1, err := store.ListByDeviceID(ctx, deviceID1, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID for device1 failed: %v", err)
	}
	if len(sessions1) != 2 {
		t.Errorf("expected 2 sessions for device1, got %d", len(sessions1))
	}

	// Query device2 - should get 1 session
	sessions2, err := store.ListByDeviceID(ctx, deviceID2, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID for device2 failed: %v", err)
	}
	if len(sessions2) != 1 {
		t.Errorf("expected 1 session for device2, got %d", len(sessions2))
	}
	if sessions2[0].User != "bob" {
		t.Errorf("expected user bob, got %s", sessions2[0].User)
	}
}

// TestE2E_ListByDeviceID_NoSessions tests querying a device with no sessions.
func TestE2E_ListByDeviceID_NoSessions(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	// Create a session with different device ID
	sess := testSessionWithDevice()
	sess.DeviceID = "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"

	if err := store.Create(ctx, sess); err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query with non-existent device ID
	nonExistentDeviceID := "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	sessions, err := store.ListByDeviceID(ctx, nonExistentDeviceID, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID failed: %v", err)
	}

	// Should return empty slice
	if len(sessions) != 0 {
		t.Errorf("expected 0 sessions, got %d", len(sessions))
	}
}

// TestE2E_ListByDeviceID_StatusFilter tests filtering by status after device query.
func TestE2E_ListByDeviceID_StatusFilter(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	deviceID := "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"

	// Create sessions with different statuses
	sessActive := testSessionWithDevice()
	sessActive.DeviceID = deviceID
	sessActive.Status = session.StatusActive

	sessRevoked := testSessionWithDevice()
	sessRevoked.DeviceID = deviceID
	sessRevoked.Status = session.StatusRevoked
	sessRevoked.RevokedBy = "admin"
	sessRevoked.RevokedReason = "security"

	sessExpired := testSessionWithDevice()
	sessExpired.DeviceID = deviceID
	sessExpired.Status = session.StatusExpired
	sessExpired.ExpiresAt = time.Now().Add(-1 * time.Hour)

	if err := store.Create(ctx, sessActive); err != nil {
		t.Fatalf("failed to create active session: %v", err)
	}
	if err := store.Create(ctx, sessRevoked); err != nil {
		t.Fatalf("failed to create revoked session: %v", err)
	}
	if err := store.Create(ctx, sessExpired); err != nil {
		t.Fatalf("failed to create expired session: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query all sessions for device
	allSessions, err := store.ListByDeviceID(ctx, deviceID, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID failed: %v", err)
	}
	if len(allSessions) != 3 {
		t.Errorf("expected 3 total sessions, got %d", len(allSessions))
	}

	// Filter to active only (application-level filtering, not GSI)
	activeCount := 0
	for _, s := range allSessions {
		if s.Status == session.StatusActive {
			activeCount++
		}
	}
	if activeCount != 1 {
		t.Errorf("expected 1 active session, got %d", activeCount)
	}
}

// TestE2E_DeviceAggregation_MultiUserAnomaly tests detecting multiple users from same device.
func TestE2E_DeviceAggregation_MultiUserAnomaly(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	deviceID := "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"

	// Create sessions from multiple users on same device
	sess1 := testSessionWithDevice()
	sess1.DeviceID = deviceID
	sess1.User = "alice"
	sess1.Profile = "dev"

	sess2 := testSessionWithDevice()
	sess2.DeviceID = deviceID
	sess2.User = "bob"
	sess2.Profile = "staging"

	sess3 := testSessionWithDevice()
	sess3.DeviceID = deviceID
	sess3.User = "charlie"
	sess3.Profile = "production"

	if err := store.Create(ctx, sess1); err != nil {
		t.Fatalf("failed to create session 1: %v", err)
	}
	if err := store.Create(ctx, sess2); err != nil {
		t.Fatalf("failed to create session 2: %v", err)
	}
	if err := store.Create(ctx, sess3); err != nil {
		t.Fatalf("failed to create session 3: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query sessions for device
	sessions, err := store.ListByDeviceID(ctx, deviceID, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID failed: %v", err)
	}

	// Aggregate users
	users := make(map[string]bool)
	for _, s := range sessions {
		users[s.User] = true
	}

	// Verify multi-user anomaly input
	if len(users) != 3 {
		t.Errorf("expected 3 unique users (multi-user anomaly), got %d", len(users))
	}
	expectedUsers := map[string]bool{"alice": true, "bob": true, "charlie": true}
	for user := range expectedUsers {
		if !users[user] {
			t.Errorf("expected user %q in results", user)
		}
	}
}

// TestE2E_DeviceAggregation_HighProfileCount tests detecting high profile count from device.
func TestE2E_DeviceAggregation_HighProfileCount(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	deviceID := "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"

	// Create sessions with 6 different profiles (threshold is 5)
	profiles := []string{"profile1", "profile2", "profile3", "profile4", "profile5", "profile6"}
	for _, profile := range profiles {
		sess := testSessionWithDevice()
		sess.DeviceID = deviceID
		sess.User = "alice"
		sess.Profile = profile

		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("failed to create session for %s: %v", profile, err)
		}
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query sessions for device
	sessions, err := store.ListByDeviceID(ctx, deviceID, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID failed: %v", err)
	}

	// Aggregate profiles
	profileSet := make(map[string]bool)
	for _, s := range sessions {
		profileSet[s.Profile] = true
	}

	// Verify high profile count
	if len(profileSet) != 6 {
		t.Errorf("expected 6 unique profiles (high-profile-count anomaly input), got %d", len(profileSet))
	}
}

// TestE2E_DeviceAggregation_SessionCount tests counting sessions per device.
func TestE2E_DeviceAggregation_SessionCount(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	deviceID1 := "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"
	deviceID2 := "f9e8d7c6b5a4321098765432109876543210fedcba0987654321fedcba098765"

	// Create 3 sessions for device1
	for i := 0; i < 3; i++ {
		sess := testSessionWithDevice()
		sess.DeviceID = deviceID1
		sess.User = "alice"
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("failed to create session %d for device1: %v", i, err)
		}
	}

	// Create 5 sessions for device2
	for i := 0; i < 5; i++ {
		sess := testSessionWithDevice()
		sess.DeviceID = deviceID2
		sess.User = "bob"
		if err := store.Create(ctx, sess); err != nil {
			t.Fatalf("failed to create session %d for device2: %v", i, err)
		}
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query device1 - should get 3 sessions
	sessions1, err := store.ListByDeviceID(ctx, deviceID1, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID for device1 failed: %v", err)
	}
	if len(sessions1) != 3 {
		t.Errorf("expected 3 sessions for device1, got %d", len(sessions1))
	}

	// Query device2 - should get 5 sessions
	sessions2, err := store.ListByDeviceID(ctx, deviceID2, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID for device2 failed: %v", err)
	}
	if len(sessions2) != 5 {
		t.Errorf("expected 5 sessions for device2, got %d", len(sessions2))
	}
}

// TestE2E_DeviceAggregation_NoDeviceID tests filtering out sessions without device ID.
func TestE2E_DeviceAggregation_NoDeviceID(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestSessionTable(t, ctx)
	store := session.NewDynamoDBStore(cfg, tableName)

	deviceID := "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"

	// Create sessions: some with device ID, some without
	sessWithDevice := testSessionWithDevice()
	sessWithDevice.DeviceID = deviceID
	sessWithDevice.User = "alice"

	sessWithoutDevice := testSession()
	sessWithoutDevice.DeviceID = ""
	sessWithoutDevice.User = "bob"

	if err := store.Create(ctx, sessWithDevice); err != nil {
		t.Fatalf("failed to create session with device: %v", err)
	}
	if err := store.Create(ctx, sessWithoutDevice); err != nil {
		t.Fatalf("failed to create session without device: %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query by device ID - should only get session with device
	sessions, err := store.ListByDeviceID(ctx, deviceID, 100)
	if err != nil {
		t.Fatalf("ListByDeviceID failed: %v", err)
	}

	if len(sessions) != 1 {
		t.Errorf("expected 1 session (only with device ID), got %d", len(sessions))
	}
	if sessions[0].User != "alice" {
		t.Errorf("expected user alice, got %s", sessions[0].User)
	}

	// Query all active sessions - should include session without device
	allActive, err := store.ListByStatus(ctx, session.StatusActive, 100)
	if err != nil {
		t.Fatalf("ListByStatus failed: %v", err)
	}

	// Filter by having/not having device ID
	withDeviceCount := 0
	withoutDeviceCount := 0
	for _, s := range allActive {
		if s.DeviceID != "" {
			withDeviceCount++
		} else {
			withoutDeviceCount++
		}
	}

	if withDeviceCount != 1 {
		t.Errorf("expected 1 session with device ID, got %d", withDeviceCount)
	}
	if withoutDeviceCount != 1 {
		t.Errorf("expected 1 session without device ID, got %d", withoutDeviceCount)
	}
}
