package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/byteness/aws-vault/v7/logging"
)

// verifyLogsTestKey is exactly 32 bytes (matches MinKeyLength)
var verifyLogsTestKey = []byte("01234567890123456789012345678901")

// createSignedLogFile creates a temporary log file with signed JSON Lines entries.
func createSignedLogFile(t *testing.T, entries []map[string]interface{}, config *logging.SignatureConfig) string {
	t.Helper()

	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "test.log")

	f, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("failed to create log file: %v", err)
	}
	defer f.Close()

	for _, entry := range entries {
		signed, err := logging.NewSignedEntry(entry, config)
		if err != nil {
			t.Fatalf("failed to sign entry: %v", err)
		}
		data, err := json.Marshal(signed)
		if err != nil {
			t.Fatalf("failed to marshal signed entry: %v", err)
		}
		f.Write(data)
		f.Write([]byte("\n"))
	}

	return logPath
}

// verifyLogFile reads and verifies all signed entries in a log file.
// Returns (verified count, invalid count, parse error count, error).
func verifyLogFile(t *testing.T, logPath string, key []byte) (verified, invalid, parseErrors int, err error) {
	t.Helper()

	data, err := os.ReadFile(logPath)
	if err != nil {
		return 0, 0, 0, err
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var entry logging.SignedEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			parseErrors++
			continue
		}

		if entry.Signature == "" {
			parseErrors++
			continue
		}

		valid, err := entry.Verify(key)
		if err != nil {
			parseErrors++
			continue
		}

		if valid {
			verified++
		} else {
			invalid++
		}
	}

	return verified, invalid, parseErrors, nil
}

// TestE2E_VerifyLogs_ValidSignatures tests verification of a log file with all valid signatures.
func TestE2E_VerifyLogs_ValidSignatures(t *testing.T) {
	config := &logging.SignatureConfig{
		KeyID:     "test-key-1",
		SecretKey: verifyLogsTestKey,
	}

	entries := []map[string]interface{}{
		{"action": "login", "user": "alice", "timestamp": "2026-01-31T10:00:00Z"},
		{"action": "assume_role", "user": "bob", "role": "production"},
		{"action": "access_resource", "resource": "secrets/api-key", "user": "charlie"},
	}

	logPath := createSignedLogFile(t, entries, config)

	verified, invalid, parseErrors, err := verifyLogFile(t, logPath, verifyLogsTestKey)
	if err != nil {
		t.Fatalf("verifyLogFile error: %v", err)
	}

	if verified != 3 {
		t.Errorf("verified = %d, want 3", verified)
	}
	if invalid != 0 {
		t.Errorf("invalid = %d, want 0", invalid)
	}
	if parseErrors != 0 {
		t.Errorf("parseErrors = %d, want 0", parseErrors)
	}
}

// TestE2E_VerifyLogs_TamperedContent tests detection of tampered entry content.
func TestE2E_VerifyLogs_TamperedContent(t *testing.T) {
	config := &logging.SignatureConfig{
		KeyID:     "test-key-1",
		SecretKey: verifyLogsTestKey,
	}

	entries := []map[string]interface{}{
		{"action": "login", "user": "alice"},
		{"action": "logout", "user": "bob"},
	}

	logPath := createSignedLogFile(t, entries, config)

	// Tamper with the log file - replace "alice" with "hacker"
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read log file: %v", err)
	}

	tampered := strings.Replace(string(data), "alice", "hacker", 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0644); err != nil {
		t.Fatalf("failed to write tampered log: %v", err)
	}

	verified, invalid, parseErrors, err := verifyLogFile(t, logPath, verifyLogsTestKey)
	if err != nil {
		t.Fatalf("verifyLogFile error: %v", err)
	}

	// First entry should fail (tampered), second should succeed
	if verified != 1 {
		t.Errorf("verified = %d, want 1 (only untampered entry)", verified)
	}
	if invalid != 1 {
		t.Errorf("invalid = %d, want 1 (tampered entry)", invalid)
	}
	if parseErrors != 0 {
		t.Errorf("parseErrors = %d, want 0", parseErrors)
	}
}

// TestE2E_VerifyLogs_MissingSignature tests detection of entries without signatures.
func TestE2E_VerifyLogs_MissingSignature(t *testing.T) {
	config := &logging.SignatureConfig{
		KeyID:     "test-key-1",
		SecretKey: verifyLogsTestKey,
	}

	// Create one valid entry
	entries := []map[string]interface{}{
		{"action": "valid", "user": "alice"},
	}
	logPath := createSignedLogFile(t, entries, config)

	// Append an entry without signature
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatalf("failed to open log file: %v", err)
	}
	defer f.Close()

	unsignedEntry := map[string]interface{}{
		"entry":     json.RawMessage(`{"action":"unsigned","user":"bob"}`),
		"key_id":    "test-key-1",
		"timestamp": "2026-01-31T10:00:00Z",
		// signature field missing
	}
	data, _ := json.Marshal(unsignedEntry)
	f.Write(data)
	f.Write([]byte("\n"))

	verified, invalid, parseErrors, err := verifyLogFile(t, logPath, verifyLogsTestKey)
	if err != nil {
		t.Fatalf("verifyLogFile error: %v", err)
	}

	// First entry valid, second has missing signature (parse error)
	if verified != 1 {
		t.Errorf("verified = %d, want 1", verified)
	}
	if invalid != 0 {
		t.Errorf("invalid = %d, want 0", invalid)
	}
	if parseErrors != 1 {
		t.Errorf("parseErrors = %d, want 1 (missing signature)", parseErrors)
	}
}

// TestE2E_VerifyLogs_WrongKey tests that verification fails with the wrong key.
func TestE2E_VerifyLogs_WrongKey(t *testing.T) {
	config := &logging.SignatureConfig{
		KeyID:     "test-key-1",
		SecretKey: verifyLogsTestKey,
	}

	entries := []map[string]interface{}{
		{"action": "login", "user": "alice"},
		{"action": "logout", "user": "bob"},
	}

	logPath := createSignedLogFile(t, entries, config)

	// Verify with a different key
	wrongKey := []byte("wrong-key-wrong-key-wrong-key-!!")
	if len(wrongKey) != 32 {
		t.Fatalf("wrongKey length = %d, want 32", len(wrongKey))
	}

	verified, invalid, parseErrors, err := verifyLogFile(t, logPath, wrongKey)
	if err != nil {
		t.Fatalf("verifyLogFile error: %v", err)
	}

	// All entries should fail signature verification
	if verified != 0 {
		t.Errorf("verified = %d, want 0 (wrong key)", verified)
	}
	if invalid != 2 {
		t.Errorf("invalid = %d, want 2 (all entries)", invalid)
	}
	if parseErrors != 0 {
		t.Errorf("parseErrors = %d, want 0", parseErrors)
	}
}

// TestE2E_VerifyLogs_EmptyLogFile tests verification of an empty log file.
func TestE2E_VerifyLogs_EmptyLogFile(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "empty.log")

	// Create empty file
	if err := os.WriteFile(logPath, []byte(""), 0644); err != nil {
		t.Fatalf("failed to create empty log: %v", err)
	}

	verified, invalid, parseErrors, err := verifyLogFile(t, logPath, verifyLogsTestKey)
	if err != nil {
		t.Fatalf("verifyLogFile error: %v", err)
	}

	// Empty file should have zero counts
	if verified != 0 {
		t.Errorf("verified = %d, want 0", verified)
	}
	if invalid != 0 {
		t.Errorf("invalid = %d, want 0", invalid)
	}
	if parseErrors != 0 {
		t.Errorf("parseErrors = %d, want 0", parseErrors)
	}
}

// TestE2E_VerifyLogs_MultipleEntryTypes tests verification of different log entry types.
func TestE2E_VerifyLogs_MultipleEntryTypes(t *testing.T) {
	config := &logging.SignatureConfig{
		KeyID:     "test-key-1",
		SecretKey: verifyLogsTestKey,
	}

	// Mix different entry types: decision log, audit log, break-glass log
	entries := []map[string]interface{}{
		{
			"type":      "decision",
			"effect":    "allow",
			"user":      "alice",
			"profile":   "production",
			"timestamp": "2026-01-31T10:00:00Z",
		},
		{
			"type":      "audit",
			"action":    "assume_role",
			"user":      "bob",
			"role_arn":  "arn:aws:iam::123456789012:role/production",
			"timestamp": "2026-01-31T10:05:00Z",
		},
		{
			"type":      "break_glass",
			"user":      "charlie",
			"reason":    "emergency-prod-down",
			"justification": "Production service outage",
			"timestamp": "2026-01-31T10:10:00Z",
		},
		{
			"type":       "compliance",
			"profile":    "production",
			"tracked":    15,
			"untracked":  2,
			"compliance": 88.2,
			"timestamp":  "2026-01-31T10:15:00Z",
		},
	}

	logPath := createSignedLogFile(t, entries, config)

	verified, invalid, parseErrors, err := verifyLogFile(t, logPath, verifyLogsTestKey)
	if err != nil {
		t.Fatalf("verifyLogFile error: %v", err)
	}

	// All entries should verify regardless of type
	if verified != 4 {
		t.Errorf("verified = %d, want 4 (all entry types)", verified)
	}
	if invalid != 0 {
		t.Errorf("invalid = %d, want 0", invalid)
	}
	if parseErrors != 0 {
		t.Errorf("parseErrors = %d, want 0", parseErrors)
	}
}
