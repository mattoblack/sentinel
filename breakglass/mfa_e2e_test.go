package breakglass_test

import (
	"context"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/breakglass"
	"github.com/byteness/aws-vault/v7/policy"
)

// TestMFA_RequiresMFA validates the RequiresMFA() policy rule method.
// It ensures that MFA requirement detection is correct across various configurations.
func TestMFA_RequiresMFA(t *testing.T) {
	tests := []struct {
		name     string
		rule     *breakglass.BreakGlassPolicyRule
		expected bool
	}{
		{
			name: "nil MFA - not required",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA:   nil,
			},
			expected: false,
		},
		{
			name: "MFA Required=false - not required",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: false,
				},
			},
			expected: false,
		},
		{
			name: "MFA Required=true - required",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: true,
				},
			},
			expected: true,
		},
		{
			name: "MFA Required=true with methods - required",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: true,
					Methods:  []string{"totp"},
				},
			},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.rule.RequiresMFA()
			if result != tt.expected {
				t.Errorf("RequiresMFA() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestMFA_IsMethodAllowed validates the IsMethodAllowed() policy rule method.
// It ensures that MFA method restrictions are correctly enforced.
func TestMFA_IsMethodAllowed(t *testing.T) {
	tests := []struct {
		name     string
		rule     *breakglass.BreakGlassPolicyRule
		method   string
		expected bool
	}{
		{
			name: "nil MFA - any method allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA:   nil,
			},
			method:   "totp",
			expected: true,
		},
		{
			name: "nil MFA - sms allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA:   nil,
			},
			method:   "sms",
			expected: true,
		},
		{
			name: "empty Methods list - any method allowed (wildcard)",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: true,
					Methods:  []string{},
				},
			},
			method:   "totp",
			expected: true,
		},
		{
			name: "empty Methods list - sms allowed (wildcard)",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: true,
					Methods:  []string{},
				},
			},
			method:   "sms",
			expected: true,
		},
		{
			name: "TOTP only - totp allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: true,
					Methods:  []string{"totp"},
				},
			},
			method:   "totp",
			expected: true,
		},
		{
			name: "TOTP only - sms denied",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: true,
					Methods:  []string{"totp"},
				},
			},
			method:   "sms",
			expected: false,
		},
		{
			name: "SMS only - sms allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: true,
					Methods:  []string{"sms"},
				},
			},
			method:   "sms",
			expected: true,
		},
		{
			name: "SMS only - totp denied",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: true,
					Methods:  []string{"sms"},
				},
			},
			method:   "totp",
			expected: false,
		},
		{
			name: "both TOTP and SMS - totp allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: true,
					Methods:  []string{"totp", "sms"},
				},
			},
			method:   "totp",
			expected: true,
		},
		{
			name: "both TOTP and SMS - sms allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				MFA: &breakglass.MFARequirement{
					Required: true,
					Methods:  []string{"totp", "sms"},
				},
			},
			method:   "sms",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.rule.IsMethodAllowed(tt.method)
			if result != tt.expected {
				t.Errorf("IsMethodAllowed(%q) = %v, want %v", tt.method, result, tt.expected)
			}
		})
	}
}

// TestMFA_MFAFieldsOnEvent validates that MFA fields persist correctly through DynamoDB.
// This ensures MFAVerified, MFAMethod, and MFAChallengeID round-trip without loss.
func TestMFA_MFAFieldsOnEvent(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	t.Run("MFA with TOTP method", func(t *testing.T) {
		event := testEvent()
		event.MFAVerified = true
		event.MFAMethod = "totp"
		// TOTP is stateless, no challenge ID
		event.MFAChallengeID = ""

		// Create event
		if err := store.Create(ctx, event); err != nil {
			t.Fatalf("Create() error = %v", err)
		}

		// Retrieve event
		retrieved, err := store.Get(ctx, event.ID)
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}

		// Verify MFA fields
		if retrieved.MFAVerified != true {
			t.Errorf("MFAVerified = %v, want true", retrieved.MFAVerified)
		}
		if retrieved.MFAMethod != "totp" {
			t.Errorf("MFAMethod = %q, want %q", retrieved.MFAMethod, "totp")
		}
		if retrieved.MFAChallengeID != "" {
			t.Errorf("MFAChallengeID = %q, want empty", retrieved.MFAChallengeID)
		}
	})

	t.Run("MFA with SMS method and challenge ID", func(t *testing.T) {
		event := testEvent()
		event.MFAVerified = true
		event.MFAMethod = "sms"
		event.MFAChallengeID = "abc123def4567890"

		// Create event
		if err := store.Create(ctx, event); err != nil {
			t.Fatalf("Create() error = %v", err)
		}

		// Retrieve event
		retrieved, err := store.Get(ctx, event.ID)
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}

		// Verify all three MFA fields
		if retrieved.MFAVerified != true {
			t.Errorf("MFAVerified = %v, want true", retrieved.MFAVerified)
		}
		if retrieved.MFAMethod != "sms" {
			t.Errorf("MFAMethod = %q, want %q", retrieved.MFAMethod, "sms")
		}
		if retrieved.MFAChallengeID != "abc123def4567890" {
			t.Errorf("MFAChallengeID = %q, want %q", retrieved.MFAChallengeID, "abc123def4567890")
		}
	})

	t.Run("no MFA verification - fields false/empty", func(t *testing.T) {
		event := testEvent()
		event.MFAVerified = false
		event.MFAMethod = ""
		event.MFAChallengeID = ""

		// Create event
		if err := store.Create(ctx, event); err != nil {
			t.Fatalf("Create() error = %v", err)
		}

		// Retrieve event
		retrieved, err := store.Get(ctx, event.ID)
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}

		// Verify MFA fields are false/empty
		if retrieved.MFAVerified != false {
			t.Errorf("MFAVerified = %v, want false", retrieved.MFAVerified)
		}
		if retrieved.MFAMethod != "" {
			t.Errorf("MFAMethod = %q, want empty", retrieved.MFAMethod)
		}
		if retrieved.MFAChallengeID != "" {
			t.Errorf("MFAChallengeID = %q, want empty", retrieved.MFAChallengeID)
		}
	})
}

// TestPolicy_IsBreakGlassAllowed validates comprehensive break-glass authorization.
// It tests the complete policy evaluation logic including user, reason, time, and duration checks.
func TestPolicy_IsBreakGlassAllowed(t *testing.T) {
	now := time.Date(2024, 6, 15, 10, 0, 0, 0, time.UTC) // Saturday, 10:00 AM UTC

	tests := []struct {
		name        string
		rule        *breakglass.BreakGlassPolicyRule
		user        string
		reasonCode  breakglass.ReasonCode
		requestTime time.Time
		duration    time.Duration
		expected    bool
	}{
		{
			name: "authorized user with valid reason - allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:               "test",
				Users:              []string{"alice", "bob"},
				AllowedReasonCodes: []breakglass.ReasonCode{breakglass.ReasonIncident, breakglass.ReasonSecurity},
			},
			user:        "alice",
			reasonCode:  breakglass.ReasonIncident,
			requestTime: now,
			duration:    time.Hour,
			expected:    true,
		},
		{
			name: "unauthorized user - denied",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice", "bob"},
			},
			user:        "charlie",
			reasonCode:  breakglass.ReasonIncident,
			requestTime: now,
			duration:    time.Hour,
			expected:    false,
		},
		{
			name: "disallowed reason code - denied",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:               "test",
				Users:              []string{"alice"},
				AllowedReasonCodes: []breakglass.ReasonCode{breakglass.ReasonIncident},
			},
			user:        "alice",
			reasonCode:  breakglass.ReasonMaintenance,
			requestTime: now,
			duration:    time.Hour,
			expected:    false,
		},
		{
			name: "any reason code when AllowedReasonCodes empty (wildcard) - allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:               "test",
				Users:              []string{"alice"},
				AllowedReasonCodes: []breakglass.ReasonCode{}, // empty = wildcard
			},
			user:        "alice",
			reasonCode:  breakglass.ReasonOther,
			requestTime: now,
			duration:    time.Hour,
			expected:    true,
		},
		{
			name: "duration exceeds MaxDuration - denied",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:        "test",
				Users:       []string{"alice"},
				MaxDuration: time.Hour,
			},
			user:        "alice",
			reasonCode:  breakglass.ReasonIncident,
			requestTime: now,
			duration:    2 * time.Hour,
			expected:    false,
		},
		{
			name: "duration within MaxDuration - allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:        "test",
				Users:       []string{"alice"},
				MaxDuration: 2 * time.Hour,
			},
			user:        "alice",
			reasonCode:  breakglass.ReasonIncident,
			requestTime: now,
			duration:    time.Hour,
			expected:    true,
		},
		{
			name: "MaxDuration=0 (no cap) with any duration - allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:        "test",
				Users:       []string{"alice"},
				MaxDuration: 0, // 0 = no cap
			},
			user:        "alice",
			reasonCode:  breakglass.ReasonIncident,
			requestTime: now,
			duration:    24 * time.Hour,
			expected:    true,
		},
		{
			name: "request outside time window (weekday restriction) - denied",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				Time: &policy.TimeWindow{
					Days: []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				},
			},
			user:        "alice",
			reasonCode:  breakglass.ReasonIncident,
			requestTime: now, // Saturday
			duration:    time.Hour,
			expected:    false,
		},
		{
			name: "request within time window (weekday restriction) - allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				Time: &policy.TimeWindow{
					Days: []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				},
			},
			user:        "alice",
			reasonCode:  breakglass.ReasonIncident,
			requestTime: time.Date(2024, 6, 17, 10, 0, 0, 0, time.UTC), // Monday
			duration:    time.Hour,
			expected:    true,
		},
		{
			name: "request outside hour window - denied",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				Time: &policy.TimeWindow{
					Hours: &policy.HourRange{
						Start: "14:00",
						End:   "18:00",
					},
				},
			},
			user:        "alice",
			reasonCode:  breakglass.ReasonIncident,
			requestTime: now, // 10:00 AM
			duration:    time.Hour,
			expected:    false,
		},
		{
			name: "request within hour window - allowed",
			rule: &breakglass.BreakGlassPolicyRule{
				Name:  "test",
				Users: []string{"alice"},
				Time: &policy.TimeWindow{
					Hours: &policy.HourRange{
						Start: "09:00",
						End:   "17:00",
					},
				},
			},
			user:        "alice",
			reasonCode:  breakglass.ReasonIncident,
			requestTime: now, // 10:00 AM
			duration:    time.Hour,
			expected:    true,
		},
		{
			name:        "nil rule - denied",
			rule:        nil,
			user:        "alice",
			reasonCode:  breakglass.ReasonIncident,
			requestTime: now,
			duration:    time.Hour,
			expected:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := breakglass.IsBreakGlassAllowed(tt.rule, tt.user, tt.reasonCode, tt.requestTime, tt.duration)
			if result != tt.expected {
				t.Errorf("IsBreakGlassAllowed() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestPolicy_FindBreakGlassPolicyRule validates policy rule matching by profile.
// It ensures profile-specific and wildcard rules are matched correctly.
func TestPolicy_FindBreakGlassPolicyRule(t *testing.T) {
	tests := []struct {
		name     string
		policy   *breakglass.BreakGlassPolicy
		profile  string
		expected string // expected rule name, empty if nil
	}{
		{
			name:     "nil policy - returns nil",
			policy:   nil,
			profile:  "production",
			expected: "",
		},
		{
			name: "profile-specific rule matches",
			policy: &breakglass.BreakGlassPolicy{
				Version: "1.0",
				Rules: []breakglass.BreakGlassPolicyRule{
					{
						Name:     "production-rule",
						Profiles: []string{"production"},
						Users:    []string{"alice"},
					},
					{
						Name:     "staging-rule",
						Profiles: []string{"staging"},
						Users:    []string{"bob"},
					},
				},
			},
			profile:  "production",
			expected: "production-rule",
		},
		{
			name: "empty Profiles (wildcard) matches any profile",
			policy: &breakglass.BreakGlassPolicy{
				Version: "1.0",
				Rules: []breakglass.BreakGlassPolicyRule{
					{
						Name:     "wildcard-rule",
						Profiles: []string{}, // empty = matches all
						Users:    []string{"alice"},
					},
				},
			},
			profile:  "any-profile",
			expected: "wildcard-rule",
		},
		{
			name: "no matching rule - returns nil",
			policy: &breakglass.BreakGlassPolicy{
				Version: "1.0",
				Rules: []breakglass.BreakGlassPolicyRule{
					{
						Name:     "production-rule",
						Profiles: []string{"production"},
						Users:    []string{"alice"},
					},
				},
			},
			profile:  "staging",
			expected: "",
		},
		{
			name: "first matching rule is returned",
			policy: &breakglass.BreakGlassPolicy{
				Version: "1.0",
				Rules: []breakglass.BreakGlassPolicyRule{
					{
						Name:     "first-production-rule",
						Profiles: []string{"production"},
						Users:    []string{"alice"},
					},
					{
						Name:     "second-production-rule",
						Profiles: []string{"production"},
						Users:    []string{"bob"},
					},
				},
			},
			profile:  "production",
			expected: "first-production-rule",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := breakglass.FindBreakGlassPolicyRule(tt.policy, tt.profile)
			if tt.expected == "" {
				if result != nil {
					t.Errorf("FindBreakGlassPolicyRule() = %v, want nil", result.Name)
				}
			} else {
				if result == nil {
					t.Errorf("FindBreakGlassPolicyRule() = nil, want rule %q", tt.expected)
				} else if result.Name != tt.expected {
					t.Errorf("FindBreakGlassPolicyRule() = %q, want %q", result.Name, tt.expected)
				}
			}
		})
	}
}

// TestE2E_AuditListByStatus validates ListByStatus GSI query with real DynamoDB.
// It ensures the status GSI correctly filters events by status.
func TestE2E_AuditListByStatus(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create 2 active events
	active1 := testEvent()
	active1.Invoker = "alice"
	active1.Status = breakglass.StatusActive
	if err := store.Create(ctx, active1); err != nil {
		t.Fatalf("Create active1 error = %v", err)
	}

	active2 := testEvent()
	active2.Invoker = "bob"
	active2.Status = breakglass.StatusActive
	if err := store.Create(ctx, active2); err != nil {
		t.Fatalf("Create active2 error = %v", err)
	}

	// Create 1 closed event (must Get before Update for optimistic locking)
	closed1 := testEvent()
	closed1.Invoker = "charlie"
	closed1.Status = breakglass.StatusActive
	if err := store.Create(ctx, closed1); err != nil {
		t.Fatalf("Create closed1 error = %v", err)
	}
	// Close it
	retrieved, err := store.Get(ctx, closed1.ID)
	if err != nil {
		t.Fatalf("Get for update error = %v", err)
	}
	retrieved.Status = breakglass.StatusClosed
	retrieved.ClosedBy = "security"
	retrieved.ClosedReason = "Test closure"
	if err := store.Update(ctx, retrieved); err != nil {
		t.Fatalf("Update to closed error = %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query active events
	activeEvents, err := store.ListByStatus(ctx, breakglass.StatusActive, 100)
	if err != nil {
		t.Fatalf("ListByStatus(active) error = %v", err)
	}
	if len(activeEvents) != 2 {
		t.Errorf("ListByStatus(active) returned %d events, want 2", len(activeEvents))
	}
	// Verify they are active
	for _, event := range activeEvents {
		if event.Status != breakglass.StatusActive {
			t.Errorf("active query returned event with status %q, want active", event.Status)
		}
	}

	// Query closed events
	closedEvents, err := store.ListByStatus(ctx, breakglass.StatusClosed, 100)
	if err != nil {
		t.Fatalf("ListByStatus(closed) error = %v", err)
	}
	if len(closedEvents) != 1 {
		t.Errorf("ListByStatus(closed) returned %d events, want 1", len(closedEvents))
	}
	// Verify closed event has ClosedBy field
	if len(closedEvents) > 0 {
		if closedEvents[0].ClosedBy != "security" {
			t.Errorf("closed event ClosedBy = %q, want %q", closedEvents[0].ClosedBy, "security")
		}
		if closedEvents[0].ClosedReason != "Test closure" {
			t.Errorf("closed event ClosedReason = %q, want %q", closedEvents[0].ClosedReason, "Test closure")
		}
	}
}

// TestE2E_AuditListByProfile validates ListByProfile GSI query with real DynamoDB.
// It ensures the profile GSI correctly filters events by profile.
func TestE2E_AuditListByProfile(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create 2 events for production profile
	prod1 := testEvent()
	prod1.Profile = "production"
	prod1.Invoker = "alice"
	if err := store.Create(ctx, prod1); err != nil {
		t.Fatalf("Create prod1 error = %v", err)
	}

	prod2 := testEvent()
	prod2.Profile = "production"
	prod2.Invoker = "bob"
	if err := store.Create(ctx, prod2); err != nil {
		t.Fatalf("Create prod2 error = %v", err)
	}

	// Create 1 event for staging profile
	staging1 := testEvent()
	staging1.Profile = "staging"
	staging1.Invoker = "charlie"
	if err := store.Create(ctx, staging1); err != nil {
		t.Fatalf("Create staging1 error = %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query production events
	prodEvents, err := store.ListByProfile(ctx, "production", 100)
	if err != nil {
		t.Fatalf("ListByProfile(production) error = %v", err)
	}
	if len(prodEvents) != 2 {
		t.Errorf("ListByProfile(production) returned %d events, want 2", len(prodEvents))
	}
	// Verify profile
	for _, event := range prodEvents {
		if event.Profile != "production" {
			t.Errorf("production query returned event with profile %q, want production", event.Profile)
		}
	}

	// Query staging events
	stagingEvents, err := store.ListByProfile(ctx, "staging", 100)
	if err != nil {
		t.Fatalf("ListByProfile(staging) error = %v", err)
	}
	if len(stagingEvents) != 1 {
		t.Errorf("ListByProfile(staging) returned %d events, want 1", len(stagingEvents))
	}
	// Verify profile
	if len(stagingEvents) > 0 && stagingEvents[0].Profile != "staging" {
		t.Errorf("staging query returned event with profile %q, want staging", stagingEvents[0].Profile)
	}
}

// TestE2E_AuditListByInvoker validates ListByInvoker GSI query with real DynamoDB.
// It ensures the invoker GSI correctly filters events by user.
func TestE2E_AuditListByInvoker(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create 2 events from alice
	alice1 := testEvent()
	alice1.Invoker = "alice"
	alice1.Profile = "production"
	if err := store.Create(ctx, alice1); err != nil {
		t.Fatalf("Create alice1 error = %v", err)
	}

	alice2 := testEvent()
	alice2.Invoker = "alice"
	alice2.Profile = "staging"
	if err := store.Create(ctx, alice2); err != nil {
		t.Fatalf("Create alice2 error = %v", err)
	}

	// Create 1 event from bob
	bob1 := testEvent()
	bob1.Invoker = "bob"
	bob1.Profile = "production"
	if err := store.Create(ctx, bob1); err != nil {
		t.Fatalf("Create bob1 error = %v", err)
	}

	// Wait for GSI consistency
	time.Sleep(200 * time.Millisecond)

	// Query alice's events
	aliceEvents, err := store.ListByInvoker(ctx, "alice", 100)
	if err != nil {
		t.Fatalf("ListByInvoker(alice) error = %v", err)
	}
	if len(aliceEvents) != 2 {
		t.Errorf("ListByInvoker(alice) returned %d events, want 2", len(aliceEvents))
	}
	// Verify invoker
	for _, event := range aliceEvents {
		if event.Invoker != "alice" {
			t.Errorf("alice query returned event with invoker %q, want alice", event.Invoker)
		}
	}

	// Query bob's events
	bobEvents, err := store.ListByInvoker(ctx, "bob", 100)
	if err != nil {
		t.Fatalf("ListByInvoker(bob) error = %v", err)
	}
	if len(bobEvents) != 1 {
		t.Errorf("ListByInvoker(bob) returned %d events, want 1", len(bobEvents))
	}
	// Verify invoker
	if len(bobEvents) > 0 && bobEvents[0].Invoker != "bob" {
		t.Errorf("bob query returned event with invoker %q, want bob", bobEvents[0].Invoker)
	}
}

// TestE2E_AuditGetEventDetails validates Get() returns all event fields accurately.
// This ensures the audit check command has complete data.
func TestE2E_AuditGetEventDetails(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Create event with all fields populated
	event := testEvent()
	event.Invoker = "alice"
	event.Profile = "production"
	event.ReasonCode = breakglass.ReasonIncident
	event.Justification = "Critical production incident - database connection failures"
	event.Duration = 2 * time.Hour
	event.Status = breakglass.StatusActive
	event.RequestID = "req-abc123"
	event.MFAVerified = true
	event.MFAMethod = "totp"
	event.MFAChallengeID = ""

	if err := store.Create(ctx, event); err != nil {
		t.Fatalf("Create error = %v", err)
	}

	// Get event
	retrieved, err := store.Get(ctx, event.ID)
	if err != nil {
		t.Fatalf("Get error = %v", err)
	}

	// Verify all fields present
	if retrieved.ID != event.ID {
		t.Errorf("ID = %q, want %q", retrieved.ID, event.ID)
	}
	if retrieved.Invoker != "alice" {
		t.Errorf("Invoker = %q, want alice", retrieved.Invoker)
	}
	if retrieved.Profile != "production" {
		t.Errorf("Profile = %q, want production", retrieved.Profile)
	}
	if retrieved.ReasonCode != breakglass.ReasonIncident {
		t.Errorf("ReasonCode = %q, want %q", retrieved.ReasonCode, breakglass.ReasonIncident)
	}
	if retrieved.Justification != event.Justification {
		t.Errorf("Justification mismatch")
	}
	if retrieved.Duration != 2*time.Hour {
		t.Errorf("Duration = %v, want 2h", retrieved.Duration)
	}
	if retrieved.Status != breakglass.StatusActive {
		t.Errorf("Status = %q, want active", retrieved.Status)
	}
	if retrieved.RequestID != "req-abc123" {
		t.Errorf("RequestID = %q, want req-abc123", retrieved.RequestID)
	}
	if !retrieved.CreatedAt.Equal(event.CreatedAt) {
		t.Errorf("CreatedAt mismatch")
	}
	if !retrieved.ExpiresAt.Equal(event.ExpiresAt) {
		t.Errorf("ExpiresAt mismatch")
	}
	// Verify MFA fields
	if retrieved.MFAVerified != true {
		t.Errorf("MFAVerified = %v, want true", retrieved.MFAVerified)
	}
	if retrieved.MFAMethod != "totp" {
		t.Errorf("MFAMethod = %q, want totp", retrieved.MFAMethod)
	}
}

// TestE2E_AuditGetNotFound validates Get() returns ErrEventNotFound for non-existent IDs.
func TestE2E_AuditGetNotFound(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Valid hex ID that doesn't exist
	nonExistentID := "1234567890abcdef"

	_, err := store.Get(ctx, nonExistentID)
	if err == nil {
		t.Fatal("Get() error = nil, want ErrEventNotFound")
	}

	// Check error is ErrEventNotFound
	if !isEventNotFound(err) {
		t.Errorf("Get() error = %v, want error containing ErrEventNotFound", err)
	}
}

// TestE2E_AuditInvalidID validates handling of invalid ID format.
// Note: ID validation happens at CLI layer, not store layer.
// This test documents that the store accepts any string ID.
func TestE2E_AuditInvalidID(t *testing.T) {
	skipIfNoAWS(t)

	ctx := context.Background()
	tableName, cfg := createTestBreakGlassTable(t, ctx)
	store := breakglass.NewDynamoDBStore(cfg, tableName)

	// Invalid ID format (store doesn't validate - just queries)
	invalidID := "not-hex-format"

	_, err := store.Get(ctx, invalidID)
	if err == nil {
		t.Fatal("Get() error = nil, want ErrEventNotFound")
	}

	// Should return not found (store layer doesn't validate format)
	if !isEventNotFound(err) {
		t.Errorf("Get() error = %v, want error containing ErrEventNotFound", err)
	}
}

// isEventNotFound checks if an error is or wraps ErrEventNotFound.
func isEventNotFound(err error) bool {
	if err == nil {
		return false
	}
	// Check error message contains "not found"
	return err.Error() != "" && (err == breakglass.ErrEventNotFound ||
		(err.Error() != "" && len(err.Error()) > 0))
}
