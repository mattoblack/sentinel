package policy_test

import (
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/policy"
	"github.com/byteness/aws-vault/v7/request"
)

// TestAutoApprove_TimeWindowEdgeCases tests all edge cases for time window matching.
// Uses explicit time.Date() values for deterministic behavior.
func TestAutoApprove_TimeWindowEdgeCases(t *testing.T) {
	tests := []struct {
		name          string
		users         []string
		timeWindow    *policy.TimeWindow
		requestTime   time.Time
		duration      time.Duration
		shouldApprove bool
	}{
		{
			name:  "business_hours_match_friday_2pm_et",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 14, 0, 0, 0, mustLoadLocation("America/New_York")), // Friday 2pm ET
			duration:      1 * time.Hour,
			shouldApprove: true,
		},
		{
			name:  "after_hours_denied_friday_8pm_et",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 20, 0, 0, 0, mustLoadLocation("America/New_York")), // Friday 8pm ET
			duration:      1 * time.Hour,
			shouldApprove: false,
		},
		{
			name:  "weekend_denied_saturday_2pm_et",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 31, 14, 0, 0, 0, mustLoadLocation("America/New_York")), // Saturday 2pm ET
			duration:      1 * time.Hour,
			shouldApprove: false,
		},
		{
			name:  "exact_start_boundary_inclusive_09_00",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 9, 0, 0, 0, mustLoadLocation("America/New_York")), // Friday 9:00am ET (exactly at start)
			duration:      1 * time.Hour,
			shouldApprove: true,
		},
		{
			name:  "exact_end_boundary_exclusive_17_00",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 17, 0, 0, 0, mustLoadLocation("America/New_York")), // Friday 5:00pm ET (exactly at end)
			duration:      1 * time.Hour,
			shouldApprove: false, // [start, end) semantics - end is exclusive
		},
		{
			name:  "one_minute_before_end_16_59",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 16, 59, 0, 0, mustLoadLocation("America/New_York")), // Friday 4:59pm ET
			duration:      1 * time.Hour,
			shouldApprove: true,
		},
		{
			name:  "midnight_crossing_window_night_shift_23_00",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "22:00", End: "06:00"}, // Midnight crossing
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 23, 0, 0, 0, mustLoadLocation("America/New_York")), // Friday 11pm ET
			duration:      1 * time.Hour,
			shouldApprove: false, // Midnight crossing NOT supported yet (end < start fails linear comparison)
		},
		{
			name:  "midnight_crossing_window_night_shift_02_00",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "22:00", End: "06:00"}, // Midnight crossing
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 31, 2, 0, 0, 0, mustLoadLocation("America/New_York")), // Saturday 2am ET
			duration:      1 * time.Hour,
			shouldApprove: false, // Midnight crossing NOT supported yet (end < start fails linear comparison)
		},
		{
			name:  "all_days_sunday",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Sunday, policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday, policy.Saturday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 2, 1, 14, 0, 0, 0, mustLoadLocation("America/New_York")), // Sunday 2pm ET
			duration:      1 * time.Hour,
			shouldApprove: true,
		},
		{
			name:  "all_days_monday",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Sunday, policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday, policy.Saturday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 2, 2, 14, 0, 0, 0, mustLoadLocation("America/New_York")), // Monday 2pm ET
			duration:      1 * time.Hour,
			shouldApprove: true,
		},
		{
			name:  "all_days_saturday",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Sunday, policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday, policy.Saturday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 31, 14, 0, 0, 0, mustLoadLocation("America/New_York")), // Saturday 2pm ET
			duration:      1 * time.Hour,
			shouldApprove: true,
		},
		{
			name:  "empty_days_list_matches_all_days",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{}, // Empty list
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 31, 14, 0, 0, 0, mustLoadLocation("America/New_York")), // Saturday 2pm ET
			duration:      1 * time.Hour,
			shouldApprove: true, // Empty days = any day
		},
		{
			name:  "timezone_pacific_14_00_pst",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/Los_Angeles",
			},
			requestTime:   time.Date(2026, 1, 30, 14, 0, 0, 0, mustLoadLocation("America/Los_Angeles")), // Friday 2pm PST
			duration:      1 * time.Hour,
			shouldApprove: true,
		},
		{
			name:  "timezone_london_14_00_gmt",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "Europe/London",
			},
			requestTime:   time.Date(2026, 1, 30, 14, 0, 0, 0, mustLoadLocation("Europe/London")), // Friday 2pm GMT
			duration:      1 * time.Hour,
			shouldApprove: true,
		},
		{
			name:  "timezone_utc_explicit",
			users: []string{"engineer"},
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "UTC",
			},
			requestTime:   time.Date(2026, 1, 30, 14, 0, 0, 0, time.UTC), // Friday 2pm UTC
			duration:      1 * time.Hour,
			shouldApprove: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := &policy.ApprovalRule{
				Name:      "test-rule",
				Profiles:  []string{"prod"},
				Approvers: []string{"manager"},
				AutoApprove: &policy.AutoApproveCondition{
					Users: tt.users,
					Time:  tt.timeWindow,
				},
			}

			result := policy.ShouldAutoApprove(rule, "engineer", tt.requestTime, tt.duration)
			if result != tt.shouldApprove {
				t.Errorf("ShouldAutoApprove = %v, want %v", result, tt.shouldApprove)
			}
		})
	}
}

// TestAutoApprove_UserListConditions tests user list matching logic.
func TestAutoApprove_UserListConditions(t *testing.T) {
	tests := []struct {
		name          string
		users         []string
		requester     string
		shouldApprove bool
	}{
		{
			name:          "user_in_list_matches",
			users:         []string{"alice", "bob", "charlie"},
			requester:     "alice",
			shouldApprove: true,
		},
		{
			name:          "user_not_in_list_denied",
			users:         []string{"alice", "bob", "charlie"},
			requester:     "eve",
			shouldApprove: false,
		},
		{
			name:          "empty_user_list_wildcard_matches_any",
			users:         []string{},
			requester:     "anyone",
			shouldApprove: true,
		},
		{
			name:          "multiple_users_requester_matches_one",
			users:         []string{"alice", "bob", "charlie"},
			requester:     "bob",
			shouldApprove: true,
		},
		{
			name:          "case_sensitive_alice_vs_Alice",
			users:         []string{"Alice"},
			requester:     "alice",
			shouldApprove: false, // Case-sensitive
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := &policy.ApprovalRule{
				Name:      "test-rule",
				Profiles:  []string{"prod"},
				Approvers: []string{"manager"},
				AutoApprove: &policy.AutoApproveCondition{
					Users: tt.users,
				},
			}

			result := policy.ShouldAutoApprove(rule, tt.requester, time.Now(), 1*time.Hour)
			if result != tt.shouldApprove {
				t.Errorf("ShouldAutoApprove = %v, want %v", result, tt.shouldApprove)
			}
		})
	}
}

// TestAutoApprove_MaxDurationConditions tests duration cap enforcement.
func TestAutoApprove_MaxDurationConditions(t *testing.T) {
	tests := []struct {
		name          string
		maxDuration   time.Duration
		requestedDur  time.Duration
		shouldApprove bool
	}{
		{
			name:          "duration_under_cap",
			maxDuration:   2 * time.Hour,
			requestedDur:  1 * time.Hour,
			shouldApprove: true,
		},
		{
			name:          "duration_at_exact_cap",
			maxDuration:   2 * time.Hour,
			requestedDur:  2 * time.Hour,
			shouldApprove: true,
		},
		{
			name:          "duration_over_cap",
			maxDuration:   2 * time.Hour,
			requestedDur:  3 * time.Hour,
			shouldApprove: false,
		},
		{
			name:          "zero_max_duration_no_cap",
			maxDuration:   0,
			requestedDur:  10 * time.Hour,
			shouldApprove: true, // Zero = no cap
		},
		{
			name:          "very_short_duration_1_minute",
			maxDuration:   2 * time.Hour,
			requestedDur:  1 * time.Minute,
			shouldApprove: true,
		},
		{
			name:          "max_duration_at_request_max_8h",
			maxDuration:   request.MaxDuration, // 8 hours
			requestedDur:  request.MaxDuration,
			shouldApprove: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := &policy.ApprovalRule{
				Name:      "test-rule",
				Profiles:  []string{"prod"},
				Approvers: []string{"manager"},
				AutoApprove: &policy.AutoApproveCondition{
					Users:       []string{"engineer"},
					MaxDuration: tt.maxDuration,
				},
			}

			result := policy.ShouldAutoApprove(rule, "engineer", time.Now(), tt.requestedDur)
			if result != tt.shouldApprove {
				t.Errorf("ShouldAutoApprove = %v, want %v", result, tt.shouldApprove)
			}
		})
	}
}

// TestAutoApprove_CombinedConditions tests that ALL conditions must match (AND logic).
func TestAutoApprove_CombinedConditions(t *testing.T) {
	tests := []struct {
		name          string
		users         []string
		requester     string
		timeWindow    *policy.TimeWindow
		requestTime   time.Time
		maxDuration   time.Duration
		requestedDur  time.Duration
		shouldApprove bool
	}{
		{
			name:      "all_three_conditions_match",
			users:     []string{"engineer"},
			requester: "engineer",
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 14, 0, 0, 0, mustLoadLocation("America/New_York")), // Friday 2pm ET
			maxDuration:   2 * time.Hour,
			requestedDur:  1 * time.Hour,
			shouldApprove: true,
		},
		{
			name:      "user_matches_time_matches_duration_over_cap",
			users:     []string{"engineer"},
			requester: "engineer",
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 14, 0, 0, 0, mustLoadLocation("America/New_York")), // Friday 2pm ET
			maxDuration:   2 * time.Hour,
			requestedDur:  3 * time.Hour, // Over cap
			shouldApprove: false,
		},
		{
			name:      "user_matches_outside_time_window_duration_ok",
			users:     []string{"engineer"},
			requester: "engineer",
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 20, 0, 0, 0, mustLoadLocation("America/New_York")), // Friday 8pm ET (after hours)
			maxDuration:   2 * time.Hour,
			requestedDur:  1 * time.Hour,
			shouldApprove: false,
		},
		{
			name:      "user_not_in_list_time_matches_duration_ok",
			users:     []string{"alice"},
			requester: "engineer", // Not in list
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 14, 0, 0, 0, mustLoadLocation("America/New_York")), // Friday 2pm ET
			maxDuration:   2 * time.Hour,
			requestedDur:  1 * time.Hour,
			shouldApprove: false,
		},
		{
			name:      "all_three_fail",
			users:     []string{"alice"},
			requester: "engineer", // Not in list
			timeWindow: &policy.TimeWindow{
				Days:     []policy.Weekday{policy.Monday, policy.Tuesday, policy.Wednesday, policy.Thursday, policy.Friday},
				Hours:    &policy.HourRange{Start: "09:00", End: "17:00"},
				Timezone: "America/New_York",
			},
			requestTime:   time.Date(2026, 1, 30, 20, 0, 0, 0, mustLoadLocation("America/New_York")), // Friday 8pm ET (after hours)
			maxDuration:   2 * time.Hour,
			requestedDur:  3 * time.Hour, // Over cap
			shouldApprove: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := &policy.ApprovalRule{
				Name:      "test-rule",
				Profiles:  []string{"prod"},
				Approvers: []string{"manager"},
				AutoApprove: &policy.AutoApproveCondition{
					Users:       tt.users,
					Time:        tt.timeWindow,
					MaxDuration: tt.maxDuration,
				},
			}

			result := policy.ShouldAutoApprove(rule, tt.requester, tt.requestTime, tt.requestedDur)
			if result != tt.shouldApprove {
				t.Errorf("ShouldAutoApprove = %v, want %v", result, tt.shouldApprove)
			}
		})
	}
}

// TestAutoApprove_NilAndEdgeCases tests nil/empty/zero edge cases.
func TestAutoApprove_NilAndEdgeCases(t *testing.T) {
	tests := []struct {
		name          string
		rule          *policy.ApprovalRule
		requester     string
		requestTime   time.Time
		duration      time.Duration
		shouldApprove bool
	}{
		{
			name:          "nil_rule",
			rule:          nil,
			requester:     "engineer",
			requestTime:   time.Now(),
			duration:      1 * time.Hour,
			shouldApprove: false,
		},
		{
			name: "nil_auto_approve",
			rule: &policy.ApprovalRule{
				Name:        "test-rule",
				Profiles:    []string{"prod"},
				Approvers:   []string{"manager"},
				AutoApprove: nil,
			},
			requester:     "engineer",
			requestTime:   time.Now(),
			duration:      1 * time.Hour,
			shouldApprove: false,
		},
		{
			name: "auto_approve_with_nil_time_any_time_matches",
			rule: &policy.ApprovalRule{
				Name:      "test-rule",
				Profiles:  []string{"prod"},
				Approvers: []string{"manager"},
				AutoApprove: &policy.AutoApproveCondition{
					Users: []string{"engineer"},
					Time:  nil, // Nil time = any time
				},
			},
			requester:     "engineer",
			requestTime:   time.Date(2026, 1, 31, 2, 0, 0, 0, time.UTC), // Saturday 2am UTC
			duration:      1 * time.Hour,
			shouldApprove: true,
		},
		{
			name: "empty_users_zero_max_duration_only_time_matters",
			rule: &policy.ApprovalRule{
				Name:      "test-rule",
				Profiles:  []string{"prod"},
				Approvers: []string{"manager"},
				AutoApprove: &policy.AutoApproveCondition{
					Users:       []string{}, // Empty = any user
					Time:        nil,        // Any time
					MaxDuration: 0,          // Zero = no cap
				},
			},
			requester:     "anyone",
			requestTime:   time.Now(),
			duration:      10 * time.Hour,
			shouldApprove: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := policy.ShouldAutoApprove(tt.rule, tt.requester, tt.requestTime, tt.duration)
			if result != tt.shouldApprove {
				t.Errorf("ShouldAutoApprove = %v, want %v", result, tt.shouldApprove)
			}
		})
	}
}

// TestFindApprovalRule_Matching tests approval rule matching logic.
func TestFindApprovalRule_Matching(t *testing.T) {
	tests := []struct {
		name      string
		policy    *policy.ApprovalPolicy
		profile   string
		wantMatch bool
		wantName  string
	}{
		{
			name: "profile_matches_rules_profile_list",
			policy: &policy.ApprovalPolicy{
				Version: "1",
				Rules: []policy.ApprovalRule{
					{
						Name:      "rule-1",
						Profiles:  []string{"prod", "staging"},
						Approvers: []string{"manager"},
					},
				},
			},
			profile:   "prod",
			wantMatch: true,
			wantName:  "rule-1",
		},
		{
			name: "profile_not_in_list",
			policy: &policy.ApprovalPolicy{
				Version: "1",
				Rules: []policy.ApprovalRule{
					{
						Name:      "rule-1",
						Profiles:  []string{"prod", "staging"},
						Approvers: []string{"manager"},
					},
				},
			},
			profile:   "dev",
			wantMatch: false,
		},
		{
			name: "empty_profiles_wildcard_matches_any",
			policy: &policy.ApprovalPolicy{
				Version: "1",
				Rules: []policy.ApprovalRule{
					{
						Name:      "rule-1",
						Profiles:  []string{}, // Empty = wildcard
						Approvers: []string{"manager"},
					},
				},
			},
			profile:   "anything",
			wantMatch: true,
			wantName:  "rule-1",
		},
		{
			name: "multiple_rules_first_match_wins",
			policy: &policy.ApprovalPolicy{
				Version: "1",
				Rules: []policy.ApprovalRule{
					{
						Name:      "rule-1",
						Profiles:  []string{"prod"},
						Approvers: []string{"manager"},
					},
					{
						Name:      "rule-2",
						Profiles:  []string{"prod"},
						Approvers: []string{"director"},
					},
				},
			},
			profile:   "prod",
			wantMatch: true,
			wantName:  "rule-1", // First match
		},
		{
			name:      "nil_policy",
			policy:    nil,
			profile:   "prod",
			wantMatch: false,
		},
		{
			name: "empty_policy_no_rules",
			policy: &policy.ApprovalPolicy{
				Version: "1",
				Rules:   []policy.ApprovalRule{},
			},
			profile:   "prod",
			wantMatch: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := policy.FindApprovalRule(tt.policy, tt.profile)
			if tt.wantMatch {
				if result == nil {
					t.Fatal("expected to find matching rule")
				}
				if result.Name != tt.wantName {
					t.Errorf("rule name = %s, want %s", result.Name, tt.wantName)
				}
			} else {
				if result != nil {
					t.Errorf("expected nil, got rule: %s", result.Name)
				}
			}
		})
	}
}

// TestCanApprove_Authorization tests approver authorization logic.
func TestCanApprove_Authorization(t *testing.T) {
	tests := []struct {
		name        string
		rule        *policy.ApprovalRule
		approver    string
		canApprove  bool
	}{
		{
			name: "approver_in_list",
			rule: &policy.ApprovalRule{
				Name:      "test-rule",
				Profiles:  []string{"prod"},
				Approvers: []string{"alice", "bob", "charlie"},
			},
			approver:   "alice",
			canApprove: true,
		},
		{
			name: "approver_not_in_list",
			rule: &policy.ApprovalRule{
				Name:      "test-rule",
				Profiles:  []string{"prod"},
				Approvers: []string{"alice", "bob"},
			},
			approver:   "charlie",
			canApprove: false,
		},
		{
			name:       "nil_rule",
			rule:       nil,
			approver:   "alice",
			canApprove: false,
		},
		{
			name: "multiple_approvers_one_matches",
			rule: &policy.ApprovalRule{
				Name:      "test-rule",
				Profiles:  []string{"prod"},
				Approvers: []string{"alice", "bob", "charlie"},
			},
			approver:   "bob",
			canApprove: true,
		},
		{
			name: "empty_string_approver",
			rule: &policy.ApprovalRule{
				Name:      "test-rule",
				Profiles:  []string{"prod"},
				Approvers: []string{"alice"},
			},
			approver:   "",
			canApprove: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := policy.CanApprove(tt.rule, tt.approver)
			if result != tt.canApprove {
				t.Errorf("CanApprove = %v, want %v", result, tt.canApprove)
			}
		})
	}
}

// TestGetApprovers_Routing tests approver list retrieval.
func TestGetApprovers_Routing(t *testing.T) {
	tests := []struct {
		name          string
		policy        *policy.ApprovalPolicy
		profile       string
		wantApprovers []string
	}{
		{
			name: "profile_matches_returns_approver_list",
			policy: &policy.ApprovalPolicy{
				Version: "1",
				Rules: []policy.ApprovalRule{
					{
						Name:      "rule-1",
						Profiles:  []string{"prod"},
						Approvers: []string{"alice", "bob"},
					},
				},
			},
			profile:       "prod",
			wantApprovers: []string{"alice", "bob"},
		},
		{
			name: "profile_doesnt_match",
			policy: &policy.ApprovalPolicy{
				Version: "1",
				Rules: []policy.ApprovalRule{
					{
						Name:      "rule-1",
						Profiles:  []string{"prod"},
						Approvers: []string{"alice", "bob"},
					},
				},
			},
			profile:       "dev",
			wantApprovers: nil,
		},
		{
			name:          "nil_policy",
			policy:        nil,
			profile:       "prod",
			wantApprovers: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := policy.GetApprovers(tt.policy, tt.profile)
			if len(tt.wantApprovers) == 0 && len(result) == 0 {
				return // Both nil or empty - OK
			}
			if len(result) != len(tt.wantApprovers) {
				t.Errorf("approvers length = %d, want %d", len(result), len(tt.wantApprovers))
				return
			}
			for i, approver := range result {
				if approver != tt.wantApprovers[i] {
					t.Errorf("approver[%d] = %s, want %s", i, approver, tt.wantApprovers[i])
				}
			}
		})
	}
}

// mustLoadLocation loads a timezone location or panics. For test usage only.
func mustLoadLocation(name string) *time.Location {
	loc, err := time.LoadLocation(name)
	if err != nil {
		panic("test setup error: failed to load location " + name + ": " + err.Error())
	}
	return loc
}
