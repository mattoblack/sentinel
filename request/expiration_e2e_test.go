package request_test

import (
	"context"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/request"
	"github.com/byteness/aws-vault/v7/testutil"
)

// TestExpiration_FindApprovedRequestFiltering tests that FindApprovedRequest correctly
// filters expired requests based on both ExpiresAt (TTL) and Duration (access window).
func TestExpiration_FindApprovedRequestFiltering(t *testing.T) {
	tests := []struct {
		name        string
		req         *request.Request
		shouldFind  bool
		description string
	}{
		{
			name: "expires_at_in_past_ttl_expired",
			req: &request.Request{
				ID:            "a1a2a3a4a5a6a7a8",
				Requester:     "alice",
				Profile:       "prod",
				Justification: "TTL expired test",
				Duration:      2 * time.Hour,
				Status:        request.StatusApproved,
				CreatedAt:     time.Date(2026, 1, 30, 10, 0, 0, 0, time.UTC),
				UpdatedAt:     time.Date(2026, 1, 30, 10, 0, 0, 0, time.UTC),
				ExpiresAt:     time.Date(2026, 1, 30, 12, 0, 0, 0, time.UTC), // In the past
				Approver:      "manager",
			},
			shouldFind:  false,
			description: "Request with ExpiresAt in the past should NOT be returned (TTL expired)",
		},
		{
			name: "expires_at_future_but_duration_elapsed",
			req: &request.Request{
				ID:            "b1b2b3b4b5b6b7b8",
				Requester:     "bob",
				Profile:       "prod",
				Justification: "Access window closed",
				Duration:      2 * time.Hour,
				Status:        request.StatusApproved,
				CreatedAt:     time.Date(2026, 1, 30, 10, 0, 0, 0, time.UTC), // 3 hours ago
				UpdatedAt:     time.Date(2026, 1, 30, 10, 0, 0, 0, time.UTC),
				ExpiresAt:     time.Date(2026, 1, 31, 10, 0, 0, 0, time.UTC), // Still valid by TTL
				Approver:      "manager",
			},
			shouldFind:  false,
			description: "Request with ExpiresAt in future but Duration elapsed (CreatedAt + Duration < now) should NOT be returned (access window closed)",
		},
		{
			name: "both_expires_at_and_duration_valid",
			req: &request.Request{
				ID:            "c1c2c3c4c5c6c7c8",
				Requester:     "charlie",
				Profile:       "prod",
				Justification: "Still valid",
				Duration:      2 * time.Hour,
				Status:        request.StatusApproved,
				CreatedAt:     time.Now().Add(-30 * time.Minute), // Created 30 min ago
				UpdatedAt:     time.Now().Add(-30 * time.Minute),
				ExpiresAt:     time.Now().Add(23 * time.Hour), // Expires in 23 hours
				Approver:      "manager",
			},
			shouldFind:  true,
			description: "Request with both ExpiresAt and Duration still valid should be returned",
		},
		{
			name: "approved_1_minute_ago_with_2_hour_duration",
			req: &request.Request{
				ID:            "d1d2d3d4d5d6d7d8",
				Requester:     "dave",
				Profile:       "prod",
				Justification: "Recent approval",
				Duration:      2 * time.Hour,
				Status:        request.StatusApproved,
				CreatedAt:     time.Now().Add(-1 * time.Minute), // Created 1 min ago
				UpdatedAt:     time.Now().Add(-1 * time.Minute),
				ExpiresAt:     time.Now().Add(request.DefaultRequestTTL), // 24 hours from now
				Approver:      "manager",
			},
			shouldFind:  true,
			description: "Request approved 1 minute ago with 2-hour duration should be returned (still within window)",
		},
		{
			name: "approved_3_hours_ago_with_2_hour_duration",
			req: &request.Request{
				ID:            "e1e2e3e4e5e6e7e8",
				Requester:     "eve",
				Profile:       "prod",
				Justification: "Old approval",
				Duration:      2 * time.Hour,
				Status:        request.StatusApproved,
				CreatedAt:     time.Now().Add(-3 * time.Hour), // Created 3 hours ago
				UpdatedAt:     time.Now().Add(-3 * time.Hour),
				ExpiresAt:     time.Now().Add(21 * time.Hour), // Still valid by TTL
				Approver:      "manager",
			},
			shouldFind:  false,
			description: "Request approved 3 hours ago with 2-hour duration should NOT be returned (window closed)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := testutil.NewMockRequestStore()
			configureListByRequester(store)

			ctx := context.Background()
			_ = store.Create(ctx, tt.req)

			found, err := request.FindApprovedRequest(ctx, store, tt.req.Requester, tt.req.Profile)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if tt.shouldFind {
				if found == nil {
					t.Errorf("%s: expected to find request, got nil", tt.description)
				}
			} else {
				if found != nil {
					t.Errorf("%s: expected nil, found request %s", tt.description, found.ID)
				}
			}
		})
	}
}

// TestExpiration_MixedRequests tests filtering when multiple requests exist.
func TestExpiration_MixedRequests(t *testing.T) {
	t.Run("mix_of_expired_and_valid_only_valid_returned", func(t *testing.T) {
		store := testutil.NewMockRequestStore()
		configureListByRequester(store)

		ctx := context.Background()
		now := time.Now()

		// Expired by TTL
		expiredTTL := &request.Request{
			ID:            "a1a2a3a4a5a6a7a8",
			Requester:     "alice",
			Profile:       "prod",
			Justification: "Expired by TTL",
			Duration:      2 * time.Hour,
			Status:        request.StatusApproved,
			CreatedAt:     now.Add(-25 * time.Hour),
			UpdatedAt:     now.Add(-25 * time.Hour),
			ExpiresAt:     now.Add(-1 * time.Hour), // Expired 1 hour ago
			Approver:      "manager",
		}
		_ = store.Create(ctx, expiredTTL)

		// Expired by duration
		expiredDuration := &request.Request{
			ID:            "b1b2b3b4b5b6b7b8",
			Requester:     "alice",
			Profile:       "prod",
			Justification: "Expired by duration",
			Duration:      1 * time.Hour,
			Status:        request.StatusApproved,
			CreatedAt:     now.Add(-2 * time.Hour), // Created 2 hours ago, duration 1 hour
			UpdatedAt:     now.Add(-2 * time.Hour),
			ExpiresAt:     now.Add(22 * time.Hour), // TTL still valid
			Approver:      "manager",
		}
		_ = store.Create(ctx, expiredDuration)

		// Valid request
		validReq := &request.Request{
			ID:            "c1c2c3c4c5c6c7c8",
			Requester:     "alice",
			Profile:       "prod",
			Justification: "Valid request",
			Duration:      2 * time.Hour,
			Status:        request.StatusApproved,
			CreatedAt:     now.Add(-30 * time.Minute),
			UpdatedAt:     now.Add(-30 * time.Minute),
			ExpiresAt:     now.Add(23 * time.Hour),
			Approver:      "manager",
		}
		_ = store.Create(ctx, validReq)

		found, err := request.FindApprovedRequest(ctx, store, "alice", "prod")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if found == nil {
			t.Fatal("expected to find valid request")
		}
		if found.ID != "c1c2c3c4c5c6c7c8" {
			t.Errorf("expected to find valid request c1c2c3c4c5c6c7c8, got %s", found.ID)
		}
	})

	t.Run("all_requests_expired_returns_nil", func(t *testing.T) {
		store := testutil.NewMockRequestStore()
		configureListByRequester(store)

		ctx := context.Background()
		now := time.Now()

		// All expired
		for i := 0; i < 3; i++ {
			req := &request.Request{
				ID:            request.NewRequestID(),
				Requester:     "bob",
				Profile:       "prod",
				Justification: "All expired test",
				Duration:      1 * time.Hour,
				Status:        request.StatusApproved,
				CreatedAt:     now.Add(-3 * time.Hour),
				UpdatedAt:     now.Add(-3 * time.Hour),
				ExpiresAt:     now.Add(-1 * time.Hour), // Expired
				Approver:      "manager",
			}
			_ = store.Create(ctx, req)
		}

		found, err := request.FindApprovedRequest(ctx, store, "bob", "prod")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if found != nil {
			t.Error("expected nil when all requests expired")
		}
	})
}

// TestExpiration_DefaultTTL validates default constant values.
func TestExpiration_DefaultTTL(t *testing.T) {
	tests := []struct {
		name     string
		constant interface{}
		expected interface{}
	}{
		{
			name:     "default_request_ttl_is_24_hours",
			constant: request.DefaultRequestTTL,
			expected: 24 * time.Hour,
		},
		{
			name:     "max_duration_is_8_hours",
			constant: request.MaxDuration,
			expected: 8 * time.Hour,
		},
		{
			name:     "max_justification_length_is_500",
			constant: request.MaxJustificationLength,
			expected: 500,
		},
		{
			name:     "min_justification_length_is_10",
			constant: request.MinJustificationLength,
			expected: 10,
		},
		{
			name:     "request_id_length_is_16",
			constant: request.RequestIDLength,
			expected: 16,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.constant != tt.expected {
				t.Errorf("%s: got %v, want %v", tt.name, tt.constant, tt.expected)
			}
		})
	}
}

// TestExpiration_StatusFilteringWithMock tests FindApprovedRequest filters correctly by status.
func TestExpiration_StatusFilteringWithMock(t *testing.T) {
	tests := []struct {
		name       string
		status     request.RequestStatus
		shouldFind bool
	}{
		{
			name:       "pending_request_not_returned",
			status:     request.StatusPending,
			shouldFind: false,
		},
		{
			name:       "approved_request_returned",
			status:     request.StatusApproved,
			shouldFind: true,
		},
		{
			name:       "denied_request_not_returned",
			status:     request.StatusDenied,
			shouldFind: false,
		},
		{
			name:       "expired_request_not_returned",
			status:     request.StatusExpired,
			shouldFind: false,
		},
		{
			name:       "cancelled_request_not_returned",
			status:     request.StatusCancelled,
			shouldFind: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := testutil.NewMockRequestStore()
			configureListByRequester(store)

			ctx := context.Background()
			now := time.Now()

			req := &request.Request{
				ID:            "a1a2a3a4a5a6a7a8",
				Requester:     "alice",
				Profile:       "prod",
				Justification: "Status filtering test",
				Duration:      2 * time.Hour,
				Status:        tt.status,
				CreatedAt:     now.Add(-30 * time.Minute),
				UpdatedAt:     now.Add(-30 * time.Minute),
				ExpiresAt:     now.Add(23 * time.Hour),
				Approver:      "manager",
			}
			_ = store.Create(ctx, req)

			found, err := request.FindApprovedRequest(ctx, store, "alice", "prod")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if tt.shouldFind {
				if found == nil {
					t.Errorf("expected to find request with status %s", tt.status)
				}
			} else {
				if found != nil {
					t.Errorf("should not return request with status %s", tt.status)
				}
			}
		})
	}
}

// TestExpiration_MixedStatusWithOneValid tests mix of all statuses with one valid approved.
func TestExpiration_MixedStatusWithOneValid(t *testing.T) {
	store := testutil.NewMockRequestStore()
	configureListByRequester(store)

	ctx := context.Background()
	now := time.Now()

	// Create requests with different statuses
	statuses := []request.RequestStatus{
		request.StatusPending,
		request.StatusDenied,
		request.StatusExpired,
		request.StatusCancelled,
	}

	for i, status := range statuses {
		req := &request.Request{
			ID:            request.NewRequestID(),
			Requester:     "alice",
			Profile:       "prod",
			Justification: "Mixed status test",
			Duration:      2 * time.Hour,
			Status:        status,
			CreatedAt:     now.Add(-time.Duration(i+1) * time.Hour), // Different creation times
			UpdatedAt:     now.Add(-time.Duration(i+1) * time.Hour),
			ExpiresAt:     now.Add(23 * time.Hour),
			Approver:      "manager",
		}
		_ = store.Create(ctx, req)
	}

	// Create ONE valid approved request
	validReq := &request.Request{
		ID:            "v1v2v3v4v5v6v7v8",
		Requester:     "alice",
		Profile:       "prod",
		Justification: "Valid approved request",
		Duration:      2 * time.Hour,
		Status:        request.StatusApproved,
		CreatedAt:     now.Add(-30 * time.Minute),
		UpdatedAt:     now.Add(-30 * time.Minute),
		ExpiresAt:     now.Add(23 * time.Hour),
		Approver:      "manager",
	}
	_ = store.Create(ctx, validReq)

	found, err := request.FindApprovedRequest(ctx, store, "alice", "prod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if found == nil {
		t.Fatal("expected to find the approved request")
	}
	if found.ID != "v1v2v3v4v5v6v7v8" {
		t.Errorf("expected to find valid approved request, got %s", found.ID)
	}
}

// TestExpiration_AccessWindowCalculation tests access window boundary conditions.
func TestExpiration_AccessWindowCalculation(t *testing.T) {
	tests := []struct {
		name         string
		createdAt    time.Time
		duration     time.Duration
		checkTime    time.Time
		shouldBeValid bool
		description  string
	}{
		{
			name:         "at_t_plus_1h_within_2h_window",
			createdAt:    time.Date(2026, 1, 30, 10, 0, 0, 0, time.UTC),
			duration:     2 * time.Hour,
			checkTime:    time.Date(2026, 1, 30, 11, 0, 0, 0, time.UTC), // T+1h
			shouldBeValid: true,
			description:  "Request created at T, duration 2h: access window is T to T+2h. At T+1h: within window",
		},
		{
			name:         "at_t_plus_2h_plus_1s_outside_window",
			createdAt:    time.Date(2026, 1, 30, 10, 0, 0, 0, time.UTC),
			duration:     2 * time.Hour,
			checkTime:    time.Date(2026, 1, 30, 12, 0, 1, 0, time.UTC), // T+2h+1s
			shouldBeValid: false,
			description:  "At T+2h+1s: outside window",
		},
		{
			name:         "at_t_plus_2h_exactly_boundary",
			createdAt:    time.Date(2026, 1, 30, 10, 0, 0, 0, time.UTC),
			duration:     2 * time.Hour,
			checkTime:    time.Date(2026, 1, 30, 12, 0, 0, 0, time.UTC), // T+2h exactly
			shouldBeValid: true,
			description:  "At T+2h exactly: edge case - now.After(T+Duration) is false when now == T+Duration, so still valid (inclusive end)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := testutil.NewMockRequestStore()
			configureListByRequester(store)

			ctx := context.Background()

			req := &request.Request{
				ID:            "a1a2a3a4a5a6a7a8",
				Requester:     "alice",
				Profile:       "prod",
				Justification: "Access window test",
				Duration:      tt.duration,
				Status:        request.StatusApproved,
				CreatedAt:     tt.createdAt,
				UpdatedAt:     tt.createdAt,
				ExpiresAt:     tt.createdAt.Add(request.DefaultRequestTTL),
				Approver:      "manager",
			}
			_ = store.Create(ctx, req)

			// To test at a specific time, we need to adjust the request's CreatedAt
			// relative to "now". Since FindApprovedRequest uses time.Now() internally,
			// we adjust the CreatedAt so that at time.Now(), the relative offset matches our test.
			actualNow := time.Now()
			timeOffset := actualNow.Sub(tt.checkTime)
			req.CreatedAt = tt.createdAt.Add(timeOffset)
			req.UpdatedAt = tt.createdAt.Add(timeOffset)
			req.ExpiresAt = req.CreatedAt.Add(request.DefaultRequestTTL)

			found, err := request.FindApprovedRequest(ctx, store, "alice", "prod")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if tt.shouldBeValid {
				if found == nil {
					t.Errorf("%s: expected to find valid request", tt.description)
				}
			} else {
				if found != nil {
					t.Errorf("%s: expected nil (outside window)", tt.description)
				}
			}
		})
	}
}

// configureListByRequester is defined in integration_test.go
