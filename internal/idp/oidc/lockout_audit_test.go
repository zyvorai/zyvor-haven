// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"context"
	"strings"
	"testing"
	"time"
)

// countingStore enforces HitRateLimit like the real store: max hits per key.
type countingStore struct {
	*fakeStore
	hits map[string]int
}

func (s *countingStore) HitRateLimit(_ context.Context, key string, _ time.Time, _ time.Duration, max int) (bool, error) {
	s.hits[key]++
	return s.hits[key] <= max, nil
}

// A repeated-guess run against one account: the account locks after
// lockThreshold failures, but the visitor keeps getting the generic 200 login
// page (so locked and unknown accounts look the same) until the per-address
// ceiling answers 429. The audit trail tells the stages apart.
func TestLockoutIsVisibleInAuditNotInResponse(t *testing.T) {
	e := newEnv(t, nil)
	e.h.cfg.Store = &countingStore{fakeStore: e.st, hits: map[string]int{}}
	q := authQuery(nil)

	for i := 1; i <= loginPerIP; i++ {
		w := e.login(q, "alice", "wrong")
		if w.Code != 200 || !strings.Contains(w.Body.String(), badCreds) {
			t.Fatalf("attempt %d: %d, want generic 200", i, w.Code)
		}
	}
	// One more attempt, now with the right password: the per-address ceiling
	// answers before the account is even looked at.
	if w := e.login(q, "alice", "pw"); w.Code != 429 {
		t.Fatalf("attempt %d: %d, want 429 from the per-address ceiling", loginPerIP+1, w.Code)
	} else if w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "Too many sign-in attempts") {
		t.Fatalf("429 lacks Retry-After or message: %v", w.Header())
	}

	var details []string
	for _, ev := range e.st.events {
		if ev.Type == "LOGIN_ERROR" {
			details = append(details, ev.Detail)
		}
	}
	for i, d := range details {
		var want string
		switch {
		case i < lockThreshold-1:
			want = "invalid_credentials"
		case i == lockThreshold-1:
			want = "account_locked"
		case i < loginPerIP:
			want = "user_temporarily_disabled"
		default:
			want = "rate_limited"
		}
		if d != want {
			t.Fatalf("event %d detail %q, want %q (all: %v)", i, d, want, details)
		}
	}
	if len(details) != loginPerIP+1 {
		t.Fatalf("got %d LOGIN_ERROR events, want %d", len(details), loginPerIP+1)
	}
}

// The bootstrap realm is created with brute-force protection on, so the
// seeded administrator locks like any other account.
func TestLockoutAppliesToAdminAccount(t *testing.T) {
	e := newEnv(t, nil)
	u := e.st.users["u1"]
	u.Username = "admin"
	e.st.users["u1"] = u
	q := authQuery(nil)
	for i := 0; i < lockThreshold; i++ {
		e.login(q, "admin", "wrong")
	}
	if got := e.st.users["u1"]; got.LockedUntil.IsZero() {
		t.Fatalf("admin not locked after %d failures: %+v", lockThreshold, got)
	}
	if w := e.login(q, "admin", "pw"); w.Code != 200 {
		t.Fatalf("correct password while locked: %d, want 200 error page", w.Code)
	}
}
