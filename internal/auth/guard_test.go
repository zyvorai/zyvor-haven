// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package auth

import (
	"testing"
	"time"
)

func TestGuardBlocksAfterMaxAndRecovers(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g := NewGuard(3, time.Minute, 5*time.Minute)
	g.now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		g.Fail("ip", "ip|a")
	}
	if _, b := g.Blocked("ip"); b {
		t.Fatal("blocked too early")
	}
	g.Fail("ip", "ip|a")
	d, b := g.Blocked("ip|a")
	if !b || d != 5*time.Minute {
		t.Fatalf("blocked=%v for %v", b, d)
	}
	if _, b := g.Blocked("ip|other"); b {
		t.Fatal("another user from the same address must not be blocked by the per-user key")
	}
	now = now.Add(5*time.Minute + time.Second)
	if _, b := g.Blocked("ip", "ip|a"); b {
		t.Fatal("still blocked after the pause")
	}
}

func TestGuardWindowAndSuccess(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g := NewGuard(3, time.Minute, time.Hour)
	g.now = func() time.Time { return now }
	g.Fail("k")
	g.Fail("k")
	now = now.Add(2 * time.Minute) // the old failures fall out of the window
	g.Fail("k")
	g.Fail("k")
	if _, b := g.Blocked("k"); b {
		t.Fatal("old failures counted")
	}
	g.Succeed("k")
	g.Fail("k")
	g.Fail("k")
	if _, b := g.Blocked("k"); b {
		t.Fatal("success did not clear the count")
	}
}

func TestGuardStaysBounded(t *testing.T) {
	g := NewGuard(5, time.Minute, time.Minute)
	for i := 0; i < guardMaxKeys+10; i++ {
		g.Fail(string(rune(i)) + "x")
	}
	g.Fail("one-more")
	if len(g.byKey) > guardMaxKeys+1 {
		t.Fatalf("%d entries", len(g.byKey))
	}
}
