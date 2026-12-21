// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package auth

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Guard counts failed console sign-ins per key (a client address, or an
// address plus a user name) and refuses further attempts for a while once a key
// has failed too often. It lives in memory: a restart or another replica starts
// from zero, which is acceptable for a brake on guessing (the identity server
// has its own per-account lock-out).
type Guard struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	lock   time.Duration
	now    func() time.Time
	byKey  map[string]*guardEntry
}

type guardEntry struct {
	fails int
	first time.Time // start of the counting window
	until time.Time // blocked until (zero: not blocked)
}

const guardMaxKeys = 20000

// NewGuard allows max failures within window; the next attempt is then refused
// for lock.
func NewGuard(max int, window, lock time.Duration) *Guard {
	return &Guard{max: max, window: window, lock: lock, now: time.Now, byKey: map[string]*guardEntry{}}
}

// DefaultGuard is five failures in ten minutes, then a ten minute pause.
func DefaultGuard() *Guard { return NewGuard(5, 10*time.Minute, 10*time.Minute) }

// UserGuardFromEnv is the brake on guessing one account from many addresses.
// The per-address guard cannot see that: every address stays under its own
// limit. It counts failures per user name across all addresses, with a much
// higher ceiling so that a typo or two never matters.
//
// HAVEN_LOGIN_USER_MAX is the number of failures in ten minutes after which
// that user name is paused for five minutes (default 25; 0 turns it off). The
// price is that someone who knows an administrator's user name can keep that
// name paused by failing on purpose; the per-address guard and the identity
// server's own account lock-out have the same property, and the ceiling is set
// so that doing it takes sustained effort.
func UserGuardFromEnv() *Guard {
	max := 25
	if v := strings.TrimSpace(os.Getenv("HAVEN_LOGIN_USER_MAX")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			n = 25
		}
		max = n
	}
	if max == 0 {
		return nil
	}
	return NewGuard(max, 10*time.Minute, 5*time.Minute)
}

// Blocked reports whether any of the keys is paused and for how much longer.
func (g *Guard) Blocked(keys ...string) (time.Duration, bool) {
	if g == nil {
		return 0, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	var longest time.Duration
	for _, k := range keys {
		if e, ok := g.byKey[k]; ok && now.Before(e.until) {
			if d := e.until.Sub(now); d > longest {
				longest = d
			}
		}
	}
	return longest, longest > 0
}

// Fail records a failed attempt for every key.
func (g *Guard) Fail(keys ...string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if len(g.byKey) > guardMaxKeys {
		g.sweep(now)
	}
	for _, k := range keys {
		e := g.byKey[k]
		if e == nil {
			e = &guardEntry{first: now}
			g.byKey[k] = e
		}
		if now.Sub(e.first) > g.window && !now.Before(e.until) {
			*e = guardEntry{first: now}
		}
		e.fails++
		if e.fails >= g.max {
			e.until = now.Add(g.lock)
			e.fails, e.first = 0, now
		}
	}
}

// Succeed forgets the keys (a good sign-in clears the count).
func (g *Guard) Succeed(keys ...string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, k := range keys {
		delete(g.byKey, k)
	}
}

func (g *Guard) sweep(now time.Time) {
	for k, e := range g.byKey {
		if !now.Before(e.until) && now.Sub(e.first) > g.window {
			delete(g.byKey, k)
		}
	}
	if len(g.byKey) > guardMaxKeys { // still full: start over rather than grow
		g.byKey = map[string]*guardEntry{}
	}
}
