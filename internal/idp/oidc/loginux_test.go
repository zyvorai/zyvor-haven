// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zyvorai/haven/internal/idp/core"
)

// limitedStore allows n rate-limit hits, then refuses.
type limitedStore struct {
	*fakeStore
	mu sync.Mutex
	n  int
}

func (l *limitedStore) HitRateLimit(context.Context, string, time.Time, time.Duration, int) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n--
	return l.n >= 0, nil
}

func TestLoginPageNamesTheProduct(t *testing.T) {
	e := newEnv(t, nil)
	c := e.st.clients["c1"]
	c.Name = "Kryton"
	e.st.clients["c1"] = c
	w := e.do(httpGet(base + "auth?" + authQuery(nil).Encode()))
	body := w.Body.String()
	for _, want := range []string{`<h1>Sign in to Kryton</h1>`, `class="tile h`, `>K</span>`, "Use your r account", `class="skip"`} {
		if !strings.Contains(body, want) {
			t.Errorf("login page lacks %q", want)
		}
	}
	if strings.Contains(body, "https://") && strings.Contains(body, "<img") {
		t.Error("login page must not load remote images")
	}
}

func TestLoginFailureShowsPauseHintUniformly(t *testing.T) {
	e := newEnv(t, nil)
	q := authQuery(nil)
	// Unknown user and wrong password for a real user must look the same.
	a := e.login(q, "nobody", "x").Body.String()
	b := e.login(q, "alice", "x").Body.String()
	for name, body := range map[string]string{"unknown": a, "wrong password": b} {
		if !strings.Contains(body, "Invalid username or password") || !strings.Contains(body, "sign-in pauses for 15 minutes") {
			t.Errorf("%s: missing message or hint", name)
		}
		if !strings.Contains(body, `aria-invalid="true"`) || !strings.Contains(body, `role="alert"`) {
			t.Errorf("%s: error not announced or fields not marked", name)
		}
	}
	if len(a) == 0 || strings.Count(a, "pauses") != strings.Count(b, "pauses") {
		t.Error("hint differs between unknown and known user")
	}
}

func TestLoginPerAddressLimit(t *testing.T) {
	e := newEnv(t, nil)
	ls := &limitedStore{fakeStore: e.st, n: 1}
	e.h = New(Config{Store: ls, Signer: fakeSigner{now: func() time.Time { return e.now }}, Hasher: fakeHasher{},
		BaseURL: "https://idp.example", Clock: func() time.Time { return e.now }, CSRFKey: []byte("0123456789abcdef0123456789abcdef")})
	q := authQuery(nil)
	if w := e.login(q, "alice", "x"); w.Code != http.StatusOK {
		t.Fatalf("first attempt: %d", w.Code)
	}
	w := e.login(q, "alice", "pw") // right password, but the address is over its ceiling
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "Too many sign-in attempts from this network") {
		t.Errorf("no Retry-After or message: %v", w.Header())
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Error("a limited attempt must not log in")
	}
}

func TestErrorPageIsAnnounced(t *testing.T) {
	e := newEnv(t, nil)
	w := e.do(httpGet(base + "auth?client_id=nope"))
	body := w.Body.String()
	if w.Code < 400 || !strings.Contains(body, `role="alert"`) || !strings.Contains(body, "go back to the application") {
		t.Errorf("error page: %d %s", w.Code, body)
	}
}

func TestClientTile(t *testing.T) {
	if clientInitial("  kryton") != "K" || clientInitial("") != "•" || clientInitial("Ärzte") != "Ä" {
		t.Error("clientInitial")
	}
	if h1, h2 := clientHue("app"), clientHue("app"); h1 != h2 || len(clientHue("x")) != 1 {
		t.Error("clientHue")
	}
	_ = core.Client{}
}

func httpGet(target string) *http.Request { return httptest.NewRequest("GET", target, nil) }
