// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"regexp"
	"strings"
	"testing"
)

var (
	cspNonceRe    = regexp.MustCompile(`script-src 'nonce-([A-Za-z0-9_-]+)'`)
	styleNonceRe  = regexp.MustCompile(`style-src 'nonce-([A-Za-z0-9_-]+)'`)
	scriptTagRe   = regexp.MustCompile(`<script nonce="([^"]+)">`)
	styleAttrRe   = regexp.MustCompile(`(?i)<[a-z][^>]*\sstyle\s*=`)
	inlineEventRe = regexp.MustCompile(`(?i)<[a-z][^>]*\son[a-z]+\s*=`)
)

// TestLoginPageScriptNonce: the sign-in page carries the small enhancement
// script under a nonce that is fresh for every response, and the policy stays
// as tight as before otherwise.
func TestLoginPageScriptNonce(t *testing.T) {
	for _, tc := range []struct {
		name string
		off  bool
	}{{"passkeys on", false}, {"passkeys off", true}} {
		t.Run(tc.name, func(t *testing.T) {
			mut := func(c *Config) {}
			if tc.off {
				mut = func(c *Config) { c.WebAuthn = WebAuthnConfig{Origins: []string{"not-an-origin"}} }
			}
			e := newPKEnv(t, nil, nil, mut)
			seen := map[string]bool{}
			for i := 0; i < 5; i++ {
				w := e.loginPage()
				csp, body := w.Header().Get("Content-Security-Policy"), w.Body.String()
				m := cspNonceRe.FindStringSubmatch(csp)
				if m == nil {
					t.Fatalf("no script nonce in %q", csp)
				}
				n := m[1]
				if len(n) < 22 { // 16 random bytes, base64
					t.Errorf("nonce too short: %q", n)
				}
				if seen[n] {
					t.Fatalf("nonce %q reused", n)
				}
				seen[n] = true
				if s := styleNonceRe.FindStringSubmatch(csp); s == nil || s[1] != n {
					t.Errorf("style and script nonces differ: %s", csp)
				}
				tags := scriptTagRe.FindAllStringSubmatch(body, -1)
				if len(tags) == 0 {
					t.Fatal("no script on the login page")
				}
				for _, tg := range tags {
					if tg[1] != n {
						t.Errorf("script nonce %q is not the header's %q", tg[1], n)
					}
				}
				if strings.Count(body, "<script") != len(tags) {
					t.Error("a script element without the page nonce")
				}
				if !strings.Contains(body, `nonce="`+n+`"`) || strings.Contains(body, "nonce=\"\"") {
					t.Error("missing nonce in the body")
				}
				for _, bad := range []string{"unsafe-inline", "unsafe-eval", "strict-dynamic", "connect-src", "http:", "https:", "*"} {
					if strings.Contains(csp, bad) {
						t.Errorf("CSP contains %q: %s", bad, csp)
					}
				}
				if !strings.HasPrefix(csp, "default-src 'none'; ") || !strings.Contains(csp, "frame-ancestors 'none'") ||
					!strings.Contains(csp, "base-uri 'none'") {
					t.Errorf("CSP lost a base directive: %s", csp)
				}
				if w.Header().Get("Cache-Control") != "no-store" {
					t.Error("login page is cacheable")
				}
				if styleAttrRe.MatchString(body) || inlineEventRe.MatchString(body) {
					t.Error("inline style attribute or event handler on the login page")
				}
				if strings.Contains(body, "eval(") || strings.Contains(body, "new Function") || strings.Contains(body, "<script src") {
					t.Error("script loads or evaluates code")
				}
			}
		})
	}
}

// TestLoginScriptIsOptional: without running the script the page is the
// complete password form. The toggle is hidden, the hint is empty, the field
// is a plain password input, and the script is small and static.
func TestLoginScriptIsOptional(t *testing.T) {
	e := newPKEnv(t, nil, nil, nil)
	body := e.loginPage().Body.String()
	for _, want := range []string{
		`<input id="p" name="password" type="password" autocomplete="current-password"`,
		`<button type="button" class="reveal" hidden aria-controls="p" aria-pressed="false" aria-label="Show password">Show</button>`,
		`<p class="caps" id="caps" aria-live="polite" aria-atomic="true" data-msg="Caps Lock is on"></p>`,
		`<button type="submit">Sign in</button>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("login page lacks %q", want)
		}
	}
	if len(loginScript) >= 4096 {
		t.Errorf("login script is %d bytes, limit 4096", len(loginScript))
	}
	s := string(loginScript)
	for _, bad := range []string{"localStorage", "sessionStorage", "document.cookie", "fetch(", "XMLHttpRequest", "eval(", "innerHTML", "location"} {
		if strings.Contains(s, bad) {
			t.Errorf("login script uses %s", bad)
		}
	}
	// Only the field type and the button state are touched, and it is put
	// back to a password field on submit and on bfcache restore.
	for _, want := range []string{"p.type=on?'text':'password'", "'submit'", "'pageshow'", "getModifierState('CapsLock')", "'blur'"} {
		if !strings.Contains(s, want) {
			t.Errorf("login script lacks %q", want)
		}
	}
	// Sign-in with the password still works exactly as before.
	if w := e.passwordLogin(pkPW); !isCode(w) {
		t.Fatalf("password sign-in: %d", w.Code)
	}
}

// TestPagesWithoutScriptKeepNoScriptSrc: pages that never needed JavaScript
// are unchanged: no script-src at all, so scripts stay blocked by
// default-src 'none'.
func TestPagesWithoutScriptKeepNoScriptSrc(t *testing.T) {
	e := newPKEnv(t, nil, nil, nil)
	q := authQuery(nil)
	q.Set("client_id", "no-such-client")
	w := e.do("GET", authPath+q.Encode(), nil)
	csp, body := w.Header().Get("Content-Security-Policy"), w.Body.String()
	if w.Code < 400 || strings.Contains(csp, "script-src") || strings.Contains(body, "<script") || !strings.HasPrefix(csp, "default-src 'none'; ") {
		t.Fatalf("error page: %d csp=%q", w.Code, csp)
	}
	if styleAttrRe.MatchString(body) {
		t.Error("style attribute on the error page")
	}
}
