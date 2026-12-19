// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"bytes"
	"encoding/xml"
	"html/template"
	"io"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// cssClasses returns the class selectors a stylesheet defines.
func cssClasses(css string) map[string]bool {
	m := map[string]bool{}
	for _, c := range regexp.MustCompile(`\.([A-Za-z][A-Za-z0-9_-]*)`).FindAllStringSubmatch(css, -1) {
		m[c[1]] = true
	}
	return m
}

// Every scene is well-formed XML, small, free of anything a strict CSP or a
// screen reader would object to, and styled only by classes the theme defines.
func TestSpotScenesAreSafeAndStyled(t *testing.T) {
	defined := cssClasses(themeCSS + spotCSS)
	classRE := regexp.MustCompile(`class="([^"]*)"`)
	names := make([]string, 0, len(spotScenes))
	for n := range spotScenes {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) < 20 {
		t.Fatalf("only %d scenes", len(names))
	}
	for _, name := range names {
		svg := strings.ReplaceAll(spotSVG(name), "{{.Score}}", "50")
		if len(svg) > 1900 {
			t.Errorf("%s: %d bytes, keep scenes small", name, len(svg))
		}
		dec := xml.NewDecoder(strings.NewReader(svg))
		for {
			_, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: not well-formed: %v", name, err)
			}
		}
		for _, bad := range []string{"<text", "<image", "<script", "<foreignObject", "<use", "href", "style=", "url(http", "on", "@import"} {
			if bad == "on" { // event handler attributes
				if regexp.MustCompile(`\bon[a-z]+=`).MatchString(svg) {
					t.Errorf("%s: event handler attribute", name)
				}
				continue
			}
			if strings.Contains(svg, bad) {
				t.Errorf("%s: contains %q", name, bad)
			}
		}
		if !strings.Contains(svg, `aria-hidden="true"`) || !strings.Contains(svg, `focusable="false"`) {
			t.Errorf("%s: must be aria-hidden and not focusable", name)
		}
		for _, m := range classRE.FindAllStringSubmatch(svg, -1) {
			for _, c := range strings.Fields(m[1]) {
				if !defined[c] {
					t.Errorf("%s: class %q is not defined by the theme", name, c)
				}
			}
		}
	}
}

func TestSpotIsAHeroAndPreferredToTheTile(t *testing.T) {
	if spotSVG("no-such-scene") != "" {
		t.Error("an unknown scene must render nothing")
	}
	got := heroSVG("check")
	if !strings.HasPrefix(got, `<svg class="hero" data-spot="check" viewBox="0 0 160 112"`) {
		t.Errorf("check is not the scene: %.80s", got)
	}
	if tile := heroSVG("person"); strings.Contains(tile, "data-spot") || !strings.Contains(tile, `class="tile"`) {
		t.Errorf("a name without a scene keeps its tile glyph: %.80s", tile)
	}
	for name := range heroGlyphs { // every old hero is still drawable
		if heroSVG(name) == "" {
			t.Errorf("%s: no illustration", name)
		}
	}
}

func TestPageArt(t *testing.T) {
	for _, c := range []struct {
		status     int
		title, msg string
		want       string
	}{
		{429, "Error", "Too many attempts. Wait a minute and try again.", "locked"},
		{400, "Error", msgLoginLimited, "locked"},
		{403, "Too many sessions", "x", "locked"},
		{400, "Error", "Invalid client.", "invalid-client"},
		{400, "Error", "Invalid redirect URI.", "invalid-client"},
		{400, "Error", "This link is invalid or has expired. Request a new one.", "expired"},
		{403, "Error", "Your session expired or the request was invalid. Go back and try again.", "expired"},
		{500, "Error", "Temporary error. Try again.", "alert"},
		{200, "Signed out", "You have been signed out.", "door"},
		{200, "Check your email", "x", "envelope"},
		{200, "Password updated", "x", "check"},
		{200, "Email confirmed", "x", "check"},
		{200, "Something else", "x", "compass"},
	} {
		if got := pageArt(c.status, c.title, c.msg); got != c.want {
			t.Errorf("pageArt(%d, %q, %q) = %q, want %q", c.status, c.title, c.msg, got, c.want)
		}
	}
}

func renderTmpl(t *testing.T, tm *template.Template, data any) string {
	t.Helper()
	var b bytes.Buffer
	if err := tm.Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The notice and error pages pick their scene from what happened, and stay inside
// the strict page policy (one nonce'd <style>, no style attribute, no image).
func TestNoticePagesShowTheirScene(t *testing.T) {
	for _, c := range []struct {
		status     int
		title, msg string
		want       string
	}{
		{400, "Error", "Invalid client.", "invalid-client"},
		{400, "Error", "This link is invalid or has expired. Request a new one.", "expired"},
		{429, "Error", "Too many sign-in attempts from this network. Wait a few minutes and try again.", "locked"},
		{500, "Error", "Temporary error. Try again.", "alert"},
		{200, "Signed out", "You have been signed out.", "door"},
		{200, "Check your email", "x", "envelope"},
		{200, "Password updated", "x", "check"},
		{200, "Other", "x", "compass"},
	} {
		out := renderTmpl(t, pageTmpl, pageData{Title: c.title, Nonce: "N", Message: c.msg, Status: c.status, Art: pageArt(c.status, c.title, c.msg)})
		if !strings.Contains(out, `data-spot="`+c.want+`"`) {
			t.Errorf("%d %q: want scene %s", c.status, c.msg, c.want)
		}
		if strings.Count(out, `<svg class="hero"`) != 1 || strings.Contains(out, "style=") || strings.Contains(out, "<img") {
			t.Errorf("%d %q: page policy violated", c.status, c.msg)
		}
	}
	// a page that does not set Art keeps the old defaults
	if out := renderTmpl(t, pageTmpl, pageData{Title: "t", Nonce: "N", Message: "m", Status: 404}); !strings.Contains(out, `data-spot="alert"`) {
		t.Error("an error page without Art shows the generic alert")
	}
}

func TestStepAndApprovalPagesShowTheirScene(t *testing.T) {
	for name, c := range map[string]struct {
		out  string
		want string
	}{
		"device entry":    {renderTmpl(t, deviceTmpl, deviceView{Nonce: "N", Mode: "entry"}), "devices"},
		"device approved": {renderTmpl(t, deviceTmpl, deviceView{Nonce: "N", Mode: "done", Approved: true}), "check"},
		"device denied":   {renderTmpl(t, deviceTmpl, deviceView{Nonce: "N", Mode: "done"}), "denied"},
		"ciba pending":    {renderTmpl(t, cibaTmpl, cibaView{Nonce: "N", Mode: "approve"}), "bell"},
		"ciba denied":     {renderTmpl(t, cibaTmpl, cibaView{Nonce: "N", Mode: "done"}), "denied"},
		"logout":          {renderTmpl(t, logoutTmpl, logoutView{Nonce: "N"}), "door"},
		"passkeys empty":  {renderTmpl(t, pkAcctTmpl, pkAcctData{Nonce: "N"}), "no-passkeys"},
		"passkeys some":   {renderTmpl(t, pkAcctTmpl, pkAcctData{Nonce: "N", Creds: []pkCredView{{Name: "Laptop"}}}), "fingerprint"},
		"two-step setup":  {renderTmpl(t, stepTemplate(enrollBody), StepData{Nonce: "N", Data: mfaPageData{Secret: "S"}}), "shield-code"},
		"consent":         {renderTmpl(t, stepTemplate(consentBody), StepData{Nonce: "N", Data: consentView{ClientName: "Acme"}}), "shield-check"},
	} {
		if !strings.Contains(c.out, `data-spot="`+c.want+`"`) {
			t.Errorf("%s: want scene %s", name, c.want)
		}
		if strings.Contains(c.out, "style=") {
			t.Errorf("%s: inline style", name)
		}
	}
}

func TestAccountCheckup(t *testing.T) {
	cases := []struct {
		name  string
		v     acctView
		score int
		n     int
	}{
		{"nothing offered", acctView{}, 0, 0},
		{"all good", acctView{Email: "a@b", EmailVerified: true, TOTP: true, TOTPOn: true, Passkeys: true, PasskeyCount: 1}, 100, 3},
		{"one of three", acctView{Email: "a@b", EmailVerified: true, TOTP: true, Passkeys: true}, 33, 3},
		{"no email on file", acctView{TOTP: true, TOTPOn: true, Passkeys: true}, 50, 2},
		{"nothing done", acctView{Email: "a@b", TOTP: true, Passkeys: true}, 0, 3},
	}
	for _, c := range cases {
		c.v.checkup()
		if c.v.Score != c.score || len(c.v.Checks) != c.n {
			t.Errorf("%s: score %d with %d checks, want %d with %d", c.name, c.v.Score, len(c.v.Checks), c.score, c.n)
		}
	}
}

func acctOverview(v acctView) string {
	v.Nonce, v.Title, v.Realm, v.Username, v.Base, v.Action = "N", "Overview", "r", "ada", "/a", "/a"
	return renderTmplNoT(accountTmpl, v)
}

func renderTmplNoT(tm *template.Template, data any) string {
	var b bytes.Buffer
	if err := tm.Execute(&b, data); err != nil {
		panic(err)
	}
	return b.String()
}

func TestAccountCheckupAndEmptyStatesRender(t *testing.T) {
	bad := acctView{Email: "a@b", EmailVerified: true, TOTP: true, Passkeys: true}
	bad.checkup()
	out := acctOverview(bad)
	for _, want := range []string{`data-spot="checkup-warn"`, `stroke-dasharray="33 100"`, "Needs attention: 33%", "To do", "Done", "Security checkup"} {
		if !strings.Contains(out, want) {
			t.Errorf("needs attention: missing %q", want)
		}
	}
	good := acctView{Email: "a@b", EmailVerified: true, TOTP: true, TOTPOn: true, Passkeys: true, PasskeyCount: 1}
	good.checkup()
	out = acctOverview(good)
	for _, want := range []string{`data-spot="checkup-ok"`, `stroke-dasharray="100 100"`, "All good"} {
		if !strings.Contains(out, want) {
			t.Errorf("all good: missing %q", want)
		}
	}
	if strings.Contains(out, "Needs attention") {
		t.Error("all good page says it needs attention")
	}
	if out := acctOverview(acctView{}); strings.Contains(out, "Security checkup") {
		t.Error("a realm that offers no protection has no checkup")
	}

	for page, spot := range map[string]string{"devices": "no-devices", "applications": "no-apps", "agents": "no-agents"} {
		out := acctOverview(acctView{Page: page})
		if !strings.Contains(out, `data-spot="`+spot+`"`) || !strings.Contains(out, `class="empty"`) {
			t.Errorf("%s: empty state missing", page)
		}
	}
	// with content there is no empty state
	if out := acctOverview(acctView{Page: "agents", Agents: []acctAgentRow{{Name: "bot", Enabled: true}}}); strings.Contains(out, "no-agents") {
		t.Error("agents listed but the empty state is shown")
	}
}

// The scenes of lists and the checkup are page content and always shown; the
// generic heroes still give way to a realm logo.
func TestStateHeroesDoNotGiveWayToALogo(t *testing.T) {
	src := withTheme(`<html<!--loc-->><head><!--theme--></head><body><main><!--hero:no-devices--><!--hero:lock--></main></body></html>`)
	i := strings.Index(src, `data-spot="no-devices"`)
	j := strings.Index(src, `data-spot="lock"`)
	if i < 0 || j < 0 {
		t.Fatal("scenes missing")
	}
	head := src[:i]
	if k := strings.LastIndex(head, "<main>"); strings.Contains(head[k:], "$.L.Logo") {
		t.Error("an empty state gives way to the realm logo")
	}
	if !strings.Contains(src[i:j], "{{if $.L.Logo}}") {
		t.Error("the sign-in lock no longer gives way to the realm logo")
	}
}

// Through the real handlers: the unknown-client error, the sign-out page and the
// device page show their scenes and keep the strict policy.
func TestScenesThroughTheHandlers(t *testing.T) {
	e := newAEnv(t, true)
	for name, c := range map[string]struct{ path, want string }{
		"invalid client": {"/realms/r" + oidcPath + "/auth?client_id=nope", "invalid-client"},
		"logout":         {"/realms/r" + oidcPath + "/logout", "door"},
		"device":         {"/realms/r/device", "devices"},
	} {
		w := e.page(c.path, "en")
		body := w.Body.String()
		if !strings.Contains(body, `data-spot="`+c.want+`"`) {
			t.Errorf("%s: want scene %s in %d: %.200s", name, c.want, w.Code, body)
		}
		csp := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "img-src") || strings.Contains(csp, "unsafe-inline") {
			t.Errorf("%s: policy changed: %s", name, csp)
		}
		if strings.Contains(body, "style=") || strings.Contains(body, "<img") {
			t.Errorf("%s: inline style or image", name)
		}
	}
}
