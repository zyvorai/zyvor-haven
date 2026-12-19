// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/zyvorai/haven/internal/idp/clientlogo"
	"github.com/zyvorai/haven/internal/idp/core"
)

const testMark = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#ff7a2e"/><stop offset="1" stop-color="#d9480f"/></linearGradient></defs><path d="M32 5 56 18.5v27L32 59 8 45.5v-27z" fill="url(#g)"/></svg>`

func testPNG(t *testing.T) clientlogo.Image {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewNRGBA(image.Rect(0, 0, 16, 16))); err != nil {
		t.Fatal(err)
	}
	img, err := clientlogo.Parse(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// setLogo stores a validated logo for a client of realm r.
func setLogo(t *testing.T, st core.Store, clientID string, img clientlogo.Image) core.Client {
	t.Helper()
	ctx := context.Background()
	cl, err := st.GetClientByClientID(ctx, "r", clientID)
	if err != nil {
		t.Fatal(err)
	}
	ls, ok := core.StoreAs[core.ClientLogoStore](st)
	if !ok {
		t.Fatal("store keeps no client logos")
	}
	if err := ls.PutClientLogo(ctx, "r", cl.ID, core.ClientLogo{Type: img.Type, Data: img.Data, Version: img.Version()}); err != nil {
		t.Fatal(err)
	}
	cl, _ = st.GetClientByClientID(ctx, "r", clientID)
	return cl
}

func logoPath(clientID string) string { return "/realms/r/clients/" + clientID + "/logo" }

func TestClientLogoRoute(t *testing.T) {
	e := newAEnv(t, false)
	png1 := testPNG(t)
	setLogo(t, e.st, "app", png1)

	w := e.page(logoPath("app")+"?v=x", "")
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), png1.Data) {
		t.Fatalf("%d, %d bytes", w.Code, w.Body.Len())
	}
	h := w.Header()
	if h.Get("Content-Type") != "image/png" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("ETag") != `"`+png1.Version()+`"` || !strings.Contains(h.Get("Cache-Control"), "max-age=31536000") ||
		h.Get("Content-Security-Policy") != "default-src 'none'; sandbox; frame-ancestors 'none'" {
		t.Errorf("headers %v", h)
	}
	if h.Get("Set-Cookie") != "" {
		t.Error("the logo response sets a cookie")
	}

	// Revalidation.
	for _, inm := range []string{`"` + png1.Version() + `"`, `W/"` + png1.Version() + `"`, `"zzz", "` + png1.Version() + `"`, "*"} {
		req := httptest.NewRequest("GET", logoPath("app"), nil)
		req.Header.Set("If-None-Match", inm)
		if w := e.do(req); w.Code != 304 || w.Body.Len() != 0 || w.Header().Get("ETag") == "" {
			t.Errorf("If-None-Match %s: %d", inm, w.Code)
		}
	}
	req := httptest.NewRequest("GET", logoPath("app"), nil)
	req.Header.Set("If-None-Match", `"old"`)
	if w := e.do(req); w.Code != 200 {
		t.Errorf("stale etag: %d", w.Code)
	}

	// SVG gets inline styles allowed, nothing else.
	svg, err := clientlogo.Parse([]byte(testMark))
	if err != nil {
		t.Fatal(err)
	}
	setLogo(t, e.st, "app", svg)
	w = e.page(logoPath("app"), "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/svg+xml" ||
		w.Header().Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'; sandbox; frame-ancestors 'none'" {
		t.Errorf("svg: %d %v", w.Code, w.Header())
	}

	// No logo, unknown client, unknown realm, other realm's client: 404 with no image headers.
	ctx := context.Background()
	if err := e.st.CreateClient(ctx, core.Client{Realm: "r", ClientID: "bare", Enabled: true, Public: true}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{logoPath("bare"), logoPath("nope"), "/realms/nope/clients/app/logo"} {
		if w := e.page(p, ""); w.Code != 404 || strings.HasPrefix(w.Header().Get("Content-Type"), "image/") {
			t.Errorf("%s: %d %v", p, w.Code, w.Header())
		}
	}
	// Only GET and HEAD.
	if w := e.do(httptest.NewRequest("POST", logoPath("app"), nil)); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
	if w := e.do(httptest.NewRequest("HEAD", logoPath("app"), nil)); w.Code != 200 {
		t.Errorf("HEAD: %d", w.Code)
	}
}

// What the database holds is not trusted: a tampered row is not served.
func TestClientLogoRouteRechecksStoredBytes(t *testing.T) {
	e := newAEnv(t, false)
	cl, _ := e.st.GetClientByClientID(context.Background(), "r", "app")
	ls, _ := core.StoreAs[core.ClientLogoStore](e.st)
	for name, l := range map[string]core.ClientLogo{
		"html as png":     {Type: "image/png", Data: []byte("<html><script>alert(1)</script>"), Version: "t1"},
		"script in svg":   {Type: "image/svg+xml", Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><script>alert(1)</script></svg>`), Version: "t2"},
		"svg not rebuilt": {Type: "image/svg+xml", Data: []byte(testMark), Version: clientlogo.Version([]byte(testMark))},
		"wrong version":   {Type: "image/png", Data: testPNG(t).Data, Version: "not-the-hash"},
		"type mismatch":   {Type: "image/jpeg", Data: testPNG(t).Data, Version: testPNG(t).Version()},
	} {
		if err := ls.PutClientLogo(context.Background(), "r", cl.ID, l); err != nil {
			t.Fatal(err)
		}
		if w := e.page(logoPath("app"), ""); w.Code != 404 {
			t.Errorf("%s: served with %d (%s)", name, w.Code, w.Header().Get("Content-Type"))
		}
	}
}

func TestClientLogoRouteWithoutLogoStore(t *testing.T) {
	e := newAEnv(t, false)
	e.h.cfg.Store = noLogoStore{e.st}
	if w := e.page(logoPath("app"), ""); w.Code != 404 {
		t.Errorf("%d", w.Code)
	}
	// And the login page falls back to the tile.
	if body := must200(t, e.page(uiAuthPath(""), "")); !strings.Contains(body, `class="tile h`) {
		t.Error("tile missing")
	}
}

// noLogoStore hides the optional ClientLogoStore of the embedded store.
type noLogoStore struct{ core.Store }

var srcRE = regexp.MustCompile(`<img [^>]*src="([^"]*)"`)

// Every image on a hosted page is one of ours: same origin, relative.
func assertOnlyOwnImages(t *testing.T, what, body string, want ...string) {
	t.Helper()
	var got []string
	for _, m := range srcRE.FindAllStringSubmatch(body, -1) {
		got = append(got, m[1])
		if !strings.HasPrefix(m[1], "/realms/") || strings.Contains(m[1], "//") || strings.Contains(strings.ToLower(m[1]), "http") {
			t.Errorf("%s: image source %q is not a same-origin path", what, m[1])
		}
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("%s: images %v, want %v", what, got, want)
	}
}

func TestLoginPageShowsClientLogo(t *testing.T) {
	e := newAEnv(t, false)

	// Without a logo: the generated tile, and a policy that needs no images.
	w := e.page(uiAuthPath(""), "")
	body := must200(t, w)
	if !strings.Contains(body, `class="tile h`) || strings.Contains(body, "<img") || strings.Contains(w.Header().Get("Content-Security-Policy"), "img-src") {
		t.Errorf("no logo: tile expected, no img, no img-src (%s)", w.Header().Get("Content-Security-Policy"))
	}

	// With a logo: the image replaces the tile; the policy gains img-src 'self' and nothing else.
	img := testPNG(t)
	setLogo(t, e.st, "app", img)
	w = e.page(uiAuthPath(""), "")
	body = must200(t, w)
	want := logoPath("app") + "?v=" + img.Version()
	assertOnlyOwnImages(t, "login", body, want)
	if strings.Contains(body, `class="tile`) || strings.Contains(body, `<svg class="hero"`) {
		t.Error("tile or hero still shown next to the logo")
	}
	if !strings.Contains(body, `<img class="clogo" src="`+want+`" alt="" width="72" height="72"`) {
		t.Errorf("markup: %s", afterStyle(body))
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.HasPrefix(csp, "default-src 'none'; img-src 'self'; style-src 'nonce-") || strings.Contains(csp, "unsafe") ||
		strings.Contains(csp, "data:") || strings.Contains(csp, "http") || strings.Contains(csp, "*") {
		t.Errorf("CSP with a logo: %s", csp)
	}
	if got := regexp.MustCompile(`img-src [^;]*`).FindAllString(csp, -1); len(got) != 1 {
		t.Errorf("img-src appears %d times: %s", len(got), csp)
	}

	// The realm's own logo does not hide the client's; the client's is the more specific.
	putBranding(t, e, core.Branding{LogoLight: uiLogo})
	body = must200(t, e.page(uiAuthPath(""), ""))
	assertOnlyOwnImages(t, "branded login", body, want)
	if strings.Contains(body, `<svg class="logo`) {
		t.Error("realm logo shown next to the client logo")
	}
	// A client without a logo keeps the realm's, as before.
	if err := e.st.CreateClient(context.Background(), core.Client{Realm: "r", ClientID: "other", Enabled: true, Public: true,
		AuthCodeFlow: true, RedirectURIs: []string{cb}}); err != nil {
		t.Fatal(err)
	}
	q := strings.Replace(uiAuthPath(""), "client_id=app", "client_id=other", 1)
	body = must200(t, e.page(q, ""))
	if !strings.Contains(body, `<svg class="logo`) || strings.Contains(body, "<img") {
		t.Error("realm logo expected for a client without a logo")
	}

	// A bad stored value is not rendered: version missing means no logo.
	cl, _ := e.st.GetClientByClientID(context.Background(), "r", "app")
	cl.LogoVersion = ""
	if got := e.h.clientLogoImg("r", cl); got != "" {
		t.Errorf("logo markup without version: %s", got)
	}
}

// A client id or realm name never breaks out of the attribute.
func TestClientLogoMarkupEscapes(t *testing.T) {
	p := &Provider{}
	got := string(p.clientLogoImg(`r"><x`, core.Client{ClientID: `a"onload="x`, LogoType: "image/png", LogoVersion: `v"><script>`}))
	if !regexp.MustCompile(`^<img class="clogo" src="[^"<>]*" alt="" width="72" height="72" decoding="async">$`).MatchString(got) {
		t.Errorf("markup %s", got)
	}
}

func TestLogoutAndDevicePagesShowClientLogo(t *testing.T) {
	// Sign-out confirmation, for the client named in the request.
	l := newLEnv(t, nil)
	img := testPNG(t)
	setLogo(t, l.st, "app", img)
	_, ck := l.session("s1", "u1", "app")
	w := l.do("GET", url.Values{"client_id": {"app"}}, nil, ck)
	body := w.Body.String()
	assertOnlyOwnImages(t, "logout", body, logoPath("app")+"?v="+img.Version())
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "img-src 'self';") || strings.Contains(body, `<svg class="hero"`) {
		t.Errorf("logout: %s", w.Header().Get("Content-Security-Policy"))
	}
	// Without a client, or with a client without a logo: the door, and no img-src.
	for name, q := range map[string]url.Values{"no client": nil, "unknown client": {"client_id": {"nope"}}} {
		w = l.do("GET", q, nil, ck)
		if strings.Contains(w.Body.String(), "<img") || strings.Contains(w.Header().Get("Content-Security-Policy"), "img-src") ||
			!strings.Contains(w.Body.String(), `<svg class="hero"`) {
			t.Errorf("logout %s: logo or policy leaked", name)
		}
	}

	// Device approval: the client's logo, not for the code entry page.
	d := newDEnv(t, devOpts{})
	setLogo(t, d.st, "cli", img)
	code, out, _ := d.post(devPath, url.Values{"client_id": {"cli"}, "scope": {"openid"}}, "", "", "")
	if code != 200 {
		t.Fatalf("device grant: %d %v", code, out)
	}
	b := d.browser()
	w = b.openAndLogin(devGrant{VerificationURIComplete: out["verification_uri_complete"].(string)}, "alice", "pw")
	assertOnlyOwnImages(t, "device approve", w.Body.String(), logoPath("cli")+"?v="+img.Version())
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "img-src 'self';") {
		t.Errorf("device CSP %s", w.Header().Get("Content-Security-Policy"))
	}
	entry := b.do("GET", base+"../device", nil)
	if strings.Contains(entry.Body.String(), "<img") || strings.Contains(entry.Header().Get("Content-Security-Policy"), "img-src") {
		t.Error("code entry page shows a client logo")
	}
}

func TestConsentPageShowsClientLogo(t *testing.T) {
	e := newConsentEnv(t, true, devOpts{})
	e.policy(core.ConsentPolicy{RequireAll: true})
	img := testPNG(t)
	setLogo(t, e.st, "app", img)
	b := e.browser()
	w := b.authorize(cq("app", map[string]string{"redirect_uri": cb}))
	if !isConsentPage(w) {
		t.Fatalf("not a consent page: %d %s", w.Code, w.Body)
	}
	assertOnlyOwnImages(t, "consent", w.Body.String(), logoPath("app")+"?v="+img.Version())
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "img-src 'self';") || strings.Contains(csp, "script-src") || strings.Contains(csp, "unsafe") {
		t.Errorf("consent CSP: %s", csp)
	}
}

// A DCR logo_uri is kept as metadata and nothing more: it is not fetched, it
// does not become the client's logo, and no hosted page shows it.
func TestDCRLogoURIIsMetadataOnly(t *testing.T) {
	n, err := validate(t, `{"redirect_uris":["https://a.example/cb"],"logo_uri":"https://cdn.example/logo.png"}`, core.DCRGrantTypes)
	if err != nil {
		t.Fatal(err)
	}
	if n.reg.LogoURI != "https://cdn.example/logo.png" || n.client.LogoType != "" || n.client.LogoVersion != "" {
		t.Errorf("logo_uri: reg %q, client %+v", n.reg.LogoURI, n.client)
	}
	// A URL is never accepted as the logo itself.
	if _, err := clientlogo.ParseDataURI("https://cdn.example/logo.png"); err == nil {
		t.Error("a URL was accepted as a logo")
	}
	e := newAEnv(t, false)
	if body := must200(t, e.page(uiAuthPath(""), "")); strings.Contains(body, "<img") {
		t.Error("login page shows an image for a client without a stored logo")
	}
}
