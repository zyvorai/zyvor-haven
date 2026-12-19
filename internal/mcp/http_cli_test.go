// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- HTTP transport ----

type issuer struct {
	srv *httptest.Server
	key *ecdsa.PrivateKey
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	is := &issuer{key: k}
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/demo/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		jsonOut(w, 200, map[string]string{"issuer": is.srv.URL + "/realms/demo", "jwks_uri": is.srv.URL + "/realms/demo/jwks"})
	})
	mux.HandleFunc("/realms/demo/jwks", func(w http.ResponseWriter, r *http.Request) {
		b := func(n []byte) string { return base64.RawURLEncoding.EncodeToString(n) }
		jsonOut(w, 200, map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
			"x": b(k.X.FillBytes(make([]byte, 32))), "y": b(k.Y.FillBytes(make([]byte, 32)))}}})
	})
	is.srv = httptest.NewServer(mux)
	t.Cleanup(is.srv.Close)
	return is
}

func (is *issuer) sign(claims map[string]any, key *ecdsa.PrivateKey) string {
	hdr, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "k1", "typ": "JWT"})
	pl, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pl)
	d := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, key, d[:])
	return in + "." + base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

func (is *issuer) claims(mut func(map[string]any)) map[string]any {
	c := map[string]any{"iss": is.srv.URL + "/realms/demo", "sub": "u1", "aud": []string{"c1", "https://mcp.example.com/mcp"},
		"scope": "haven:mcp other", "exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix()}
	if mut != nil {
		mut(c)
	}
	return c
}

func post(t *testing.T, h http.Handler, token, origin, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`

func TestHTTPStaticTokenAndOrigin(t *testing.T) {
	x := newHarness(t, nil)
	h := x.srv.HTTPHandler(&HTTPAuth{Static: func() string { return "shared-0123456789" }}, []string{"https://ok.example"}, "", nil)
	if rr := post(t, h, "", "", ping); rr.Code != 401 || rr.Header().Get("WWW-Authenticate") == "" {
		t.Errorf("no token: %d", rr.Code)
	}
	if rr := post(t, h, "wrong-0123456789", "", ping); rr.Code != 401 {
		t.Errorf("wrong token: %d", rr.Code)
	}
	if rr := post(t, h, "shared-0123456789", "", ping); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"result"`) {
		t.Errorf("good token: %d %s", rr.Code, rr.Body)
	}
	if rr := post(t, h, "shared-0123456789", "https://evil.example", ping); rr.Code != 403 {
		t.Errorf("foreign origin: %d", rr.Code)
	}
	for _, o := range []string{"http://localhost:3000", "http://127.0.0.1:1", "https://ok.example"} {
		if rr := post(t, h, "shared-0123456789", o, ping); rr.Code != 200 {
			t.Errorf("origin %s: %d", o, rr.Code)
		}
	}
	if rr := post(t, h, "shared-0123456789", "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); rr.Code != 202 {
		t.Errorf("notification: %d", rr.Code)
	}
	if rr := post(t, h, "shared-0123456789", "", `{bad`); rr.Code != 200 || !strings.Contains(rr.Body.String(), "-32700") {
		t.Errorf("malformed body: %d %s", rr.Code, rr.Body)
	}
	get := httptest.NewRequest("GET", "/mcp", nil)
	get.Header.Set("Authorization", "Bearer shared-0123456789")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, get)
	if rr.Code != 405 {
		t.Errorf("GET: %d", rr.Code)
	}
	big := httptest.NewRecorder()
	h.ServeHTTP(big, func() *http.Request {
		r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(make([]byte, maxMessage+10)))
		r.Header.Set("Authorization", "Bearer shared-0123456789")
		return r
	}())
	if big.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize: %d", big.Code)
	}
	// With nothing configured, the endpoint is closed.
	closed := x.srv.HTTPHandler(&HTTPAuth{}, nil, "", nil)
	if rr := post(t, closed, "anything-0123456789", "", ping); rr.Code != 401 {
		t.Errorf("unconfigured auth must refuse: %d", rr.Code)
	}
}

func TestHTTPHavenIssuedTokens(t *testing.T) {
	is := newIssuer(t)
	x := newHarness(t, nil)
	auth := &HTTPAuth{Issuer: is.srv.URL + "/realms/demo", Audience: "https://mcp.example.com/mcp", HTTP: NewHTTPClient(nil)}
	h := x.srv.HTTPHandler(auth, nil, "https://mcp.example.com/mcp", nil)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, c := range map[string]struct {
		tok  string
		want int
	}{
		"valid":           {is.sign(is.claims(nil), is.key), 200},
		"valid via agent": {is.sign(is.claims(func(m map[string]any) { m["act"] = map[string]any{"sub": "agent:a"} }), is.key), 200},
		"expired":         {is.sign(is.claims(func(m map[string]any) { m["exp"] = time.Now().Add(-time.Minute).Unix() }), is.key), 401},
		"wrong audience":  {is.sign(is.claims(func(m map[string]any) { m["aud"] = "https://other.example" }), is.key), 401},
		"missing scope":   {is.sign(is.claims(func(m map[string]any) { m["scope"] = "other" }), is.key), 401},
		"wrong issuer":    {is.sign(is.claims(func(m map[string]any) { m["iss"] = "https://evil.example" }), is.key), 401},
		"foreign key":     {is.sign(is.claims(nil), other), 401},
		"not yet valid":   {is.sign(is.claims(func(m map[string]any) { m["nbf"] = time.Now().Add(time.Hour).Unix() }), is.key), 401},
		"garbage":         {"a.b.c", 401},
		"not a jwt":       {"plainstring-0123456789", 401},
	} {
		if rr := post(t, h, c.tok, "", ping); rr.Code != c.want {
			t.Errorf("%s: got %d want %d", name, rr.Code, c.want)
		}
	}
	// 401 challenge names the RFC 9728 metadata document, which is served.
	rr := post(t, h, "", "", ping)
	if ch := rr.Header().Get("WWW-Authenticate"); !strings.Contains(ch, "resource_metadata=") {
		t.Errorf("challenge: %q", ch)
	}
	req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil)
	mr := httptest.NewRecorder()
	h.ServeHTTP(mr, req)
	var meta map[string]any
	if err := json.Unmarshal(mr.Body.Bytes(), &meta); err != nil || meta["resource"] != "https://mcp.example.com/mcp" || fmt.Sprint(meta["authorization_servers"]) != "["+auth.Issuer+"]" {
		t.Errorf("protected resource metadata: %v %v", meta, err)
	}
}

// ---- CLI ----

func run(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Main(context.Background(), args, func(k string) string { return env[k] }, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func TestCLIFlagsAndSafety(t *testing.T) {
	base := map[string]string{"HAVEN_URL": "https://haven.example.com", "HAVEN_REALM": "demo", "HAVEN_TOKEN": "tok-0123456789abcdef"}
	if c, _, e := run(t, base); c != 2 || !strings.Contains(e, "Usage") {
		t.Errorf("no args: %d %s", c, e)
	}
	if c, _, e := run(t, base, "bogus"); c != 2 || !strings.Contains(e, "unknown command") {
		t.Errorf("unknown: %d", c)
	}
	// Credentials are never accepted as flags.
	for _, f := range []string{"--token", "--password", "--secret", "--agent-credential", "--api-key"} {
		if c, _, e := run(t, base, "serve", f, "x"); c != 2 || !strings.Contains(e, "not defined") {
			t.Errorf("%s must not exist: %d %s", f, c, e)
		}
	}
	if c, _, e := run(t, base, "serve", "--allow-destructive"); c != 2 || !strings.Contains(e, "--allow-write") {
		t.Errorf("destructive without write: %d %s", c, e)
	}
	if c, _, e := run(t, map[string]string{"HAVEN_URL": "https://h.example.com"}, "serve"); c != 2 || !strings.Contains(e, "no credential") {
		t.Errorf("no credential: %d %s", c, e)
	}
	if c, _, e := run(t, map[string]string{"HAVEN_TOKEN": "x"}, "serve"); c != 2 || !strings.Contains(e, "HAVEN_URL") {
		t.Errorf("no url: %d %s", c, e)
	}
	if c, _, e := run(t, map[string]string{"HAVEN_URL": "http://haven.example.com", "HAVEN_TOKEN": "x"}, "serve"); c != 2 || !strings.Contains(e, "clear text") {
		t.Errorf("http: %d %s", c, e)
	}
	if c, _, e := run(t, map[string]string{"HAVEN_URL": "https://h", "HAVEN_AGENT_CLIENT_ID": "agent-x", "HAVEN_AGENT_CREDENTIAL": "hvag_x"}, "serve"); c != 2 || !strings.Contains(e, "HAVEN_REALM") {
		t.Errorf("agent without realm: %d %s", c, e)
	}
	if c, _, e := run(t, map[string]string{"HAVEN_URL": "https://h", "HAVEN_REALM": "demo", "HAVEN_AGENT_CLIENT_ID": "agent-x"}, "serve"); c != 2 || !strings.Contains(e, "agent credential") {
		t.Errorf("agent without credential: %d %s", c, e)
	}
	if c, _, e := run(t, base, "serve", "--transport", "http"); c != 1 || !strings.Contains(e, "needs authentication") {
		t.Errorf("http without auth: %d %s", c, e)
	}
	if c, _, e := run(t, base, "serve", "--transport", "carrier-pigeon"); c != 2 {
		t.Errorf("bad transport: %d %s", c, e)
	}
	// The tool list reflects the flags.
	_, ro, _ := run(t, base, "tools")
	_, rw, _ := run(t, base, "tools", "--allow-write")
	_, de, _ := run(t, base, "tools", "--allow-write", "--allow-destructive")
	_, al, _ := run(t, base, "tools", "--allow-tools", "list_realms,list_users")
	if strings.Contains(ro, "create_client") || !strings.Contains(rw, "create_client") || strings.Contains(rw, "delete_client") || !strings.Contains(de, "delete_client") || strings.Count(al, "\n") != 2 {
		t.Errorf("tool lists wrong:\nro=%d rw=%d de=%d al=%q", strings.Count(ro, "\n"), strings.Count(rw, "\n"), strings.Count(de, "\n"), al)
	}
	if _, o, _ := run(t, map[string]string{"HAVEN_URL": base["HAVEN_URL"], "HAVEN_TOKEN": "x", "HAVEN_MCP_READ_ONLY": "true"}, "tools", "--allow-write"); strings.Contains(o, "create_client") {
		t.Error("HAVEN_MCP_READ_ONLY must win over --allow-write")
	}
}

func TestCLIServeStdioEndToEnd(t *testing.T) {
	fk := newFake(t)
	tokFile := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokFile, []byte(adminToken+"\n"), 0o600)
	env := map[string]string{"HAVEN_URL": fk.srv.URL, "HAVEN_REALM": "demo", "HAVEN_TOKEN_FILE": tokFile}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_realms","arguments":{}}}`,
	}, "\n") + "\n"
	var out, errb bytes.Buffer
	code := Main(context.Background(), []string{"serve"}, func(k string) string { return env[k] }, strings.NewReader(in), &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdout must carry exactly the 2 replies, got %d: %q", len(lines), out.String())
	}
	if !strings.Contains(out.String(), `"realm":"demo"`) {
		t.Errorf("list_realms result missing: %s", out.String())
	}
	if strings.Contains(out.String()+errb.String(), adminToken) {
		t.Error("token leaked to stdout or stderr")
	}
}

func TestCLIAgentIdentityEndToEnd(t *testing.T) {
	fk := newFake(t)
	var form string
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/demo/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		form = string(b)
		jsonOut(w, 200, map[string]any{"access_token": adminToken, "expires_in": 300, "token_type": "Bearer"})
	})
	mux.HandleFunc("/admin/v1/", func(w http.ResponseWriter, r *http.Request) { fk.handle(w, r) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	credFile := filepath.Join(t.TempDir(), "cred")
	_ = os.WriteFile(credFile, []byte("hvag_testcredential0123456789\n"), 0o600)
	env := map[string]string{"HAVEN_URL": srv.URL, "HAVEN_REALM": "demo", "HAVEN_AGENT_CLIENT_ID": "agent-t", "HAVEN_AGENT_CREDENTIAL_FILE": credFile,
		"HAVEN_ADMIN_AUDIENCE": "https://public.example.com/admin/v1"}
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_realms","arguments":{}}}` + "\n"
	run := func(extra ...string) string {
		var out, errb bytes.Buffer
		if c := Main(context.Background(), append([]string{"serve"}, extra...), func(k string) string { return env[k] }, strings.NewReader(call), &out, &errb); c != 0 {
			t.Fatalf("exit %d: %s", c, errb.String())
		}
		if strings.Contains(out.String()+errb.String(), "hvag_testcredential") {
			t.Error("credential leaked")
		}
		return out.String()
	}
	if o := run(); !strings.Contains(o, `"realm":"demo"`) {
		t.Fatalf("list_realms through an agent token: %s", o)
	}
	for _, want := range []string{"audience=https%3A%2F%2Fpublic.example.com%2Fadmin%2Fv1", "scope=haven%3Aadmin%3Aread", "client_id=agent-t"} {
		if !strings.Contains(form, want) {
			t.Errorf("read-only server must ask for %s: %s", want, form)
		}
	}
	run("--allow-write")
	if !strings.Contains(form, "scope=haven%3Aadmin%3Awrite") {
		t.Errorf("--allow-write must ask for the write scope: %s", form)
	}
}
