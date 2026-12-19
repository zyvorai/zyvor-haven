// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zyvorai/haven/internal/idp"
)

// ---- a fake Admin API ----

type rec struct {
	Method, Path, Reason, Via, Auth string
	Body                            string
}

type fake struct {
	mu      sync.Mutex
	srv     *httptest.Server
	reqs    []rec
	clients map[string]idp.Client // by uuid
	nextID  int
	users   map[string]idp.User
	roles   map[string][]string // user id -> roles
	realms  map[string]map[string]any
}

const adminToken = "tok-admin-0123456789abcdef"

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{clients: map[string]idp.Client{}, users: map[string]idp.User{}, roles: map[string][]string{}, realms: map[string]map[string]any{
		"demo":  {"realm": "demo", "enabled": true, "sslRequired": "none", "bruteForceProtected": false, "eventsEnabled": false, "adminEventsEnabled": false},
		"other": {"realm": "other", "enabled": true},
	}}
	f.clients["u1"] = idp.Client{ID: "u1", ClientID: "demo-app", Name: "Demo app", Enabled: true, PublicClient: true, StandardFlowEnabled: true,
		RedirectURIs: []string{"https://*.evil.example/cb"}, Attributes: map[string]string{}}
	f.clients["u2"] = idp.Client{ID: "u2", ClientID: "haven-admin", Name: "admin", Enabled: true, ServiceAccountsEnabled: true}
	f.users["usr1"] = idp.User{ID: "usr1", Username: "alice", Email: "alice@example.com", Enabled: true}
	f.users["usr2"] = idp.User{ID: "usr2", Username: "root", Enabled: true}
	f.roles["usr2"] = []string{"haven-admin"}
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/v1/", f.handle)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) last() rec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs[len(f.reqs)-1]
}

func (f *fake) count(method, prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.reqs {
		if r.Method == method && strings.HasPrefix(r.Path, prefix) {
			n++
		}
	}
	return n
}

func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fake) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, rec{r.Method, r.URL.Path, r.Header.Get("X-Haven-Reason"), r.Header.Get("X-Haven-Via"), r.Header.Get("Authorization"), string(body)})
	if r.Header.Get("Authorization") != "Bearer "+adminToken {
		jsonOut(w, 401, map[string]string{"error": "invalid or missing token"})
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/admin/v1")
	seg := strings.Split(strings.Trim(p, "/"), "/")
	switch {
	case p == "/status":
		jsonOut(w, 200, map[string]any{"connected": true, "version": "test", "realmCount": 2})
	case p == "/realms" && r.Method == "GET":
		out := []map[string]any{}
		for _, v := range f.realms {
			out = append(out, v)
		}
		jsonOut(w, 200, out)
	case len(seg) == 2 && seg[0] == "realms":
		rl, ok := f.realms[seg[1]]
		if !ok {
			jsonOut(w, 404, map[string]string{"error": "not found"})
			return
		}
		if r.Method == "PUT" {
			var in map[string]any
			_ = json.Unmarshal(body, &in)
			f.realms[seg[1]] = in
			w.WriteHeader(204)
			return
		}
		jsonOut(w, 200, rl)
	case len(seg) == 3 && seg[2] == "clients" && r.Method == "GET":
		var out []idp.Client
		for _, c := range f.clients {
			if q := r.URL.Query().Get("clientId"); q == "" || q == c.ClientID {
				out = append(out, c)
			}
		}
		jsonOut(w, 200, out)
	case len(seg) == 3 && seg[2] == "clients" && r.Method == "POST":
		var c idp.Client
		if err := json.Unmarshal(body, &c); err != nil {
			jsonOut(w, 400, map[string]string{"error": "invalid JSON body"})
			return
		}
		f.nextID++
		c.ID = fmt.Sprintf("new%d", f.nextID)
		f.clients[c.ID] = c
		resp := map[string]string{"id": c.ID}
		if !c.PublicClient {
			resp["secret"] = "s3cr3t-value-" + c.ID + "-0123456789"
		}
		jsonOut(w, 201, resp)
	case len(seg) == 4 && seg[2] == "clients":
		c, ok := f.clients[seg[3]]
		if !ok {
			jsonOut(w, 404, map[string]string{"error": "not found"})
			return
		}
		switch r.Method {
		case "GET":
			jsonOut(w, 200, c)
		case "PUT":
			var in idp.Client
			_ = json.Unmarshal(body, &in)
			in.ID = c.ID
			f.clients[c.ID] = in
			w.WriteHeader(204)
		case "DELETE":
			delete(f.clients, c.ID)
			w.WriteHeader(204)
		}
	case len(seg) == 5 && seg[2] == "clients" && seg[4] == "secret" && r.Method == "POST":
		jsonOut(w, 200, map[string]string{"type": "secret", "value": "rotated-secret-value-0123456789"})
	case len(seg) == 3 && seg[2] == "users" && r.Method == "GET":
		out := []idp.User{}
		for _, u := range f.users {
			if s := r.URL.Query().Get("search"); s == "" || strings.Contains(u.Username, s) {
				out = append(out, u)
			}
		}
		jsonOut(w, 200, out)
	case len(seg) == 3 && seg[2] == "users" && r.Method == "POST":
		var u idp.User
		_ = json.Unmarshal(body, &u)
		f.nextID++
		u.ID = fmt.Sprintf("nu%d", f.nextID)
		f.users[u.ID] = u
		jsonOut(w, 201, map[string]string{"id": u.ID})
	case len(seg) == 4 && seg[2] == "users":
		u, ok := f.users[seg[3]]
		if !ok {
			jsonOut(w, 404, map[string]string{"error": "not found"})
			return
		}
		if r.Method == "DELETE" {
			delete(f.users, u.ID)
			w.WriteHeader(204)
			return
		}
		jsonOut(w, 200, u)
	case len(seg) == 5 && seg[2] == "users" && seg[4] == "roles":
		rm := []idp.Role{}
		for _, n := range f.roles[seg[3]] {
			rm = append(rm, idp.Role{Name: n})
		}
		jsonOut(w, 200, map[string]any{"realmMappings": rm})
	case len(seg) == 5 && seg[2] == "users" && seg[4] == "grants" && r.Method == "POST":
		jsonOut(w, 201, idp.RoleGrant{ID: "g1", UserID: seg[3], Role: "viewer", State: "active"})
	case len(seg) == 3 && seg[2] == "groups":
		jsonOut(w, 200, []idp.Group{{ID: "grp1", Name: "staff", Path: "/staff"}})
	case len(seg) == 6 && seg[2] == "users" && seg[4] == "groups" && r.Method == "PUT":
		w.WriteHeader(204)
	case len(seg) == 3 && seg[2] == "agents" && r.Method == "POST":
		jsonOut(w, 201, map[string]any{"id": "ag1", "clientId": "agent-x", "name": "n"})
	case len(seg) == 4 && seg[2] == "sessions" && r.Method == "DELETE":
		w.WriteHeader(204)
	case len(seg) == 3 && seg[2] == "keys":
		jsonOut(w, 200, []idp.Key{{Kid: "k1", Status: "ACTIVE", Type: "EC"}})
	case len(seg) == 3 && seg[2] == "events":
		jsonOut(w, 200, []idp.AdminEvent{{Time: 1700000000000, OperationType: "CREATE", ResourceType: "CLIENT", ResourcePath: "x | via=mcp by=agent:a reason=because"}})
	default:
		jsonOut(w, 404, map[string]string{"error": "not found"})
	}
}

// ---- harness ----

type harness struct {
	t   *testing.T
	f   *fake
	h   *Haven
	srv *Server
	id  int
	dir string
}

func newHarness(t *testing.T, mut func(*Policy)) *harness {
	t.Helper()
	f := newFake(t)
	dir := t.TempDir()
	p := DefaultPolicy()
	p.Realm, p.AdminRealm, p.SecretDir = "demo", "other", filepath.Join(dir, "secrets")
	if mut != nil {
		mut(&p)
	}
	api := &Client{Base: f.srv.URL + "/admin/v1", Name: "Haven Admin API", Tokens: NewStaticToken(adminToken, ""), HTTP: NewHTTPClient(nil), Via: "mcp"}
	h := New(api, nil, p, nil)
	return &harness{t: t, f: f, h: h, srv: h.Server("test"), dir: dir}
}

func (x *harness) rpc(method string, params any) map[string]any {
	x.t.Helper()
	x.id++
	msg := map[string]any{"jsonrpc": "2.0", "id": x.id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	b, _ := json.Marshal(msg)
	out := x.srv.Handle(context.Background(), b)
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		x.t.Fatalf("bad reply %q: %v", out, err)
	}
	return m
}

// call runs a tool and returns (isError, text).
func (x *harness) call(name string, args any) (bool, string) {
	x.t.Helper()
	m := x.rpc("tools/call", map[string]any{"name": name, "arguments": args})
	if e, ok := m["error"]; ok {
		return true, fmt.Sprint(e)
	}
	res := m["result"].(map[string]any)
	txt := res["content"].([]any)[0].(map[string]any)["text"].(string)
	return res["isError"].(bool), txt
}

func (x *harness) ok(name string, args any) map[string]any {
	x.t.Helper()
	isErr, txt := x.call(name, args)
	if isErr {
		x.t.Fatalf("%s: unexpected error: %s", name, txt)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(txt), &m); err != nil {
		x.t.Fatalf("%s: not JSON: %v: %s", name, err, txt)
	}
	return m
}

func (x *harness) fails(name string, args any, want string) string {
	x.t.Helper()
	isErr, txt := x.call(name, args)
	if !isErr {
		x.t.Fatalf("%s: expected an error containing %q, got success: %s", name, want, txt)
	}
	if !strings.Contains(txt, want) {
		x.t.Fatalf("%s: error %q does not contain %q", name, txt, want)
	}
	return txt
}

func toolNames(x *harness) map[string]bool {
	m := x.rpc("tools/list", nil)["result"].(map[string]any)["tools"].([]any)
	out := map[string]bool{}
	for _, t := range m {
		out[t.(map[string]any)["name"].(string)] = true
	}
	return out
}

const why = "ticket 123: needed for the test"

// ---- protocol ----

func TestHandshakeAndNegotiation(t *testing.T) {
	x := newHarness(t, nil)
	for _, c := range []struct{ ask, want string }{
		{"2025-06-18", "2025-06-18"}, {"2025-03-26", "2025-03-26"}, {"2024-11-05", "2024-11-05"}, {"2031-01-01", "2025-06-18"}, {"", "2025-06-18"},
	} {
		r := x.rpc("initialize", map[string]any{"protocolVersion": c.ask, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t"}})["result"].(map[string]any)
		if r["protocolVersion"] != c.want {
			t.Errorf("ask %q: got %v want %v", c.ask, r["protocolVersion"], c.want)
		}
		caps := r["capabilities"].(map[string]any)
		for _, k := range []string{"tools", "resources", "prompts"} {
			if caps[k] == nil {
				t.Errorf("capability %s missing", k)
			}
		}
		if r["serverInfo"].(map[string]any)["name"] != "haven" || r["instructions"] == "" {
			t.Errorf("serverInfo/instructions: %v", r)
		}
	}
	if x.srv.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)) != nil {
		t.Error("a notification must get no reply")
	}
	if x.rpc("ping", nil)["result"] == nil {
		t.Error("ping")
	}
}

func TestMalformedJSONRPC(t *testing.T) {
	x := newHarness(t, nil)
	code := func(raw string) float64 {
		out := x.srv.Handle(context.Background(), []byte(raw))
		var m map[string]any
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("%q -> %q", raw, out)
		}
		e, ok := m["error"].(map[string]any)
		if !ok {
			t.Fatalf("%q: no error: %s", raw, out)
		}
		return e["code"].(float64)
	}
	for raw, want := range map[string]float64{
		`{not json`: -32700,
		``:          -32700,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`:                                                    -32600,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`:                                                      -32600,
		`{"jsonrpc":"2.0","id":1}`:                                                                      -32600,
		`{"jsonrpc":"2.0","id":1,"method":"no/such"}`:                                                   -32601,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call"}`:                                                -32602,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope"}}`:                       -32602,
		`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{}}`:                                -32602,
		`{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"nope"}}`:                      -32602,
		`{"jsonrpc":"2.0","id":6,"method":"prompts/get","params":{"name":"onboard_product"}}`:           -32602,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_users","arguments":[1]}}`: 0,
	} {
		if want == 0 {
			// bad arguments are a tool error, not a protocol error
			out := string(x.srv.Handle(context.Background(), []byte(raw)))
			if !strings.Contains(out, `"isError":true`) {
				t.Errorf("%s: want a tool error, got %s", raw, out)
			}
			continue
		}
		if got := code(raw); got != want {
			t.Errorf("%q: code %v want %v", raw, got, want)
		}
	}
	// A client's response to a request we never sent is ignored.
	if x.srv.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":9,"result":{}}`)) != nil {
		t.Error("a response must get no reply")
	}
}

func TestServeStdioFraming(t *testing.T) {
	x := newHarness(t, nil)
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n\n" + `garbage` + "\n" + `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n")
	var out strings.Builder
	if err := x.srv.Serve(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 replies (2 pings + 1 parse error), got %d: %q", len(lines), out.String())
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Errorf("not JSON on stdout: %q", l)
		}
	}
}

// ---- schemas ----

var snake = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func TestToolSchemasAndAnnotations(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.AllowWrite, p.AllowDestructive = true, true })
	tools := x.rpc("tools/list", nil)["result"].(map[string]any)["tools"].([]any)
	if len(tools) < 35 {
		t.Fatalf("expected at least 35 tools, got %d", len(tools))
	}
	for _, raw := range tools {
		tl := raw.(map[string]any)
		name := tl["name"].(string)
		if !snake.MatchString(name) {
			t.Errorf("%s is not snake_case", name)
		}
		if tl["description"].(string) == "" {
			t.Errorf("%s has no description", name)
		}
		sch := tl["inputSchema"].(map[string]any)
		if sch["type"] != "object" || sch["additionalProperties"] != false {
			t.Errorf("%s: schema must be a closed object: %v", name, sch)
		}
		props := sch["properties"].(map[string]any)
		req, _ := sch["required"].([]any)
		for _, r := range req {
			if _, ok := props[r.(string)]; !ok {
				t.Errorf("%s: required %v is not a property", name, r)
			}
		}
		ann := tl["annotations"].(map[string]any)
		ro := ann["readOnlyHint"].(bool)
		_, hasReason := props["reason"]
		if ro && hasReason {
			t.Errorf("%s: a read-only tool must not take a reason", name)
		}
		if !ro {
			if !hasReason {
				t.Errorf("%s: a write tool must take a reason", name)
			}
			found := false
			for _, r := range req {
				found = found || r == "reason"
			}
			if !found {
				t.Errorf("%s: reason must be required", name)
			}
			if _, ok := ann["destructiveHint"]; !ok {
				t.Errorf("%s: write tools carry destructiveHint", name)
			}
		}
	}
	// destructive tools are exactly the delete/disable/restore ones
	want := map[string]bool{"delete_client": true, "delete_user": true, "restore_recovery_point": true, "disable_realm": true}
	for _, raw := range tools {
		tl := raw.(map[string]any)
		ann := tl["annotations"].(map[string]any)
		if d, _ := ann["destructiveHint"].(bool); d != want[tl["name"].(string)] {
			t.Errorf("%s: destructiveHint=%v", tl["name"], d)
		}
	}
}

// ---- gating ----

func TestGating(t *testing.T) {
	x := newHarness(t, nil)
	n := toolNames(x)
	for _, w := range []string{"create_client", "delete_client", "restore_recovery_point", "create_user", "register_agent"} {
		if n[w] {
			t.Errorf("read-only default must not offer %s", w)
		}
	}
	if !n["list_clients"] || !n["session_info"] || !n["audit_findings"] {
		t.Error("read tools missing")
	}
	// A hidden tool called anyway says why.
	x.fails("create_client", map[string]any{"client_id": "x", "type": "spa", "reason": why}, "--allow-write")

	w := newHarness(t, func(p *Policy) { p.AllowWrite = true })
	n = toolNames(w)
	if !n["create_client"] || n["delete_client"] || n["disable_realm"] {
		t.Errorf("allow-write offers writes but not destructive: %v", n)
	}
	w.fails("delete_client", map[string]any{"client_id": "x", "confirm": "x", "reason": why}, "--allow-destructive")

	d := newHarness(t, func(p *Policy) { p.AllowWrite, p.AllowDestructive = true, true })
	if n = toolNames(d); !n["delete_client"] || !n["restore_recovery_point"] {
		t.Error("destructive tools missing")
	}
	ro := newHarness(t, func(p *Policy) { p.AllowWrite, p.AllowDestructive, p.ReadOnly = true, true, true })
	if n = toolNames(ro); n["create_client"] || n["delete_client"] {
		t.Error("--read-only overrides the allow flags")
	}
	ro.fails("create_client", map[string]any{"client_id": "x", "type": "spa", "reason": why}, "read-only")

	al := newHarness(t, func(p *Policy) { p.AllowWrite = true; p.Allow = []string{"list_clients", "create_client"} })
	if n = toolNames(al); len(n) != 2 || !n["list_clients"] {
		t.Errorf("allow-list: %v", n)
	}
	al.fails("list_users", map[string]any{}, "allow-list")
}

func TestRateLimit(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.RatePerMinute = 3 })
	for i := 0; i < 3; i++ {
		x.ok("list_realms", map[string]any{})
	}
	x.fails("list_realms", map[string]any{}, "rate limit")
}

// ---- read tools ----

func TestReadTools(t *testing.T) {
	x := newHarness(t, nil)
	si := x.ok("session_info", map[string]any{})
	if si["haven"].(map[string]any)["connected"] != true || si["mode"].(map[string]any)["readOnly"] != true {
		t.Errorf("session_info: %v", si)
	}
	if got := x.ok("list_realms", map[string]any{})["realms"].([]any); len(got) != 2 {
		t.Errorf("realms: %v", got)
	}
	cl := x.ok("list_clients", map[string]any{"search": "demo"})
	if cl["count"].(float64) != 1 {
		t.Errorf("list_clients search: %v", cl)
	}
	gc := x.ok("get_client", map[string]any{"client_id": "demo-app"})
	if gc["managedByMcp"] != false {
		t.Errorf("get_client: %v", gc)
	}
	u := x.ok("get_user", map[string]any{"user": "root"})
	if roles := u["roles"].([]any); len(roles) != 1 || roles[0] != "haven-admin" {
		t.Errorf("get_user roles: %v", u)
	}
	if k := x.ok("signing_keys_status", map[string]any{}); k["ok"] != true {
		t.Errorf("keys: %v", k)
	}
	ev := x.ok("audit_events", map[string]any{"contains": "client"})
	if ev["count"].(float64) != 1 {
		t.Errorf("events: %v", ev)
	}
	f := x.ok("audit_findings", map[string]any{"min_severity": "high"})
	txt, _ := json.Marshal(f)
	for _, id := range []string{"HAVEN001", "HAVEN014"} { // wildcard redirect, no TLS
		if !strings.Contains(string(txt), id) {
			t.Errorf("audit_findings should report %s: %s", id, txt)
		}
	}
	if p := x.ok("security_posture", map[string]any{"realm": "demo"}); !strings.Contains(fmt.Sprint(p["source"]), "Admin API") {
		t.Errorf("posture source: %v", p["source"])
	}
	x.fails("get_client", map[string]any{"client_id": "../x"}, "invalid")
	x.fails("get_realm", map[string]any{"realm": "a/b"}, "invalid realm")
	x.fails("get_client", map[string]any{"client_id": "missing"}, "not found")
	x.fails("list_users", map[string]any{"bogus": 1}, "invalid arguments")
	x.fails("list_recovery_points", map[string]any{}, "HAVEN_CONSOLE_URL")
	x.fails("audit_findings", map[string]any{"min_severity": "high", "realm": "nope"}, "not found")
}

func TestUpstreamAuthErrorsAreClear(t *testing.T) {
	x := newHarness(t, nil)
	x.h.API.Tokens = NewStaticToken("wrong-token-0123456789", "")
	txt := x.fails("list_realms", map[string]any{}, "HTTP 401")
	if strings.Contains(txt, "wrong-token") {
		t.Error("token leaked into an error")
	}
}

func TestResourcesAndPrompts(t *testing.T) {
	x := newHarness(t, nil)
	r := x.rpc("resources/read", map[string]any{"uri": "haven://realm/demo"})["result"].(map[string]any)
	if !strings.Contains(r["contents"].([]any)[0].(map[string]any)["text"].(string), `"realm": "demo"`) {
		t.Errorf("realm resource: %v", r)
	}
	if x.rpc("resources/read", map[string]any{"uri": "file:///etc/passwd"})["error"] == nil {
		t.Error("unknown resource must be an error")
	}
	if x.rpc("resources/read", map[string]any{"uri": "haven://realm/../x"})["error"] == nil {
		t.Error("bad realm in resource")
	}
	if n := len(x.rpc("resources/list", nil)["result"].(map[string]any)["resources"].([]any)); n != 2 {
		t.Errorf("resources: %d", n)
	}
	ps := x.rpc("prompts/list", nil)["result"].(map[string]any)["prompts"].([]any)
	if len(ps) < 4 {
		t.Errorf("prompts: %d", len(ps))
	}
	g := x.rpc("prompts/get", map[string]any{"name": "onboard_product", "arguments": map[string]any{"product": "kryton", "base_url": "https://kryton.example.com"}})["result"].(map[string]any)
	if !strings.Contains(g["messages"].([]any)[0].(map[string]any)["content"].(map[string]any)["text"].(string), "register_product_client") {
		t.Errorf("prompt: %v", g)
	}
}

// ---- write tools ----

func TestCreateClientSecureDefaultsAndSecretFile(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.AllowWrite = true })
	res := x.ok("create_client", map[string]any{"client_id": "my-web", "name": "My web", "type": "web", "redirect_uris": []string{"https://app.example.com/cb"}, "reason": why})
	last := x.f.last()
	if last.Reason != why || last.Via != "mcp" || last.Auth != "Bearer "+adminToken {
		t.Errorf("headers: %+v", last)
	}
	var sent idp.Client
	_ = json.Unmarshal([]byte(last.Body), &sent)
	if sent.PublicClient || !sent.StandardFlowEnabled || sent.Attributes["pkce.code.challenge.method"] != "S256" || sent.DirectAccessGrantsEnabled || sent.ImplicitFlowEnabled {
		t.Errorf("not secure by default: %+v", sent)
	}
	if !strings.HasSuffix(sent.Name, ManagedMarker) {
		t.Errorf("name must carry the marker: %q", sent.Name)
	}
	path, _ := res["secretFile"].(string)
	if path == "" || strings.Contains(fmt.Sprint(res), "s3cr3t-value") {
		t.Fatalf("secret must be in a file, not in the result: %v", res)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("secret file: %v %v", st, err)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "s3cr3t-value") {
		t.Errorf("secret not stored: %q", b)
	}
	// Never overwrites an existing file, and creates nothing in Haven when it cannot store the secret.
	before := x.f.count("POST", "/admin/v1/realms/demo/clients")
	x.fails("create_client", map[string]any{"client_id": "my-web2", "type": "web", "redirect_uris": []string{"https://a.example.com/cb"}, "secret_file": "my-web.secret", "reason": why}, "already exists")
	if x.f.count("POST", "/admin/v1/realms/demo/clients") != before {
		t.Error("a client was created although its secret file could not be")
	}
	// Path traversal in the file name.
	for _, bad := range []string{"../escape", "a/b", "/etc/x", ".hidden", "x y"} {
		x.fails("create_client", map[string]any{"client_id": "p1", "type": "web", "redirect_uris": []string{"https://a.example.com/cb"}, "secret_file": bad, "reason": why}, "plain file name")
	}
	// Public client: no secret file at all.
	pub := x.ok("create_client", map[string]any{"client_id": "my-spa", "type": "spa", "redirect_uris": []string{"https://spa.example.com/cb", "http://localhost:3000/cb"}, "reason": why})
	if pub["secretFile"] != nil || pub["publicClient"] != true {
		t.Errorf("spa: %v", pub)
	}
}

func TestCreateClientRefusals(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.AllowWrite = true; p.MaxClients = 2 })
	bad := func(args map[string]any, want string) {
		t.Helper()
		args["client_id"] = "c-" + fmt.Sprint(len(x.f.reqs))
		if args["reason"] == nil {
			args["reason"] = why
		}
		before := x.f.count("POST", "/admin/v1/realms/demo/clients")
		x.fails("create_client", args, want)
		if x.f.count("POST", "/admin/v1/realms/demo/clients") != before {
			t.Errorf("%v reached Haven", args)
		}
	}
	bad(map[string]any{"type": "spa", "redirect_uris": []string{"https://*.example.com/cb"}}, "wildcard")
	bad(map[string]any{"type": "spa", "redirect_uris": []string{"https://example.com/*"}}, "wildcard")
	bad(map[string]any{"type": "spa", "redirect_uris": []string{"http://example.com/cb"}}, "plain http")
	bad(map[string]any{"type": "spa", "redirect_uris": []string{"javascript:alert(1)"}}, "forbidden scheme")
	bad(map[string]any{"type": "spa", "redirect_uris": []string{"myapp://cb"}}, "native")
	bad(map[string]any{"type": "spa", "redirect_uris": []string{"https://a.example.com/cb#frag"}}, "fragment")
	bad(map[string]any{"type": "spa"}, "redirect URI")
	bad(map[string]any{"type": "service", "redirect_uris": []string{"https://a.example.com/cb"}}, "no redirect")
	bad(map[string]any{"type": "wat"}, "type must be")
	bad(map[string]any{"type": "spa", "redirect_uris": []string{"https://a.example.com/cb"}, "web_origins": []string{"*"}}, "web origin")
	bad(map[string]any{"type": "spa", "redirect_uris": []string{"https://a.example.com/cb"}, "reason": "short"}, "reason")
	x.fails("create_client", map[string]any{"client_id": "haven-admin", "type": "service", "reason": why}, "reserved")
	many := []string{}
	for i := 0; i < 11; i++ {
		many = append(many, fmt.Sprintf("https://a.example.com/cb%d", i))
	}
	bad(map[string]any{"type": "spa", "redirect_uris": many}, "at most")
	// native may use a private-use scheme
	x.ok("create_client", map[string]any{"client_id": "nat", "type": "native", "redirect_uris": []string{"com.example.app:/cb"}, "reason": why})
	// session cap: 2 clients
	x.ok("create_client", map[string]any{"client_id": "svc", "type": "service", "reason": why})
	x.fails("create_client", map[string]any{"client_id": "third", "type": "spa", "redirect_uris": []string{"https://a.example.com/cb"}, "reason": why}, "session cap")
}

func TestManagedScopeOnUpdateRotateDelete(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.AllowWrite, p.AllowDestructive = true, true })
	// demo-app was not created by MCP.
	x.fails("update_client", map[string]any{"client_id": "demo-app", "name": "x", "reason": why}, "manage-all")
	x.fails("update_client", map[string]any{"client_id": "haven-admin", "name": "x", "reason": why}, "never changed")
	x.fails("delete_client", map[string]any{"client_id": "demo-app", "confirm": "demo-app", "reason": why}, "manage-all")
	x.fails("delete_client", map[string]any{"client_id": "haven-admin", "confirm": "haven-admin", "reason": why}, "built-in")
	x.ok("create_client", map[string]any{"client_id": "mine", "type": "web", "redirect_uris": []string{"https://a.example.com/cb"}, "reason": why})
	up := x.ok("update_client", map[string]any{"client_id": "mine", "name": "Renamed", "redirect_uris": []string{"https://a.example.com/cb2"}, "reason": why})
	if n := up["client"].(map[string]any)["name"].(string); n != "Renamed"+ManagedMarker {
		t.Errorf("rename must keep the marker: %q", n)
	}
	x.fails("update_client", map[string]any{"client_id": "mine", "redirect_uris": []string{"https://*.a.example.com/cb"}, "reason": why}, "wildcard")
	x.fails("update_client", map[string]any{"client_id": "mine", "redirect_uris": []string{}, "reason": why}, "at least one")
	x.fails("rotate_client_secret", map[string]any{"client_id": "mine", "confirm": "nope", "reason": why}, "confirm")
	rot := x.ok("rotate_client_secret", map[string]any{"client_id": "mine", "confirm": "mine", "reason": why})
	if strings.Contains(fmt.Sprint(rot), "rotated-secret-value") || rot["secretFile"] == nil {
		t.Errorf("rotate must write a file and not return the secret: %v", rot)
	}
	x.fails("delete_client", map[string]any{"client_id": "mine", "confirm": "other", "reason": why}, "confirm")
	x.ok("delete_client", map[string]any{"client_id": "mine", "confirm": "mine", "reason": why})
	if x.f.last().Method != "DELETE" {
		t.Error("delete did not reach Haven")
	}
	// --manage-all lifts the scope, never the built-in rule
	m := newHarness(t, func(p *Policy) { p.AllowWrite, p.AllowDestructive, p.ManageAll = true, true, true })
	m.ok("update_client", map[string]any{"client_id": "demo-app", "enabled": false, "reason": why})
	m.fails("delete_client", map[string]any{"client_id": "haven-admin", "confirm": "haven-admin", "reason": why}, "built-in")
}

func TestRevealSecretsOptIn(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.AllowWrite, p.RevealSecrets = true, true })
	r := x.ok("create_client", map[string]any{"client_id": "rev", "type": "web", "redirect_uris": []string{"https://a.example.com/cb"}, "reason": why})
	if s, _ := r["newSecret"].(string); !strings.HasPrefix(s, "s3cr3t-value") {
		t.Errorf("--reveal-secrets should return the secret once: %v", r)
	}
}

func TestUserAndGrantTools(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.AllowWrite, p.AllowDestructive, p.MaxUsers = true, true, 1 })
	u := x.ok("create_user", map[string]any{"username": "bob", "email": "bob@example.com", "reason": why})
	var sent idp.User
	for _, r := range x.f.reqs {
		if r.Method == "POST" && strings.HasSuffix(r.Path, "/users") {
			_ = json.Unmarshal([]byte(r.Body), &sent)
		}
	}
	if u["created"] != true || !sent.Enabled || len(sent.RequiredActions) != 1 || strings.Contains(x.f.reqs[len(x.f.reqs)-1].Body, "password") {
		t.Errorf("create_user: %v %+v", u, sent)
	}
	x.fails("create_user", map[string]any{"username": "carol", "reason": why}, "session cap")
	x.fails("create_user", map[string]any{"username": "bad name!", "reason": why}, "invalid username")
	x.ok("add_user_to_group", map[string]any{"user": "alice", "group": "/staff", "reason": why})
	x.fails("add_user_to_group", map[string]any{"user": "alice", "group": "/nope", "reason": why}, "not found")
	x.ok("grant_role_temporarily", map[string]any{"user": "alice", "role": "viewer", "duration_minutes": 30, "reason": why})
	var gr idp.RoleGrantRequest
	_ = json.Unmarshal([]byte(x.f.last().Body), &gr)
	if gr.DurationSeconds != 1800 || gr.Reason != why {
		t.Errorf("grant body: %+v", gr)
	}
	x.fails("grant_role_temporarily", map[string]any{"user": "alice", "role": "haven-admin", "duration_minutes": 5, "reason": why}, "haven-admin")
	x.fails("grant_role_temporarily", map[string]any{"user": "alice", "role": "viewer", "duration_minutes": 481, "reason": why}, "--max-grant-minutes")
	x.fails("grant_role_temporarily", map[string]any{"user": "alice", "role": "viewer", "duration_minutes": 0, "reason": why}, "duration_minutes")
	x.ok("revoke_session", map[string]any{"session_id": "s1", "reason": why})
	x.fails("revoke_session", map[string]any{"session_id": "../x", "reason": why}, "invalid")
	// delete_user: confirm by exact username, admins refused
	x.fails("delete_user", map[string]any{"user": "alice", "confirm": "Alice", "reason": why}, "confirm")
	x.fails("delete_user", map[string]any{"user": "root", "confirm": "root", "reason": why}, "haven-admin")
	x.ok("delete_user", map[string]any{"user": "alice", "confirm": "alice", "reason": why})
}

func TestRegisterAgentNeverMintsOrEscalates(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.AllowWrite, p.MaxAgents = true, 1 })
	for _, s := range []string{"haven:admin:write", "haven:admin:*", "openid", "offline_access", "a b"} {
		x.fails("register_agent", map[string]any{"name": "a1", "owner": "alice", "scopes": []string{s}, "reason": why}, "cannot be granted")
	}
	if x.f.count("POST", "/admin/v1/realms/demo/agents") != 0 {
		t.Fatal("a refused agent reached Haven")
	}
	r := x.ok("register_agent", map[string]any{"name": "kryton-mcp", "owner": "alice", "scopes": []string{"haven:admin:read"}, "audiences": []string{"https://mcp.example.com/mcp"}, "reason": why})
	if r["credentialsIssued"].(float64) != 0 {
		t.Errorf("must issue no credential: %v", r)
	}
	if x.f.count("POST", "/admin/v1/realms/demo/agents/ag1/credentials") != 0 {
		t.Error("register_agent must never call the credential endpoint")
	}
	if strings.Contains(x.f.last().Body, `"roles"`) {
		t.Error("register_agent must not grant roles")
	}
	x.fails("register_agent", map[string]any{"name": "two", "owner": "alice", "scopes": []string{"mcp:read"}, "reason": why}, "session cap")
}

func TestRegisterProductClientRedirects(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.AllowWrite = true })
	for product, want := range map[string]string{
		"kryton": "https://kryton.example.com/api/v1/auth/sso/callback", "kairon": "https://kryton.example.com/api/v1/auth/oidc/callback",
		"veyron": "https://kryton.example.com/console", "fluxvm": "https://kryton.example.com/auth/callback",
	} {
		id := "pc-" + product
		x.ok("register_product_client", map[string]any{"product": product, "base_url": "https://kryton.example.com/", "client_id": id, "reason": why})
		var sent idp.Client
		_ = json.Unmarshal([]byte(x.f.reqs[len(x.f.reqs)-1].Body), &sent)
		if len(sent.RedirectURIs) != 1 || sent.RedirectURIs[0] != want {
			t.Errorf("%s: redirect %v want %s", product, sent.RedirectURIs, want)
		}
		if sent.Attributes["pkce.code.challenge.method"] != "S256" {
			t.Errorf("%s: PKCE", product)
		}
	}
	x.fails("register_product_client", map[string]any{"product": "nope", "base_url": "https://x.example.com", "reason": why}, "unknown product")
	x.fails("register_product_client", map[string]any{"product": "kryton", "base_url": "https://x.example.com/path", "reason": why}, "no path")
	x.fails("register_product_client", map[string]any{"product": "kryton", "base_url": "http://x.example.com", "reason": why}, "https")
}

func TestDisableRealm(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.AllowWrite, p.AllowDestructive = true, true })
	x.fails("disable_realm", map[string]any{"realm": "other", "confirm": "other", "reason": why}, "admin realm")
	x.fails("disable_realm", map[string]any{"realm": "demo", "confirm": "x", "reason": why}, "confirm")
	x.ok("disable_realm", map[string]any{"realm": "demo", "confirm": "demo", "reason": why})
	if x.f.realms["demo"]["enabled"] != false {
		t.Error("realm still enabled")
	}
	x.fails("restore_recovery_point", map[string]any{"id": "s1", "new_realm": "other", "confirm": "other", "reason": why}, "new lowercase realm")
	x.fails("restore_recovery_point", map[string]any{"id": "s1", "new_realm": "New", "confirm": "New", "reason": why}, "new lowercase realm")
	x.fails("restore_recovery_point", map[string]any{"id": "s1", "new_realm": "fresh", "confirm": "fresh", "reason": why}, "HAVEN_CONSOLE_URL")
}

// ---- console tools ----

func TestConsoleTools(t *testing.T) {
	var gotPath, gotAuth, gotBody string
	con := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotPath, gotAuth, gotBody = r.URL.RequestURI(), r.Header.Get("Authorization"), string(b)
		jsonOut(w, 200, map[string]any{"ok": true, "items": []any{}})
	}))
	defer con.Close()
	x := newHarness(t, func(p *Policy) { p.AllowWrite, p.AllowDestructive = true, true })
	x.h.Console = &Client{Base: con.URL, Name: "Haven console", Tokens: NewStaticToken("console-token-0123456789", ""), HTTP: NewHTTPClient(nil)}
	x.ok("list_recovery_points", map[string]any{"realm": "demo"})
	if gotPath != "/api/v1/time-machine/snapshots?realm=demo" || gotAuth != "Bearer console-token-0123456789" {
		t.Errorf("list_recovery_points -> %s %s", gotPath, gotAuth)
	}
	x.ok("recovery_point_diff", map[string]any{"id": "abc"})
	if gotPath != "/api/v1/time-machine/snapshots/abc/diff" {
		t.Error(gotPath)
	}
	x.ok("credential_inventory", map[string]any{})
	x.ok("access_review_report", map[string]any{"realm": "demo", "break_glass": "root"})
	if !strings.Contains(gotPath, "breakGlass=root") {
		t.Error(gotPath)
	}
	x.ok("security_posture", map[string]any{"realm": "demo"})
	if !strings.HasPrefix(gotPath, "/api/v1/security/posture") {
		t.Error(gotPath)
	}
	x.ok("restore_recovery_point", map[string]any{"id": "abc", "new_realm": "fresh", "confirm": "fresh", "reason": why})
	if gotPath != "/api/v1/time-machine/snapshots/abc/restore" || gotBody != `{"targetRealm":"fresh"}` {
		t.Errorf("restore -> %s %s", gotPath, gotBody)
	}
	x.fails("restore_recovery_point", map[string]any{"id": "abc", "new_realm": "fresh", "confirm": "oops", "reason": why}, "confirm")
	// the console token is redacted if it ever shows up in output
	if got := (Redactor{Exact: x.h.secrets}).Text("x console-token-0123456789 y " + adminToken); strings.Contains(got, "console-token") || strings.Contains(got, adminToken) {
		t.Errorf("exact secrets not redacted: %s", got)
	}
}

// ---- redaction ----

func TestRedaction(t *testing.T) {
	jwt := "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4eHh4eHh4eCJ9.c2lnbmF0dXJlc2lnbmF0dXJl"
	cases := map[string]string{
		`{"passwordHash":"$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA"}`:                       "argon2",
		`{"secret":"abcdefgh12345678"}`:                                                         "abcdefgh",
		`{"clientSecret":"abcdefgh12345678"}`:                                                   "abcdefgh",
		`{"access_token":"` + jwt + `"}`:                                                        "eyJhbGci",
		`{"recoveryCodes":"1111-2222"}`:                                                         "1111-2222",
		`{"totpSecret":"JBSWY3DPEHPK3PXP"}`:                                                     "JBSWY3DP",
		`{"privateKey":"-----BEGIN EC PRIVATE KEY-----\nMHcCAQ\n-----END EC PRIVATE KEY-----"}`: "MHcCAQ",
		`{"credential":"hvag_abcdefghijklmnop"}`:                                                "hvag_",
		`Authorization: Bearer abcdefghijklmnop1234`:                                            "abcdefghijklmnop1234",
		`password=hunter2hunter2`:                                                               "hunter2",
		`stored $2b$12$abcdefghijklmnopqrstuv here`:                                             "abcdefghijklmnopqrstuv",
		`{"config":{"clientSecret":"upstream-secret-1"}}`:                                       "upstream-secret-1",
		`raw hvag_0123456789abcdefXYZ in text`:                                                  "hvag_0123",
	}
	r := Redactor{}
	for in, leak := range cases {
		out := r.Text(in)
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q from %q: %s", leak, in, out)
		}
		if !strings.Contains(out, redacted) {
			t.Errorf("no marker for %q: %s", in, out)
		}
	}
	// Policy names and ids survive.
	keep := `{"passwordPolicy":"length(12)","tokenType":"Bearer","accessTokenLifespan":300,"clientId":"x","secretFile":"/a/b"}`
	if got := r.Text(keep); got != keep {
		t.Errorf("over-redaction: %s", got)
	}
	// A secret in a tool error is scrubbed end to end.
	x := newHarness(t, nil)
	x.h.API.Tokens = NewStaticToken("exact-secret-token-123456", "")
	x.f.realms["demo"]["note"] = "contains exact-secret-token-123456 here"
	txt := x.fails("list_realms", map[string]any{}, "HTTP 401")
	if strings.Contains(txt, "exact-secret-token") {
		t.Error("token leaked")
	}
}

func TestOutputIsCapped(t *testing.T) {
	x := newHarness(t, nil)
	x.f.realms["demo"]["blob"] = strings.Repeat("a", MaxOutput*2)
	_, txt := x.call("get_realm", map[string]any{})
	if len(txt) > MaxOutput+300 || !strings.Contains(txt, "truncated") {
		t.Errorf("output not capped: %d", len(txt))
	}
}

func TestListLimits(t *testing.T) {
	if limit(0) != 50 || limit(500) != 200 || limit(7) != 7 {
		t.Error("limit")
	}
}

func TestCheckBaseURL(t *testing.T) {
	good := map[string]bool{"https://haven.example.com": false, "http://127.0.0.1:8081": false, "http://localhost:8081/": false}
	for u := range good {
		if _, err := CheckBaseURL(u, false); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"http://haven.example.com", "ftp://x", "https://user:pw@h.example.com", "https://h.example.com?x=1", "", "haven.example.com"} {
		if _, err := CheckBaseURL(u, false); err == nil {
			t.Errorf("%q must be refused", u)
		}
	}
	if _, err := CheckBaseURL("http://haven.lab:8081", true); err != nil {
		t.Error("--insecure-http should allow it")
	}
}

func TestStaticTokenFileIsReRead(t *testing.T) {
	f := filepath.Join(t.TempDir(), "tok")
	_ = os.WriteFile(f, []byte("first-token-0123456789\n"), 0o600)
	s := NewStaticToken("", f)
	if tok, _ := s.Token(context.Background()); tok != "first-token-0123456789" {
		t.Error(tok)
	}
	_ = os.WriteFile(f, []byte("second-token-0123456789"), 0o600)
	if tok, _ := s.Token(context.Background()); tok != "second-token-0123456789" {
		t.Error("rotated token not picked up")
	}
	_ = os.WriteFile(f, nil, 0o600)
	if _, err := s.Token(context.Background()); err == nil {
		t.Error("empty file must be an error")
	}
	if _, err := NewStaticToken("", filepath.Join(t.TempDir(), "missing")).Token(context.Background()); err == nil || strings.Contains(err.Error(), "missing") {
		t.Errorf("missing file error: %v", err)
	}
}

func TestAgentTokenExchange(t *testing.T) {
	var calls int
	var form string
	exp := 300
	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		b, _ := io.ReadAll(r.Body)
		form = string(b)
		if !strings.Contains(form, "hvag_goodcredential0123") {
			jsonOut(w, 400, map[string]string{"error": "invalid_grant", "error_description": "hvag_goodcredential0123 leaked?"})
			return
		}
		jsonOut(w, 200, map[string]any{"access_token": fmt.Sprintf("agent-tok-%d-0123456789", calls), "expires_in": exp, "token_type": "Bearer"})
	}))
	defer idpSrv.Close()
	now := time.Unix(1_700_000_000, 0)
	cred := "hvag_goodcredential0123"
	a := &AgentToken{Issuer: idpSrv.URL + "/realms/demo", ClientID: "agent-x", Credential: func() (string, error) { return cred, nil },
		Audience: "https://h.example/admin/v1", Scope: ScopeRead, HTTP: NewHTTPClient(nil), Now: func() time.Time { return now }}
	t1, err := a.Token(context.Background())
	if err != nil || t1 != "agent-tok-1-0123456789" {
		t.Fatal(t1, err)
	}
	for _, want := range []string{"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange", "client_id=agent-x", "subject_token_type=urn%3Ahaven%3Aparams%3Aoauth%3Atoken-type%3Aagent-credential", "scope=haven%3Aadmin%3Aread", "audience=https%3A%2F%2Fh.example%2Fadmin%2Fv1"} {
		if !strings.Contains(form, want) {
			t.Errorf("exchange form lacks %s: %s", want, form)
		}
	}
	if t2, _ := a.Token(context.Background()); t2 != t1 || calls != 1 {
		t.Error("token must be cached")
	}
	now = now.Add(290 * time.Second) // within 20 s of expiry: refresh
	if t3, _ := a.Token(context.Background()); t3 == t1 || calls != 2 {
		t.Error("token must be refreshed before it expires")
	}
	if s := a.Secrets(); len(s) != 2 {
		t.Errorf("secrets for redaction: %v", s)
	}
	cred = "hvag_revokedcredential99"
	now = now.Add(time.Hour)
	_, err = a.Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "refused") || strings.Contains(err.Error(), "hvag_") || strings.Contains(err.Error(), "leaked") {
		t.Errorf("refused exchange must be a clear error without secrets or server text: %v", err)
	}
}

func TestListArgumentsAcceptASingleString(t *testing.T) {
	x := newHarness(t, func(p *Policy) { p.AllowWrite = true })
	x.ok("create_client", map[string]any{"client_id": "one", "type": "spa", "redirect_uris": "https://one.example.com/cb", "web_origins": "https://one.example.com", "reason": why})
	var sent idp.Client
	_ = json.Unmarshal([]byte(x.f.last().Body), &sent)
	if len(sent.RedirectURIs) != 1 || sent.RedirectURIs[0] != "https://one.example.com/cb" {
		t.Errorf("single string redirect: %+v", sent.RedirectURIs)
	}
	x.fails("create_client", map[string]any{"client_id": "two", "type": "spa", "redirect_uris": 5, "reason": why}, "expected an array")
}
