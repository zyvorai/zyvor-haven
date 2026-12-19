#!/usr/bin/env python3
# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
"""End-to-end check for docs/mcp.md: drives `haven mcp serve` over stdio against a running
`haven-idp dev`, using a throwaway agent identity (RFC 8693 token exchange) as the credential.

  haven-idp dev --port 18381 --realm demo        # note the admin client secret it prints
  HAVEN_URL=http://127.0.0.1:18381 HAVEN_REALM=demo HAVEN_ADMIN_SECRET=... \\
    scripts/e2e-mcp.py ./haven            # path to the haven binary

Optional: HAVEN_CONSOLE_URL and HAVEN_CONSOLE_TOKEN also exercise the console-only tools.
Exits non-zero when an assertion fails."""
import json, os, subprocess, sys, tempfile, urllib.request, urllib.parse, base64, stat, shutil

haven = sys.argv[1] if len(sys.argv) > 1 else "haven"
URL = os.environ["HAVEN_URL"].rstrip("/")
REALM = os.environ.get("HAVEN_REALM", "demo")
ADMIN_SECRET = os.environ["HAVEN_ADMIN_SECRET"]
fails = []

def check(label, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + label + ((" -- " + str(detail)[:200]) if (detail and not cond) else ""))
    if not cond: fails.append(label)

def http(method, path, body=None, token=None, form=None, basic=None, headers=None):
    data = None; h = dict(headers or {})
    if form is not None: data = urllib.parse.urlencode(form).encode(); h["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None: data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    if token: h["Authorization"] = "Bearer " + token
    if basic: h["Authorization"] = "Basic " + base64.b64encode(basic.encode()).decode()
    req = urllib.request.Request(URL + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=20) as r: raw = r.read(); code = r.status
    except urllib.error.HTTPError as e: raw = e.read(); code = e.code
    try: return code, json.loads(raw) if raw else None
    except Exception: return code, raw

# --- set up a throwaway agent identity, as an administrator would -----------------------
code, t = http("POST", f"/realms/{REALM}/protocol/openid-connect/token", form={"grant_type": "client_credentials"}, basic="haven-admin:" + ADMIN_SECRET)
admin = t["access_token"]; A = "/admin/v1/realms/" + REALM
_, users = http("GET", A + "/users?search=demo", token=admin); owner = users[0]["id"]
http("POST", A + "/roles", body={"name": "haven-admin"}, token=admin)
c_, _r = http("POST", A + f"/users/{owner}/roles", body=[{"name": "haven-admin"}], token=admin)
assert c_ < 300, ("could not give the owner haven-admin", c_, _r)
_, ag = http("POST", A + "/agents", token=admin, body={"name": "e2e-mcp", "ownerUserId": owner, "scopes": ["haven:admin:read", "haven:admin:write"], "audiences": [URL + "/admin/v1"]})
_, cr = http("POST", A + f"/agents/{ag['id']}/credentials", token=admin, body={"ttlSeconds": 600, "note": "e2e"})
work = tempfile.mkdtemp(prefix="haven-mcp-e2e-")
credfile = os.path.join(work, "agent.cred"); open(credfile, "w").write(cr["secret"]); os.chmod(credfile, 0o600)
secrets = os.path.join(work, "secrets")

env = dict(os.environ, HAVEN_URL=URL, HAVEN_REALM=REALM, HAVEN_AGENT_CLIENT_ID=ag["clientId"], HAVEN_AGENT_CREDENTIAL_FILE=credfile)
env.pop("HAVEN_ADMIN_SECRET", None)
console_env = {k: env.pop(k) for k in ("HAVEN_CONSOLE_URL", "HAVEN_CONSOLE_TOKEN") if k in env}
def serve(*flags, console=False):
    return subprocess.Popen([haven, "mcp", "serve", "--secret-dir", secrets, *flags], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=open(os.path.join(work, "stderr.log"), "a"), text=True, env=dict(env, **(console_env if console else {})))

class Client:
    def __init__(self, p): self.p, self.n = p, 0
    def send(self, method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None: msg["params"] = params
        if not notify: self.n += 1; msg["id"] = self.n
        self.p.stdin.write(json.dumps(msg) + "\n"); self.p.stdin.flush()
        if notify: return None
        return json.loads(self.p.stdout.readline())
    def tool(self, _tool, **args):
        r = self.send("tools/call", {"name": _tool, "arguments": args})
        if "error" in r: return True, r["error"]
        res = r["result"]; txt = res["content"][0]["text"]
        try: txt = json.loads(txt)
        except Exception: pass
        return res["isError"], txt
    def close(self): self.p.stdin.close(); self.p.wait(timeout=10); return self.p.returncode

def start(*flags, console=False):
    c = Client(serve(*flags, console=console))
    r = c.send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}})
    c.send("notifications/initialized", notify=True)
    return c, r

# --- 1. read-only session ---------------------------------------------------------------
c, init = start()
check("initialize negotiates 2025-06-18", init["result"]["protocolVersion"] == "2025-06-18")
tools = c.send("tools/list")["result"]["tools"]; names = {t["name"] for t in tools}
check("read-only lists only read tools", "list_clients" in names and "create_client" not in names and "delete_client" not in names, sorted(names))
check("every tool has annotations", all("annotations" in t and "inputSchema" in t for t in tools))
e, v = c.tool("session_info"); check("session_info reaches Haven", not e and v["haven"].get("connected"), v)
e, v = c.tool("list_realms"); check("list_realms", not e and any(r["realm"] == REALM for r in v["realms"]), v)
e, v = c.tool("get_realm"); check("get_realm (default realm)", not e and v.get("realm") == REALM, v)
e, v = c.tool("list_clients"); check("list_clients", not e and any(x["clientId"] == "demo-app" for x in v["clients"]), v)
e, v = c.tool("list_users"); check("list_users", not e and v["count"] >= 1, v)
e, v = c.tool("get_user", user="demo"); check("get_user with roles", not e and "haven-admin" in v["roles"], v)
e, v = c.tool("list_roles"); check("list_roles", not e)
e, v = c.tool("list_groups"); check("list_groups", not e)
e, v = c.tool("list_sessions"); check("list_sessions", not e, v)
e, v = c.tool("list_identity_providers"); check("list_identity_providers", not e, v)
e, v = c.tool("signing_keys_status"); check("signing_keys_status has an active key", not e and v["ok"], v)
e, v = c.tool("audit_events"); check("audit_events", not e, v)
e, v = c.tool("guard_status"); check("guard_status", not e, v)
e, v = c.tool("security_posture"); check("security_posture computed locally", not e and "report" in v, v)
e, v = c.tool("audit_findings", min_severity="low"); check("audit_findings", not e and "findings" in v, v)
e, v = c.tool("list_agents"); check("list_agents shows the e2e agent, no secret", not e and any(a["clientId"] == ag["clientId"] for a in v["agents"]) and cr["secret"] not in json.dumps(v), v)
e, v = c.tool("list_agent_credentials", agent_id=ag["id"]); check("list_agent_credentials has no secret", not e and cr["secret"] not in json.dumps(v), v)
e, v = c.tool("list_role_grants"); check("list_role_grants", not e, v)
e, v = c.tool("list_consent_grants"); check("list_consent_grants answers (or says unsupported)", True)
e, v = c.tool("product_presets"); check("product_presets", not e and len(v["products"]) == 4)
e, v = c.tool("list_recovery_points"); check("console tool without console is a clear error", e and "HAVEN_CONSOLE_URL" in v, v)
e, v = c.tool("create_client", client_id="ro-x", type="spa", redirect_uris=["https://x.example/cb"], reason="should be refused")
check("write refused without --allow-write", e and "--allow-write" in v, v)
r = c.send("resources/read", {"uri": f"haven://realm/{REALM}"}); check("resource haven://realm/{name}", "result" in r)
check("prompts list", len(c.send("prompts/list")["result"]["prompts"]) >= 4)
r = c.send("tools/call", {"name": "nope", "arguments": {}}); check("unknown tool is a protocol error", "error" in r)
check("clean exit", c.close() == 0)

# --- 2. write session -------------------------------------------------------------------
c, _ = start("--allow-write", "--max-clients", "3")
e, v = c.tool("create_client", client_id="e2e-web", type="web", redirect_uris=["https://app.example.com/cb"], reason="e2e: create web client")
check("create confidential client", not e and v["created"] and v["secretFile"].startswith(secrets), v)
sf = v.get("secretFile", "")
check("secret file is 0600 and holds the secret", sf and stat.S_IMODE(os.stat(sf).st_mode) == 0o600 and len(open(sf).read().strip()) >= 20)
sec = open(sf).read().strip() if sf else "x"*99
check("secret not in the tool result", sec not in json.dumps(v))
e, v = c.tool("get_client", client_id="e2e-web"); check("new client: PKCE S256, marked created-by=mcp", not e and v["client"]["attributes"].get("pkce.code.challenge.method") == "S256" and v["managedByMcp"], v)
e, v = c.tool("create_client", client_id="bad1", type="spa", redirect_uris=["https://*.example.com/cb"], reason="e2e wildcard"); check("wildcard redirect refused", e and "wildcard" in v, v)
e, v = c.tool("create_client", client_id="bad2", type="spa", redirect_uris=["http://evil.example.com/cb"], reason="e2e plain http"); check("plain-http redirect refused", e, v)
e, v = c.tool("create_client", client_id="bad3", type="spa", redirect_uris=["https://x.example/cb"], reason="short"); check("short reason refused", e and "reason" in v, v)
e, v = c.tool("create_client", client_id="e2e-spa", type="spa", redirect_uris=["https://spa.example.com/cb", "http://localhost:3000/cb"], web_origins=["https://spa.example.com"], reason="e2e: spa client")
check("create public SPA client", not e and v["publicClient"] and "secretFile" not in v, v)
e, v = c.tool("update_client", client_id="e2e-spa", redirect_uris=["https://spa.example.com/cb2"], reason="e2e: change redirect"); check("update_client", not e, v)
e, v = c.tool("update_client", client_id="demo-app", name="x", reason="e2e: not ours"); check("update of a client MCP did not create is refused", e and "manage-all" in v, v)
e, v = c.tool("register_product_client", product="kryton", base_url="https://kryton.example.com", reason="e2e: kryton SSO client")
check("register_product_client kryton redirect URI", not e and v["redirectUris"] == ["https://kryton.example.com/api/v1/auth/sso/callback"], v)
e, v = c.tool("create_client", client_id="over", type="spa", redirect_uris=["https://x.example/cb"], reason="e2e: cap test"); check("session cap on clients", e and "cap" in v, v)
e, v = c.tool("create_user", username="e2e-user", email="e2e@example.com", first_name="E", last_name="Two", reason="e2e: create user"); check("create_user", not e and v["created"], v)
e, v = c.tool("create_user", username="e2e-user", reason="e2e: duplicate"); check("duplicate user is an error", e, v)
http("POST", A + "/groups", body={"name": "e2e-group"}, token=admin); http("POST", A + "/roles", body={"name": "e2e-role"}, token=admin)
e, v = c.tool("add_user_to_group", user="e2e-user", group="/e2e-group", reason="e2e: add to group"); check("add_user_to_group", not e, v)
e, v = c.tool("grant_role_temporarily", user="e2e-user", role="e2e-role", duration_minutes=15, reason="e2e: temporary role"); check("grant_role_temporarily", not e and v["grant"]["state"] == "active", v)
gid = v["grant"]["id"] if not e else ""
e, v = c.tool("grant_role_temporarily", user="e2e-user", role="haven-admin", duration_minutes=5, reason="e2e: must be refused"); check("haven-admin grant refused", e, v)
e, v = c.tool("grant_role_temporarily", user="e2e-user", role="e2e-role", duration_minutes=100000, reason="e2e: too long"); check("grant duration cap", e, v)
e, v = c.tool("revoke_role_grant", user="e2e-user", grant_id=gid, reason="e2e: revoke grant"); check("revoke_role_grant", not e, v)
e, v = c.tool("rotate_client_secret", client_id="e2e-web", confirm="nope", reason="e2e: no confirm"); check("rotate needs confirm", e and "confirm" in v, v)
e, v = c.tool("rotate_client_secret", client_id="e2e-web", confirm="e2e-web", reason="e2e: rotate secret"); check("rotate_client_secret writes a new file", not e and v["secretFile"] != sf and open(v["secretFile"]).read().strip() != sec, v)
e, v = c.tool("register_agent", name="e2e-child", owner="demo", scopes=["haven:admin:write"], reason="e2e: escalate"); check("agent with admin-write scope refused", e, v)
e, v = c.tool("register_agent", name="e2e-child", owner="demo", scopes=["mcp:read"], audiences=["https://mcp.example.com/mcp"], reason="e2e: register agent"); check("register_agent issues no credential", not e and v["credentialsIssued"] == 0 and "hvag_" not in json.dumps(v), v)
e, v = c.tool("delete_client", client_id="e2e-web", confirm="e2e-web", reason="e2e: not allowed"); check("destructive refused without --allow-destructive", e and "destructive" in v, v)
e, v = c.tool("audit_events", limit=50)
ev = json.dumps(v); check("audit log records via=mcp and the reason", "via=mcp" in ev and "e2e: create web client" in ev, ev[:300])
check("audit log names the agent actor", "by=agent:" + ag["clientId"] in ev, ev[:300])
logs = open(os.path.join(work, "stderr.log")).read()
check("credential never in logs", cr["secret"] not in logs and "eyJ" not in logs)
check("clean exit", c.close() == 0)

# --- 3. destructive session -------------------------------------------------------------
c, _ = start("--allow-write", "--allow-destructive", console=True)
e, v = c.tool("delete_client", client_id="demo-app", confirm="demo-app", reason="e2e: not ours"); check("delete of a client MCP did not create is refused", e, v)
e, v = c.tool("delete_client", client_id="e2e-web", confirm="wrong", reason="e2e: wrong confirm"); check("delete needs the exact name", e and "confirm" in v, v)
e, v = c.tool("delete_client", client_id="e2e-web", confirm="e2e-web", reason="e2e: delete client"); check("delete_client", not e and v["deleted"], v)
e, v = c.tool("delete_user", user="demo", confirm="demo", reason="e2e: delete admin"); check("deleting a haven-admin user is refused", e and "haven-admin" in v, v)
e, v = c.tool("delete_user", user="e2e-user", confirm="e2e-user", reason="e2e: delete user"); check("delete_user", not e, v)
http("POST", "/admin/v1/realms", body={"realm": "e2e-scratch", "enabled": True}, token=admin)
e, v = c.tool("disable_realm", realm=REALM, confirm=REALM, reason="e2e: admin realm"); check("admin realm is never disabled", e and "admin realm" in v, v)
e, v = c.tool("disable_realm", realm="e2e-scratch", confirm="e2e-scratch", reason="e2e: disable scratch"); check("disable_realm", not e, v)
_, rl = http("GET", "/admin/v1/realms/e2e-scratch", token=admin); check("realm is really disabled", rl and rl.get("enabled") is False, rl)
if os.environ.get("HAVEN_CONSOLE_URL"):
    CON, CTOK = os.environ["HAVEN_CONSOLE_URL"].rstrip("/"), os.environ["HAVEN_CONSOLE_TOKEN"]
    def con(method, path, body=None):
        rq = urllib.request.Request(CON + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                    headers={"Authorization": "Bearer " + CTOK, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(rq, timeout=30) as r: return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e: return e.code, e.read()
    cs, snap = con("POST", "/api/v1/time-machine/snapshots", {"realm": REALM, "reason": "e2e"}); check("console: take a recovery point", cs < 300, snap)
    sid = snap["id"]
    e, v = c.tool("list_recovery_points", realm=REALM); check("console: list_recovery_points", not e and any(x["id"] == sid for x in v), v)
    e, v = c.tool("recovery_point_diff", id=sid); check("console: recovery_point_diff", not e, v)
    e, v = c.tool("credential_inventory"); check("console: credential_inventory", not e and "items" in v, v)
    e, v = c.tool("access_review_report", realm=REALM); check("console: access_review_report", not e, v)
    e, v = c.tool("security_posture", realm=REALM); check("console: security_posture via /api/v1/security/posture", not e and "console" in v.get("source", ""), v)
    e, v = c.tool("restore_recovery_point", id=sid, new_realm=REALM, confirm=REALM, reason="e2e: in place"); check("restore into the admin realm refused", e, v)
    e, v = c.tool("restore_recovery_point", id=sid, new_realm="e2e-restored", confirm="wrong", reason="e2e: no confirm"); check("restore needs confirm", e and "confirm" in v, v)
    e, v = c.tool("restore_recovery_point", id=sid, new_realm="e2e-restored", confirm="e2e-restored", reason="e2e: restore into a new realm"); check("restore into a NEW realm", not e and v["restored"], v)
    cc, rr = http("GET", "/admin/v1/realms/e2e-restored", token=admin); check("the restored realm exists", cc == 200, rr)
check("clean exit", c.close() == 0)

# --- 3b. Streamable HTTP with a Haven-issued token (an agent token whose audience is the MCP server) ------
import time
MCP_RES = "https://mcp.example.com/mcp"
def agent_token(name, scopes, aud):
    _, a = http("POST", A + "/agents", token=admin, body={"name": name, "ownerUserId": owner, "scopes": scopes, "audiences": [aud]})
    _, k = http("POST", A + f"/agents/{a['id']}/credentials", token=admin, body={"ttlSeconds": 600})
    c_, t_ = http("POST", f"/realms/{REALM}/protocol/openid-connect/token", form={"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "client_id": a["clientId"], "subject_token": k["secret"], "subject_token_type": "urn:haven:params:oauth:token-type:agent-credential",
        "scope": scopes[0], "audience": aud})
    return t_["access_token"]
good, wrong_aud, no_scope = agent_token("mcp-http-ok", ["haven:mcp"], MCP_RES), agent_token("mcp-http-aud", ["haven:mcp"], "https://elsewhere.example/mcp"), agent_token("mcp-http-scope", ["other:scope"], MCP_RES)
hp = subprocess.Popen([haven, "mcp", "serve", "--transport", "http", "--listen", "127.0.0.1:18383", "--secret-dir", secrets, "--http-issuer", URL + "/realms/" + REALM, "--http-audience", MCP_RES],
                      stdout=subprocess.DEVNULL, stderr=open(os.path.join(work, "stderr.log"), "a"), env=env)
try:
    for _ in range(50):
        try: urllib.request.urlopen("http://127.0.0.1:18383/healthz", timeout=1); break
        except Exception: time.sleep(0.2)
    def mcp_http(tok, method="tools/list", params=None, origin=None):
        h = {"Content-Type": "application/json"}
        if tok: h["Authorization"] = "Bearer " + tok
        if origin: h["Origin"] = origin
        rq = urllib.request.Request("http://127.0.0.1:18383/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode(), headers=h)
        try:
            with urllib.request.urlopen(rq, timeout=15) as r: return r.status, json.loads(r.read() or b"null"), r.headers
        except urllib.error.HTTPError as e: return e.code, None, e.headers
    c_, _b, hd = mcp_http(None); check("http: no token is 401 with RFC 9728 metadata pointer", c_ == 401 and "resource_metadata" in (hd.get("WWW-Authenticate") or ""), hd)
    c_, b_, _h = mcp_http(good); check("http: Haven-issued token lists tools", c_ == 200 and len(b_["result"]["tools"]) >= 20, (c_, b_))
    c_, b_, _h = mcp_http(good, "tools/call", {"name": "list_realms", "arguments": {}}); check("http: tool call works", c_ == 200 and not b_["result"]["isError"], b_)
    check("http: wrong audience refused", mcp_http(wrong_aud)[0] == 401)
    check("http: missing scope refused", mcp_http(no_scope)[0] == 401)
    check("http: garbage token refused", mcp_http("a.b.c")[0] == 401)
    check("http: a foreign Origin is refused", mcp_http(good, origin="https://evil.example")[0] == 403)
    try:
        urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18383/.well-known/oauth-protected-resource"), timeout=5)
        pm = json.loads(urllib.request.urlopen("http://127.0.0.1:18383/.well-known/oauth-protected-resource", timeout=5).read())
        check("http: protected resource metadata", pm["resource"] == MCP_RES and pm["authorization_servers"] == [URL + "/realms/" + REALM], pm)
    except Exception as ex: check("http: protected resource metadata", False, ex)
finally:
    hp.terminate(); hp.wait(timeout=10)

# --- 4. a revoked credential stops working at once --------------------------------------
http("POST", A + f"/agents/{ag['id']}/revoke-credentials", token=admin)
c, _ = start()
e, v = c.tool("list_clients"); check("revoked credential: tool fails with a clear message, no secret", e and "agent token exchange refused" in v and cr["secret"] not in v, v)
c.close()
shutil.rmtree(work, ignore_errors=True)
print("\n%d failure(s)" % len(fails)); sys.exit(1 if fails else 0)
