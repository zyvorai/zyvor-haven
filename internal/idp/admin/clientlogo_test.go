// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package admin_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/png"
	"io"
	"net/http"
	"strings"
	"testing"
)

const adminMark = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect x="8" y="8" width="48" height="48" rx="12" fill="#ff7a2e"/></svg>`

func dataURI(typ string, b []byte) string {
	return "data:" + typ + ";base64," + base64.StdEncoding.EncodeToString(b)
}

func adminPNG(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewNRGBA(image.Rect(0, 0, 24, 24))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestClientLogoAdminAPI(t *testing.T) {
	e := newEnv(t)
	base := "/realms/" + realm + "/clients"
	body := func(mut func(m map[string]any)) map[string]any {
		m := map[string]any{"clientId": "kryton", "enabled": true, "publicClient": true,
			"standardFlowEnabled": true, "redirectUris": []string{"https://kryton.example.com/cb"}}
		if mut != nil {
			mut(m)
		}
		return m
	}
	type wire struct {
		Logo    *string `json:"logo"`
		LogoURI string  `json:"logoUri"`
		Name    string  `json:"name"`
	}
	get := func(id string) wire {
		t.Helper()
		var w wire
		if err := json.Unmarshal(e.api(200, "GET", base+"/"+id, nil), &w); err != nil {
			t.Fatal(err)
		}
		return w
	}
	fetch := func(path string) (int, []byte, http.Header) {
		t.Helper()
		resp, err := http.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b, resp.Header
	}

	// Create without a logo: none reported, none served.
	id := e.createID(base, body(nil))
	if w := get(id); w.LogoURI != "" || w.Logo != nil {
		t.Fatalf("new client: %+v", w)
	}
	if code, _, _ := fetch("/realms/" + realm + "/clients/kryton/logo"); code != 404 {
		t.Fatalf("logo of a client without one: %d", code)
	}

	// Update with a PNG: logoUri appears (same-origin path with a version), the image is served, the data is never echoed.
	img := adminPNG(t)
	e.api(204, "PUT", base+"/"+id, body(func(m map[string]any) { m["logo"] = dataURI("image/png", img) }))
	w := get(id)
	if !strings.HasPrefix(w.LogoURI, "/realms/"+realm+"/clients/kryton/logo?v=") || w.Logo != nil {
		t.Fatalf("after set: %+v", w)
	}
	code, got, h := fetch(w.LogoURI)
	if code != 200 || !bytes.Equal(got, img) || h.Get("Content-Type") != "image/png" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("served: %d %v", code, h)
	}
	v1 := w.LogoURI

	// A round trip (GET body, with logoUri, PUT back) keeps the logo; so does an update that omits it.
	var rt map[string]any
	if err := json.Unmarshal(e.api(200, "GET", base+"/"+id, nil), &rt); err != nil {
		t.Fatal(err)
	}
	delete(rt, "id")
	rt["name"] = "Kryton"
	e.api(204, "PUT", base+"/"+id, rt)
	if w := get(id); w.LogoURI != v1 || w.Name != "Kryton" {
		t.Fatalf("round trip lost the logo: %+v", w)
	}
	e.api(204, "PUT", base+"/"+id, body(func(m map[string]any) { m["name"] = "Kryton 2" }))
	if w := get(id); w.LogoURI != v1 {
		t.Fatalf("update without logo changed it: %+v", w)
	}

	// Replace with an SVG: new version, new type. The upload is rebuilt.
	e.api(204, "PUT", base+"/"+id, body(func(m map[string]any) {
		m["logo"] = dataURI("image/svg+xml", []byte("<?xml version=\"1.0\"?>\n"+adminMark))
	}))
	w = get(id)
	if w.LogoURI == v1 {
		t.Fatal("logo version did not change")
	}
	code, got, h = fetch(w.LogoURI)
	if code != 200 || h.Get("Content-Type") != "image/svg+xml" || !strings.HasPrefix(string(got), `<svg xmlns=`) || strings.Contains(string(got), "<?xml") {
		t.Fatalf("svg: %d %v %s", code, h, got)
	}

	// Every refused logo is a 400 that says why and changes nothing.
	svgDoc := func(b string) string {
		return dataURI("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1">`+b+`</svg>`))
	}
	reject := map[string]string{
		"hotlink url":     "https://cdn.example.com/logo.png",
		"relative url":    "/logo.png",
		"javascript":      "javascript:alert(1)",
		"html data uri":   dataURI("text/html", []byte("<script>alert(1)</script>")),
		"gif":             dataURI("image/gif", []byte("GIF89a")),
		"type mismatch":   dataURI("image/jpeg", img),
		"script svg":      svgDoc(`<script>alert(1)</script><rect width="1" height="1"/>`),
		"handler svg":     svgDoc(`<rect width="1" height="1" onload="alert(1)"/>`),
		"external svg":    svgDoc(`<rect width="1" height="1" fill="url(https://evil.example/x)"/>`),
		"image in svg":    svgDoc(`<image href="https://evil.example/x.png" width="1" height="1"/>`),
		"oversized":       dataURI("image/png", append(img, make([]byte, 64<<10)...)),
		"not base64":      "data:image/png,abc",
		"corrupt png":     dataURI("image/png", []byte("\x89PNG\r\n\x1a\ngarbage")),
		"bad base64":      "data:image/png;base64,@@@",
		"whitespace only": " ",
	}
	for name, logo := range reject {
		code, out, _ := e.call("PUT", base+"/"+id, e.token, body(func(m map[string]any) { m["logo"] = logo }))
		if code != 400 || !strings.Contains(string(out), "logo") {
			t.Errorf("PUT %s: %d %s", name, code, out)
		}
		nb := body(func(m map[string]any) { m["logo"] = logo; m["clientId"] = "x-" + strings.ReplaceAll(name, " ", "-") })
		if code, out, _ = e.call("POST", base, e.token, nb); code != 400 {
			t.Errorf("POST %s: %d %s", name, code, out)
		}
	}
	if code, out, _ := e.call("GET", base, e.token, nil); code != 200 || strings.Contains(string(out), "x-hotlink") {
		t.Errorf("a rejected create left a client behind: %s", out)
	}
	if got := get(id).LogoURI; got != w.LogoURI {
		t.Fatalf("a rejected write changed the logo: %s -> %s", w.LogoURI, got)
	}

	// Create with a logo in one call.
	id2 := e.createID(base, body(func(m map[string]any) {
		m["clientId"] = "kairon"
		m["logo"] = dataURI("image/png", img)
	}))
	if w2 := get(id2); !strings.HasPrefix(w2.LogoURI, "/realms/"+realm+"/clients/kairon/logo?v=") {
		t.Fatalf("create with logo: %+v", w2)
	}
	if code, _, _ := fetch("/realms/" + realm + "/clients/kairon/logo"); code != 200 {
		t.Fatalf("created client logo: %d", code)
	}
	// Listing reports the URI of each client, never the image.
	listing := string(e.api(200, "GET", base, nil))
	if !strings.Contains(listing, `"logoUri":"/realms/`+realm+`/clients/kairon/logo?v=`) || strings.Contains(listing, "base64") {
		t.Errorf("list: %s", listing)
	}

	// "" removes it.
	e.api(204, "PUT", base+"/"+id, body(func(m map[string]any) { m["logo"] = "" }))
	if w := get(id); w.LogoURI != "" {
		t.Fatalf("not removed: %+v", w)
	}
	if code, _, _ := fetch("/realms/" + realm + "/clients/kryton/logo"); code != 404 {
		t.Fatalf("removed logo served: %d", code)
	}
	e.api(204, "PUT", base+"/"+id, body(func(m map[string]any) { m["logo"] = "" })) // idempotent

	// Each change is its own audit event, naming the client and never the image.
	evs, err := e.st.ListEvents(context.Background(), realm, 200)
	if err != nil {
		t.Fatal(err)
	}
	var set, removed int
	for _, ev := range evs {
		if strings.Contains(ev.Detail, "client-logo kryton ") || strings.Contains(ev.Detail, "kryton image/") {
			set++
		}
		if strings.Contains(ev.Detail, "kryton removed") {
			removed++
		}
		if strings.Contains(ev.Detail, "base64") {
			t.Errorf("event carries the image: %s", ev.Detail)
		}
	}
	if set < 2 || removed != 1 {
		t.Errorf("audit events: set=%d removed=%d", set, removed)
	}

	// Deleting the client removes its logo with it.
	e.api(204, "DELETE", base+"/"+id2, nil)
	if code, _, _ := fetch("/realms/" + realm + "/clients/kairon/logo"); code != 404 {
		t.Fatalf("deleted client's logo: %d", code)
	}
}
