// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package clientlogo

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"strings"
	"testing"
)

const krytonMark = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="Kryton">
  <title>Kryton</title>
  <defs>
    <linearGradient id="kg" x1="10" y1="4" x2="54" y2="60" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#ff7a2e"/>
      <stop offset="1" stop-color="#d9480f"/>
    </linearGradient>
  </defs>
  <path d="M32 5 56 18.5v27L32 59 8 45.5v-27z" fill="url(#kg)" stroke="url(#kg)" stroke-width="5" stroke-linejoin="round"/>
  <rect x="18" y="18" width="8.5" height="28" rx="2.6" fill="#fff"/>
  <path d="M46 18 33 32l13 14" fill="none" stroke="#fff" stroke-width="8.5" stroke-linecap="round" stroke-linejoin="round" opacity=".96"/>
</svg>`

func pngBytes(t *testing.T, w, h int) []byte {
	t.Helper()
	im := image.NewNRGBA(image.Rect(0, 0, w, h))
	im.Set(0, 0, color.NRGBA{255, 122, 46, 255})
	var b bytes.Buffer
	if err := png.Encode(&b, im); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func jpegBytes(t *testing.T, w, h int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewRGBA(image.Rect(0, 0, w, h)), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// webpLossless is the smallest structure a WebP reader recognises: RIFF header
// and a VP8L chunk with a canvas size. (Only the header is read.)
func webpLossless(w, h int) []byte {
	v := uint32(w-1) | uint32(h-1)<<14
	chunk := append([]byte{0x2f}, binary.LittleEndian.AppendUint32(nil, v)...)
	chunk = append(chunk, 0, 0, 0, 0, 0, 0, 0, 0)
	b := []byte("RIFF")
	b = binary.LittleEndian.AppendUint32(b, uint32(4+8+len(chunk)))
	b = append(b, "WEBPVP8L"...)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(chunk)))
	return append(b, chunk...)
}

func TestParseAcceptsTheFourFormats(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []byte
		want string
	}{
		"png":  {pngBytes(t, 64, 64), TypePNG},
		"jpeg": {jpegBytes(t, 32, 32), TypeJPEG},
		"webp": {webpLossless(48, 48), TypeWebP},
		"svg":  {[]byte(krytonMark), TypeSVG},
	} {
		img, err := Parse(tc.in)
		if err != nil || img.Type != tc.want {
			t.Errorf("%s: %v %+v", name, err, img.Type)
			continue
		}
		if len(img.Version()) != 16 {
			t.Errorf("%s: version %q", name, img.Version())
		}
		// The data URI form roundtrips to the same image.
		back, err := ParseDataURI(img.DataURI())
		if err != nil || back.Type != img.Type || !bytes.Equal(back.Data, img.Data) {
			t.Errorf("%s: data URI roundtrip: %v", name, err)
		}
	}
}

func TestSVGIsRebuiltNotCopied(t *testing.T) {
	img, err := Parse([]byte(krytonMark))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(img.Data)
	for _, gone := range []string{"<title", "aria-label", "role=", "Kryton", "\n"} {
		if strings.Contains(doc, gone) {
			t.Errorf("rebuilt document still has %q: %s", gone, doc)
		}
	}
	for _, kept := range []string{`xmlns="http://www.w3.org/2000/svg"`, `viewBox="0 0 64 64"`, `<linearGradient id="kg"`, `fill="url(#kg)"`, `stop-color="#ff7a2e"`} {
		if !strings.Contains(doc, kept) {
			t.Errorf("rebuilt document lost %q: %s", kept, doc)
		}
	}
	// The canonical form is a fixed point.
	again, err := Parse(img.Data)
	if err != nil || !bytes.Equal(again.Data, img.Data) {
		t.Fatalf("not idempotent: %v", err)
	}
}

func TestParseRefusals(t *testing.T) {
	big := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0}, MaxBytes)...)
	svg := func(body string) []byte {
		return []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">` + body + `</svg>`)
	}
	for name, tc := range map[string]struct {
		in   []byte
		want string
	}{
		"empty":                {nil, "empty"},
		"too big":              {big, "64 KB"},
		"gif":                  {[]byte("GIF89a\x01\x00\x01\x00"), "PNG, JPEG, WebP or SVG"},
		"html":                 {[]byte("<html><script>alert(1)</script></html>"), "<svg>"},
		"png header only":      {[]byte("\x89PNG\r\n\x1a\n"), "not a valid PNG"},
		"truncated png":        {pngBytes(t, 8, 8)[:40], "not a valid PNG"},
		"png too wide":         {pngBytes(t, MaxPixels+1, 1), "pixels"},
		"jpeg too tall":        {jpegBytes(t, 1, MaxPixels+1), "pixels"},
		"webp too wide":        {webpLossless(MaxPixels+1, 2), "pixels"},
		"webp bad chunk":       {append([]byte("RIFF\x30\x00\x00\x00WEBPXXXX"), make([]byte, 40)...), "not a valid WebP"},
		"script":               {svg(`<script>alert(1)</script><rect width="1" height="1"/>`), "<script> is not allowed"},
		"onload":               {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1" onload="alert(1)"><rect width="1" height="1"/></svg>`), "onload"},
		"onclick":              {svg(`<rect width="1" height="1" onclick="alert(1)"/>`), "onclick"},
		"foreignObject":        {svg(`<foreignObject><div>x</div></foreignObject><rect width="1" height="1"/>`), "foreignObject"},
		"image element":        {svg(`<image href="https://evil.example/x.png" width="1" height="1"/>`), "<image>"},
		"use element":          {svg(`<use href="#a"/><rect width="1" height="1"/>`), "<use>"},
		"style element":        {svg(`<style>rect{fill:url(https://evil.example/x)}</style><rect width="1" height="1"/>`), "<style>"},
		"style attribute":      {svg(`<rect width="1" height="1" style="fill:red"/>`), `"style"`},
		"class attribute":      {svg(`<rect width="1" height="1" class="a"/>`), `"class"`},
		"xlink href":           {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>`), "namespaced"},
		"external fill":        {svg(`<rect width="1" height="1" fill="url(https://evil.example/a.svg#x)"/>`), "fill"},
		"undefined reference":  {svg(`<rect width="1" height="1" fill="url(#nothere)"/>`), "#nothere"},
		"javascript url":       {svg(`<rect width="1" height="1" fill="javascript:alert(1)"/>`), "fill"},
		"text":                 {svg(`<rect width="1" height="1"/><text x="1" y="1">hi</text>`), "<text>"},
		"text content":         {svg(`hello<rect width="1" height="1"/>`), "text content"},
		"doctype":              {[]byte(`<!DOCTYPE svg [<!ENTITY a "b">]><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>`), "DOCTYPE"},
		"entity":               {svg(`<rect width="&a;" height="1"/>`), "well-formed"},
		"processing":           {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><?xml-stylesheet href="x"?><rect width="1" height="1"/></svg>`), "processing"},
		"other namespace":      {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><x:a xmlns:x="urn:x"/><rect width="1" height="1"/></svg>`), "namespaces"},
		"no viewBox":           {[]byte(`<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>`), "viewBox"},
		"draws nothing":        {svg(`<g/>`), "draws nothing"},
		"two roots":            {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>`), "exactly one"},
		"bad path data":        {svg(`<path d="M0 0 url(x)"/>`), `"d"`},
		"duplicate id":         {svg(`<linearGradient id="a"/><linearGradient id="a"/><rect width="1" height="1"/>`), "duplicate id"},
		"id on a shape":        {svg(`<rect id="a" width="1" height="1"/>`), `"id"`},
		"title with element":   {svg(`<title><rect width="1" height="1"/></title>`), "title"},
		"too deep":             {svg(strings.Repeat("<g>", maxDepth) + `<rect width="1" height="1"/>` + strings.Repeat("</g>", maxDepth)), "deeply"},
		"too many elements":    {svg(strings.Repeat(`<rect width="1" height="1"/>`, maxElements+1)), "elements"},
		"invalid utf8":         {[]byte("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\"><rect width=\"1\" height=\"1\"/>\xff</svg>"), "UTF-8"},
		"unquoted attribute":   {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width=1 height="1"/></svg>`), "well-formed"},
		"polyglot html in svg": {svg(`<iframe src="javascript:alert(1)"/><rect width="1" height="1"/>`), "<iframe>"},
	} {
		_, err := Parse(tc.in)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q lacks %q", name, err, tc.want)
		}
	}
}

func TestParseDataURI(t *testing.T) {
	p := pngBytes(t, 8, 8)
	b64 := base64.StdEncoding.EncodeToString(p)
	if _, err := ParseDataURI("data:image/png;base64," + b64); err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{
		"http url":          "https://evil.example/logo.png",
		"plain path":        "/logo.png",
		"not base64":        "data:image/png," + b64,
		"bad base64":        "data:image/png;base64,%%%",
		"html type":         "data:text/html;base64," + b64,
		"type mismatch":     "data:image/jpeg;base64," + b64,
		"gif type":          "data:image/gif;base64," + b64,
		"svg claims png":    "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte(krytonMark)),
		"oversize data uri": "data:image/png;base64," + strings.Repeat("A", MaxDataURI),
		"empty payload":     "data:image/png;base64,",
	} {
		if _, err := ParseDataURI(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The error for a URL says why, so an operator knows what to do instead.
	if _, err := ParseDataURI("https://evil.example/logo.png"); err == nil || !strings.Contains(err.Error(), "does not load logos from a URL") {
		t.Errorf("url error: %v", err)
	}
}

func TestSizeCapIsExact(t *testing.T) {
	pad := func(n int) []byte { // a valid SVG of exactly n bytes: a comment fills the gap
		head, tail := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/><!--`, `--></svg>`
		return []byte(head + strings.Repeat("x", n-len(head)-len(tail)) + tail)
	}
	if _, err := Parse(pad(MaxBytes)); err != nil {
		t.Errorf("exactly the cap: %v", err)
	}
	if _, err := Parse(pad(MaxBytes + 1)); err == nil {
		t.Error("one byte over the cap accepted")
	}
}

func TestSetHeaders(t *testing.T) {
	for _, typ := range []string{TypePNG, TypeJPEG, TypeWebP, TypeSVG} {
		h := http.Header{}
		SetHeaders(h, typ, "abc123")
		if h.Get("Content-Type") != typ || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("ETag") != `"abc123"` ||
			!strings.Contains(h.Get("Cache-Control"), "max-age=31536000") || h.Get("Cross-Origin-Resource-Policy") != "same-origin" {
			t.Errorf("%s: %v", typ, h)
		}
		csp := h.Get("Content-Security-Policy")
		if !strings.HasPrefix(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "script") {
			t.Errorf("%s: CSP %q", typ, csp)
		}
		// Inline styles only for SVG.
		if got := strings.Contains(csp, "style-src 'unsafe-inline'"); got != (typ == TypeSVG) {
			t.Errorf("%s: style-src in CSP %q", typ, csp)
		}
	}
}

func TestPath(t *testing.T) {
	if got := Path("demo", "kryton", "abc"); got != "/realms/demo/clients/kryton/logo?v=abc" {
		t.Error(got)
	}
	if got := Path("a b", "x/../y", ""); got != "/realms/a%20b/clients/x%2F..%2Fy/logo" {
		t.Error(got)
	}
}
