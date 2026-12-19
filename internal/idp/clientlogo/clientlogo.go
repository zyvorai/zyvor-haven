// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package clientlogo validates the logo of an OIDC client (an application
// that signs people in through Haven) and prepares it to be served.
//
// A logo is an image the administrator uploads: Haven stores the bytes and
// serves them itself, from the same origin as the hosted pages
// (/realms/{realm}/clients/{clientId}/logo). It is never a URL the browser
// loads from another site: that would let any client owner make the sign-in
// page contact a third party (privacy) and would need an open img-src in the
// page policy. Every value is checked when it is stored and again when it is
// served. See docs/branding-and-i18n.md.
//
// Accepted: PNG, JPEG, WebP (identified by their first bytes, never by the
// claimed type or a file name) and SVG (parsed and rebuilt from a closed
// vocabulary, see svg.go), at most MaxBytes.
package clientlogo

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/url"
	"strings"
)

const (
	// MaxBytes is the hard size cap of a stored logo (after rebuilding for SVG).
	MaxBytes = 64 << 10
	// MaxDataURI bounds the data: URI form of a logo, the way the Admin API and
	// the CRD carry it (base64 is 4/3 of the bytes, plus the media type).
	MaxDataURI = MaxBytes*4/3 + 128
	// MaxPixels is the largest side of a raster logo: a small file can still
	// declare an enormous canvas that costs a browser far more memory than it
	// costs us.
	MaxPixels = 1024

	TypePNG  = "image/png"
	TypeJPEG = "image/jpeg"
	TypeWebP = "image/webp"
	TypeSVG  = "image/svg+xml"
)

// Image is a validated logo, ready to store and serve.
type Image struct {
	Type string // one of the Type constants
	Data []byte // for SVG the rebuilt document, not the upload
}

// Version is a short content hash: the ETag of the served image and the
// ?v= suffix that busts caches when the logo changes.
func (i Image) Version() string { return Version(i.Data) }

// Version is the first 16 hex digits of the SHA-256 of data.
func Version(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:8])
}

// DataURI is the data: URI form of the image, as the Admin API accepts it.
func (i Image) DataURI() string {
	return "data:" + i.Type + ";base64," + base64.StdEncoding.EncodeToString(i.Data)
}

// Parse validates raw image bytes and returns the image to store. The type is
// taken from the content: PNG, JPEG and WebP by their signature, SVG when the
// bytes are a text document that parses as the SVG subset of svg.go.
func Parse(data []byte) (Image, error) {
	if len(data) == 0 {
		return Image{}, errors.New("logo is empty")
	}
	if len(data) > MaxBytes {
		return Image{}, fmt.Errorf("logo is larger than %d KB", MaxBytes>>10)
	}
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return Image{}, errors.New("logo is not a valid PNG")
		}
		if err := checkSize(cfg); err != nil {
			return Image{}, err
		}
		// A complete decode (bounded by the size check above) rejects a file
		// that only starts like a PNG.
		if _, err := png.Decode(bytes.NewReader(data)); err != nil {
			return Image{}, errors.New("logo is not a valid PNG")
		}
		return Image{Type: TypePNG, Data: bytes.Clone(data)}, nil
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		cfg, err := jpeg.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return Image{}, errors.New("logo is not a valid JPEG")
		}
		if err := checkSize(cfg); err != nil {
			return Image{}, err
		}
		if _, err := jpeg.Decode(bytes.NewReader(data)); err != nil {
			return Image{}, errors.New("logo is not a valid JPEG")
		}
		return Image{Type: TypeJPEG, Data: bytes.Clone(data)}, nil
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		w, h, err := webpSize(data)
		if err != nil {
			return Image{}, err
		}
		if err := checkSize(image.Config{Width: w, Height: h}); err != nil {
			return Image{}, err
		}
		return Image{Type: TypeWebP, Data: bytes.Clone(data)}, nil
	}
	doc, err := ParseSVG(data)
	if err != nil {
		if looksLikeText(data) {
			return Image{}, err
		}
		return Image{}, errors.New("logo must be a PNG, JPEG, WebP or SVG image")
	}
	if len(doc) > MaxBytes {
		return Image{}, fmt.Errorf("logo is larger than %d KB", MaxBytes>>10)
	}
	return Image{Type: TypeSVG, Data: doc}, nil
}

// ParseDataURI validates a "data:image/...;base64,..." value. The declared
// media type must be one of the four accepted and must match the content.
func ParseDataURI(s string) (Image, error) {
	if len(s) > MaxDataURI {
		return Image{}, fmt.Errorf("logo is larger than %d KB", MaxBytes>>10)
	}
	rest, ok := strings.CutPrefix(s, "data:")
	if !ok {
		return Image{}, errors.New(`logo must be a data URI ("data:image/png;base64,...") of an uploaded image; Haven does not load logos from a URL`)
	}
	meta, payload, ok := strings.Cut(rest, ",")
	typ, enc, _ := strings.Cut(meta, ";")
	if !ok || enc != "base64" {
		return Image{}, errors.New("logo data URI must be base64 encoded")
	}
	switch typ {
	case TypePNG, TypeJPEG, TypeWebP, TypeSVG:
	default:
		return Image{}, errors.New("logo must be image/png, image/jpeg, image/webp or image/svg+xml")
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return Image{}, errors.New("logo data URI is not valid base64")
	}
	img, err := Parse(raw)
	if err != nil {
		return Image{}, err
	}
	if img.Type != typ {
		return Image{}, fmt.Errorf("logo is declared %s but its content is %s", typ, img.Type)
	}
	return img, nil
}

func checkSize(c image.Config) error {
	if c.Width < 1 || c.Height < 1 || c.Width > MaxPixels || c.Height > MaxPixels {
		return fmt.Errorf("logo must be between 1 and %d pixels on each side", MaxPixels)
	}
	return nil
}

func looksLikeText(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	b = bytes.TrimLeft(b, " \t\r\n")
	return len(b) > 0 && b[0] == '<'
}

// webpSize reads the canvas size from the first chunk of a WebP file (lossy
// "VP8 ", lossless "VP8L" or extended "VP8X"); the file is not decoded.
func webpSize(b []byte) (w, h int, err error) {
	bad := errors.New("logo is not a valid WebP")
	if len(b) < 30 || int(binary.LittleEndian.Uint32(b[4:8]))+8 > len(b) {
		return 0, 0, bad
	}
	switch string(b[12:16]) {
	case "VP8 ":
		if b[23] != 0x9d || b[24] != 0x01 || b[25] != 0x2a {
			return 0, 0, bad
		}
		return int(binary.LittleEndian.Uint16(b[26:28]) & 0x3fff), int(binary.LittleEndian.Uint16(b[28:30]) & 0x3fff), nil
	case "VP8L":
		if b[20] != 0x2f {
			return 0, 0, bad
		}
		v := binary.LittleEndian.Uint32(b[21:25])
		return int(v&0x3fff) + 1, int((v>>14)&0x3fff) + 1, nil
	case "VP8X":
		return int(uint32(b[24])|uint32(b[25])<<8|uint32(b[26])<<16) + 1,
			int(uint32(b[27])|uint32(b[28])<<8|uint32(b[29])<<16) + 1, nil
	}
	return 0, 0, bad
}

// SetHeaders writes the response headers of a served logo (everything except
// the status and the body). The policy is the strictest that still lets a
// browser draw the image: it can load nothing, run nothing and be framed by
// no one, whatever the file turns out to hold. An SVG additionally gets inline
// styles, which a browser needs to draw a presentation attribute document it
// is shown directly.
func SetHeaders(h http.Header, typ, version string) {
	csp := "default-src 'none'; sandbox; frame-ancestors 'none'"
	if typ == TypeSVG {
		csp = "default-src 'none'; style-src 'unsafe-inline'; sandbox; frame-ancestors 'none'"
	}
	h.Set("Content-Type", typ)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", csp)
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("ETag", `"`+version+`"`)
}

// Path is the same-origin URL path of a client's logo; version, when not
// empty, is appended as the cache-busting ?v= parameter.
func Path(realm, clientID, version string) string {
	p := "/realms/" + url.PathEscape(realm) + "/clients/" + url.PathEscape(clientID) + "/logo"
	if version != "" {
		p += "?v=" + version
	}
	return p
}
