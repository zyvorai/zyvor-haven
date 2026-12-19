// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"errors"
	"html"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/zyvorai/haven/internal/idp"
	"github.com/zyvorai/haven/internal/idp/clientlogo"
	"github.com/zyvorai/haven/internal/idp/core"
)

// Per-client logo (docs/branding-and-i18n.md). The hosted pages show the logo of
// the application a person is signing in to instead of a generated initial. The
// image is one the administrator uploaded; Haven stores it and serves it here,
// from the same origin as the page, so the page policy needs only img-src
// 'self' and a browser never contacts another site on behalf of a client.

// clientLogoImg is the <img> of a client's logo for a hosted page, or "" when it
// has none (the page keeps its tile or illustration). The path is built from the
// realm name, the client id and a content hash, all escaped.
func (p *Provider) clientLogoImg(realm string, cl core.Client) template.HTML {
	if cl.LogoType == "" || cl.LogoVersion == "" {
		return ""
	}
	return template.HTML(`<img class="clogo" src="` + html.EscapeString(clientlogo.Path(realm, cl.ClientID, cl.LogoVersion)) + // #nosec G203 -- escaped; the path holds no markup
		`" alt="" width="72" height="72" decoding="async">`)
}

// withClientLogo returns l carrying the logo of cl, and widens the page policy
// of w from default-src 'none' to also allow images from this server
// (img-src 'self'), and only when the page really shows a client logo. Call it
// after the page headers are final, right before the status is written.
func (p *Provider) withClientLogo(w http.ResponseWriter, l Loc, realm string, cl core.Client) Loc {
	return p.withClientLogoMarkup(w, l, p.clientLogoImg(realm, cl))
}

func (p *Provider) withClientLogoMarkup(w http.ResponseWriter, l Loc, m template.HTML) Loc {
	if m == "" {
		return l
	}
	const none = "default-src 'none'; "
	h := w.Header()
	if csp := h.Get("Content-Security-Policy"); strings.HasPrefix(csp, none) && !strings.Contains(csp, "img-src") {
		h.Set("Content-Security-Policy", none+"img-src 'self'; "+strings.TrimPrefix(csp, none))
	}
	return l.withLogoMarkup(m)
}

// logoChecked remembers the versions that passed validation, so a popular logo
// is not fully decoded on every request.
var logoChecked sync.Map // type + " " + version -> struct{}

// clientLogo serves GET /realms/{realm}/clients/{clientId}/logo.
func (p *Provider) clientLogo(w http.ResponseWriter, r *http.Request) {
	rl, ok := p.realm(r.Context(), r.PathValue("realm"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	ls, ok := core.StoreAs[core.ClientLogoStore](p.cfg.Store)
	if !ok {
		http.NotFound(w, r)
		return
	}
	l, err := ls.GetClientLogo(r.Context(), rl.Name, r.PathValue("clientId"))
	if err != nil {
		if !errors.Is(err, idp.ErrNotFound) {
			p.cfg.Logger.Error("oidc: load client logo", "realm", rl.Name, "err", err)
		}
		http.NotFound(w, r)
		return
	}
	// A stored value is checked again before it is sent: what the database
	// holds is not trusted to still be what the Admin API accepted.
	key := l.Type + " " + l.Version
	if _, done := logoChecked.Load(key); !done {
		img, err := clientlogo.Parse(l.Data)
		if err != nil || img.Type != l.Type || clientlogo.Version(l.Data) != l.Version || (l.Type == clientlogo.TypeSVG && string(img.Data) != string(l.Data)) {
			p.cfg.Logger.Error("oidc: stored client logo no longer valid", "realm", rl.Name, "client", r.PathValue("clientId"))
			http.NotFound(w, r)
			return
		}
		logoChecked.Store(key, struct{}{})
	}
	clientlogo.SetHeaders(w.Header(), l.Type, l.Version)
	if etagMatches(r.Header.Get("If-None-Match"), l.Version) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(l.Data)))
	_, _ = w.Write(l.Data)
}

// etagMatches reports whether an If-None-Match header names this version.
func etagMatches(header, version string) bool {
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimPrefix(strings.TrimSpace(t), "W/")
		if t == "*" || t == `"`+version+`"` {
			return true
		}
	}
	return false
}
