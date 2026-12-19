// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"

	"github.com/zyvorai/haven/internal/idp"
	"github.com/zyvorai/haven/internal/idp/core"
)

// Signing in to the account console. The console has no form of its own: a
// browser without a live SSO session is sent through the ordinary /auth
// endpoint as the built-in pseudo client accountClientID, so the normal login
// (lock-out, rate limits, email verification, passkey and MFA steps, risk
// step-up) runs and completeLogin starts the SSO session. /account/continue
// then drops the unusable code and lands on the account overview.
//
// Like the device and CIBA pseudo clients it exists only here, never in the
// store: the token endpoint knows nothing about it, so the code that is issued
// can never be redeemed.

const accountClientID = "haven-account" // built-in pseudo client, see authorizeClient

func init() {
	registerFeature(func(p *Provider, mux *http.ServeMux) {
		mux.HandleFunc("GET /realms/{realm}/account/continue", p.accountContinue)
	})
}

// accountLoginClient is the pseudo client of an account sign-in.
func (p *Provider) accountLoginClient(realm string) (core.Client, error) {
	if _, ok := p.accountStore(); !ok {
		return core.Client{}, idp.ErrNotFound
	}
	return core.Client{Realm: realm, ClientID: accountClientID, Name: "Haven account", Enabled: true,
		Public: true, AuthCodeFlow: true, RequirePKCE: true,
		RedirectURIs: []string{p.issuer(realm) + "/account/continue"}}, nil
}

// accountSignInURL is where a visitor without a session is sent.
func (p *Provider) accountSignInURL(w http.ResponseWriter, realm string) string {
	// The PKCE verifier is thrown away: nothing may redeem this code.
	sum := sha256.Sum256([]byte(randToken(32)))
	q := url.Values{
		"client_id": {accountClientID}, "redirect_uri": {p.issuer(realm) + "/account/continue"},
		"response_type": {"code"}, "scope": {"openid"}, "state": {randToken(16)},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	return keepUILocales(w, p.endpoint(realm, "auth")+"?"+q.Encode())
}

// accountContinue is the pseudo client's redirect URI.
func (p *Provider) accountContinue(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	rl, ok := p.realm(r.Context(), r.PathValue("realm"))
	if !ok {
		p.errorPage(w, http.StatusNotFound, "Unknown realm.")
		return
	}
	if code := r.URL.Query().Get("code"); code != "" {
		_, _ = p.cfg.Store.ConsumeAuthCode(r.Context(), HashSecret(code)) // hygiene: drop the unusable code now
	}
	http.Redirect(w, r, keepUILocales(w, accountPath(rl.Name, "")), http.StatusSeeOther)
}
