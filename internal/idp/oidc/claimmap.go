// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"slices"

	"github.com/zyvorai/haven/internal/idp/core"
)

// addMappedClaims adds the client's custom claims (core.EvalClaimMappings) to
// an ID token or a userinfo response. It does nothing unless the client has
// rules or defaults AND the grant carries the "profile" scope. It is called
// only for the ID token (whose audience is the client alone) and for userinfo
// of a token issued to that client, never for an access token, so a resource
// server never sees these claims. A mapped name that a claim already holds is
// not overwritten: the standard claims always win.
func addMappedClaims(cl core.Client, u core.User, roles, scopes []string, dst map[string]any) {
	if len(cl.ClaimMappings) == 0 && len(cl.ClaimDefaults) == 0 {
		return
	}
	if !slices.Contains(scopes, core.ClaimMappingScope) {
		return
	}
	for k, v := range core.EvalClaimMappings(cl.ClaimMappings, cl.ClaimDefaults, roles, u.Groups) {
		if _, taken := dst[k]; !taken {
			dst[k] = v
		}
	}
}
