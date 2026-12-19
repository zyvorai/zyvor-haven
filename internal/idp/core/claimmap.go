// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package core

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Per-client claim mapping (docs/claim-mapping.md). A client can ask Haven to
// emit a custom string claim, such as `fluxvm_role`, whose value is chosen from
// the user's groups or roles by a short list of declarative rules. There is no
// expression language and no code: a rule compares a group or role name to a
// fixed string, exactly or by prefix, and yields a fixed string.

// Limits that keep a mapping small and reviewable.
const (
	MaxClaimRules    = 20  // rules per client
	MaxClaimDefaults = 20  // defaults per client
	MaxClaimNameLen  = 64  // claim name
	MaxClaimMatchLen = 128 // group or role name to match
	MaxClaimValueLen = 128 // emitted value
	MaxClaimPriority = 10000
	// ClaimMappingScope is the scope a grant must carry for the mapped claims
	// to be emitted. They are never emitted without it.
	ClaimMappingScope = "profile"
)

// Rule sources.
const (
	ClaimFromGroup = "group"
	ClaimFromRole  = "role"
)

// ClaimMapping is one rule: when the user has a group (From "group") or role
// (From "role") whose name equals Match, or starts with it when Prefix is set,
// the rule offers Value for Claim. For one claim the matching rule with the
// highest Priority wins; equal priorities go to the rule listed first. A group
// is matched by its path without the leading slash ("eng/dev").
type ClaimMapping struct {
	Claim    string `json:"claim"`
	From     string `json:"from"`
	Match    string `json:"match"`
	Prefix   bool   `json:"prefix,omitempty"`
	Value    string `json:"value"`
	Priority int    `json:"priority,omitempty"`
}

var claimNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// reservedClaims are names a mapping can never write: registered and
// well-known token claims, and every claim Haven emits itself.
var reservedClaims = map[string]bool{
	// RFC 7519, OIDC Core, RFC 8693, RFC 7800, RFC 9068
	"iss": true, "sub": true, "aud": true, "exp": true, "iat": true, "nbf": true, "jti": true,
	"nonce": true, "azp": true, "acr": true, "amr": true, "auth_time": true, "sid": true,
	"act": true, "may_act": true, "cnf": true, "at_hash": true, "c_hash": true, "s_hash": true,
	"typ": true, "client_id": true, "scope": true, "scp": true, "sub_jwk": true, "events": true,
	"txn": true, "sid_hash": true, "htm": true, "htu": true, "ath": true,
	// What Haven puts in its own tokens and userinfo
	"preferred_username": true, "name": true, "given_name": true, "family_name": true,
	"middle_name": true, "nickname": true, "profile": true, "picture": true, "website": true,
	"gender": true, "birthdate": true, "zoneinfo": true, "locale": true, "updated_at": true,
	"email": true, "email_verified": true, "phone_number": true, "phone_number_verified": true,
	"address": true, "groups": true, "roles": true, "realm_access": true, "resource_access": true,
	"username": true, "token_type": true, "active": true,
}

// ReservedClaim reports whether name is a claim a mapping may not write.
func ReservedClaim(name string) bool { return reservedClaims[strings.ToLower(name)] }

func claimText(s string, max int) bool {
	if s == "" || len(s) > max || strings.TrimSpace(s) != s {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar
	}) < 0
}

func checkClaimName(name string) error {
	switch {
	case !claimNameRE.MatchString(name):
		return fmt.Errorf("claim %q: use lower-case letters, digits and underscore, starting with a letter, at most %d characters", name, MaxClaimNameLen)
	case ReservedClaim(name):
		return fmt.Errorf("claim %q is reserved", name)
	}
	return nil
}

// ValidateClaimMappings checks rules and defaults against the limits above. It
// is the only gate; callers (Admin API, CRD controller, config as code) use it
// as is.
func ValidateClaimMappings(rules []ClaimMapping, defaults map[string]string) error {
	if len(rules) > MaxClaimRules {
		return fmt.Errorf("at most %d claim mapping rules", MaxClaimRules)
	}
	if len(defaults) > MaxClaimDefaults {
		return fmt.Errorf("at most %d claim defaults", MaxClaimDefaults)
	}
	for i, m := range rules {
		if err := checkClaimName(m.Claim); err != nil {
			return fmt.Errorf("claimMappings[%d]: %w", i, err)
		}
		if m.From != ClaimFromGroup && m.From != ClaimFromRole {
			return fmt.Errorf("claimMappings[%d]: from must be %q or %q", i, ClaimFromGroup, ClaimFromRole)
		}
		if !claimText(m.Match, MaxClaimMatchLen) {
			return fmt.Errorf("claimMappings[%d]: match must be 1 to %d printable characters without surrounding spaces", i, MaxClaimMatchLen)
		}
		if strings.ContainsAny(m.Match, "*?[") {
			return fmt.Errorf("claimMappings[%d]: match has no wildcards; use prefix: true for a prefix", i)
		}
		if !claimText(m.Value, MaxClaimValueLen) {
			return fmt.Errorf("claimMappings[%d]: value must be 1 to %d printable characters without surrounding spaces", i, MaxClaimValueLen)
		}
		if m.Priority < 0 || m.Priority > MaxClaimPriority {
			return fmt.Errorf("claimMappings[%d]: priority must be between 0 and %d", i, MaxClaimPriority)
		}
	}
	for c, v := range defaults {
		if err := checkClaimName(c); err != nil {
			return fmt.Errorf("claimDefaults: %w", err)
		}
		if !claimText(v, MaxClaimValueLen) {
			return fmt.Errorf("claimDefaults[%s]: value must be 1 to %d printable characters without surrounding spaces", c, MaxClaimValueLen)
		}
	}
	return nil
}

// EvalClaimMappings returns the claims for a user. roles are role names;
// groups are group paths ("/eng/dev"). For each claim the matching rule with
// the highest priority wins, ties go to the earlier rule; with no match the
// claim's default applies, if any. Values are strings only. A rule or default
// that would not pass ValidateClaimMappings is ignored, so bad stored data
// can never write a reserved claim. The result is deterministic.
func EvalClaimMappings(rules []ClaimMapping, defaults map[string]string, roles, groups []string) map[string]string {
	if len(rules) == 0 && len(defaults) == 0 {
		return nil
	}
	gset := make([]string, 0, len(groups))
	for _, p := range groups {
		if v, ok := GroupClaimValue(p); ok {
			gset = append(gset, v)
		}
	}
	best := map[string]int{} // claim -> index of the winning rule
	for i, m := range rules {
		if i >= MaxClaimRules || checkClaimName(m.Claim) != nil || !claimText(m.Value, MaxClaimValueLen) {
			continue
		}
		names := gset
		switch m.From {
		case ClaimFromRole:
			names = roles
		case ClaimFromGroup:
		default:
			continue
		}
		if m.Match == "" || !anyMatch(names, m.Match, m.Prefix) {
			continue
		}
		if j, ok := best[m.Claim]; !ok || m.Priority > rules[j].Priority {
			best[m.Claim] = i
		}
	}
	out := map[string]string{}
	for c, i := range best {
		out[c] = rules[i].Value
	}
	keys := make([]string, 0, len(defaults))
	for c := range defaults {
		keys = append(keys, c)
	}
	sort.Strings(keys)
	for _, c := range keys {
		if _, ok := out[c]; !ok && checkClaimName(c) == nil && claimText(defaults[c], MaxClaimValueLen) {
			out[c] = defaults[c]
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func anyMatch(names []string, match string, prefix bool) bool {
	for _, n := range names {
		if n == match || (prefix && strings.HasPrefix(n, match)) {
			return true
		}
	}
	return false
}

// CloneClaimMappings copies rules and defaults, for stores that hand out values.
func CloneClaimMappings(rules []ClaimMapping, defaults map[string]string) ([]ClaimMapping, map[string]string) {
	var r []ClaimMapping
	if len(rules) > 0 {
		r = append(r, rules...)
	}
	var d map[string]string
	if len(defaults) > 0 {
		d = make(map[string]string, len(defaults))
		for k, v := range defaults {
			d[k] = v
		}
	}
	return r, d
}
