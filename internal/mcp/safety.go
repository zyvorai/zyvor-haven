// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcp

import (
	"regexp"
	"strings"
	"sync"
	"time"
)

// ManagedMarker is appended to the display name of every client an MCP
// session creates. Haven's client model has no label field, so the name is
// the only place a human (and this server) can see it. Without --manage-all
// the session may only update, rotate or delete clients that carry it. The
// authoritative record is the audit log: every write is stamped "via=mcp".
const (
	ManagedLabel  = "created-by=mcp"
	ManagedMarker = " [" + ManagedLabel + "]"
)

// Policy is the safety envelope of one MCP server process (a "session").
type Policy struct {
	ReadOnly         bool
	AllowWrite       bool
	AllowDestructive bool
	ManageAll        bool // lift the created-by=mcp scope on update/rotate/delete
	RevealSecrets    bool // return a new client secret once instead of only writing it to a file

	Allow []string // when non-empty, only these tools exist

	MaxClients      int // clients this session may create (0 = unlimited)
	MaxUsers        int // users this session may create
	MaxAgents       int // agent identities this session may register
	MaxRedirects    int // redirect URIs per client
	MaxGrantMinutes int // ceiling for a time-boxed role grant
	RatePerMinute   int // tool calls per minute (0 = unlimited)

	// SecretDir is where new client secrets are written (0600, create-only).
	SecretDir string
	// AdminRealm is never disabled by disable_realm.
	AdminRealm string
	// Realm is the default realm for tools that take one.
	Realm string
}

// DefaultPolicy returns the conservative defaults used by `haven mcp serve`.
func DefaultPolicy() Policy {
	return Policy{MaxClients: 10, MaxUsers: 20, MaxAgents: 5, MaxRedirects: 10, MaxGrantMinutes: 480, RatePerMinute: 120}
}

// bucket is a token bucket refilled continuously.
type bucket struct {
	mu     sync.Mutex
	tokens float64
	max    float64
	perSec float64
	last   time.Time
}

func newBucket(perMinute int) *bucket {
	if perMinute <= 0 {
		return nil
	}
	return &bucket{tokens: float64(perMinute), max: float64(perMinute), perSec: float64(perMinute) / 60}
}

func (b *bucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.last.IsZero() {
		b.tokens += now.Sub(b.last).Seconds() * b.perSec
		if b.tokens > b.max {
			b.tokens = b.max
		}
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

var (
	// secretKeyRe matches JSON keys whose string value must never reach the model.
	secretKeyRe = regexp.MustCompile(`(?i)(pass(word|wd|phrase)|secret|token|api[-_]?key|private[-_]?key|credential|hash|recovery|totp|otp|seed|cookie|authorization|salt|pin$)`)
	// keysNotSecret are keys that look secret but carry policy or type names.
	keysNotSecret = map[string]bool{"passwordPolicy": true, "tokenType": true, "token_type": true, "issued_token_type": true,
		"hasPassword": true, "secretConfigured": true, "secretFile": true, "secretNote": true, "tokenEndpointAuthMethod": true}
	privKeyRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)`)
	bearerRe  = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	jwtRe     = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	agentRe   = regexp.MustCompile(`hvag_[A-Za-z0-9_-]{8,}`)
	pbkdfRe   = regexp.MustCompile(`\$(argon2(id|i|d)|pbkdf2[a-z0-9-]*|2[aby]|scrypt)\$[^\s"',;]+`)
	assignRe  = regexp.MustCompile(`(?i)\b(pass(?:word|wd|phrase)?|secret|token|api[_-]?key)(\s*[=:]\s*)[^\s,;"'}]+`)
)

// Redactor scrubs secrets from text sent to the model: JSON values under keys
// that look secret, private-key blocks, bearer and JWT tokens, agent
// credentials, password hashes, key=value assignments in text, and the exact
// strings in Exact wherever they appear.
type Redactor struct {
	// Exact returns the live secrets of this process (tokens, credentials).
	Exact func() []string
	// KeepSecret exempts the one-time "secret" of a new client when the
	// operator allowed secrets to be revealed (--reveal-secrets).
	KeepSecret bool
}

const redacted = "[REDACTED]"

var jsonPairRe = regexp.MustCompile(`"([^"\\]{1,64})"\s*:\s*"((?:[^"\\]|\\.)*)"`)

// Text redacts a JSON document or plain text.
func (r Redactor) Text(s string) string {
	s = jsonPairRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := jsonPairRe.FindStringSubmatch(m)
		if sub == nil || keysNotSecret[sub[1]] || !secretKeyRe.MatchString(sub[1]) || sub[2] == "" {
			return m
		}
		if r.KeepSecret && sub[1] == "newSecret" {
			return m
		}
		return `"` + sub[1] + `":"` + redacted + `"`
	})
	s = privKeyRe.ReplaceAllString(s, redacted)
	s = bearerRe.ReplaceAllString(s, "${1}"+redacted)
	s = jwtRe.ReplaceAllString(s, redacted)
	s = agentRe.ReplaceAllString(s, redacted)
	s = pbkdfRe.ReplaceAllString(s, redacted)
	s = assignRe.ReplaceAllString(s, "${1}${2}"+redacted)
	if r.Exact != nil {
		for _, x := range r.Exact() {
			if len(x) >= 8 {
				s = strings.ReplaceAll(s, x, redacted)
			}
		}
	}
	return s
}
