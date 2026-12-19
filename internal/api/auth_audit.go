// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
)

// clientIP is the address sign-ins are counted and audited against. Behind a
// proxy every request arrives from the proxy, so the first X-Forwarded-For hop
// is used only when HAVEN_TRUST_PROXY is set: otherwise anybody could pick the
// address they are counted under.
func clientIP(r *http.Request) string {
	if envTrue("HAVEN_TRUST_PROXY") {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(first)); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func envTrue(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// audit writes one sign-in event to the log as a structured record: event
// (login.success, login.failure, login.blocked, sso.success, sso.failure,
// logout), who, how and from where. It never carries a password, token or
// code; user is what the visitor typed or the identity server asserted.
func (s *Server) audit(r *http.Request, event, user, method, detail string) {
	attrs := []any{"audit", true, "event", event, "method", method, "ip", clientIP(r)}
	if user != "" {
		attrs = append(attrs, "user", sanitizeLog(user))
	}
	if detail != "" {
		attrs = append(attrs, "detail", sanitizeLog(detail))
	}
	slog.Info("console auth", attrs...)
}

// sanitizeLog keeps what a visitor typed from forging log lines.
func sanitizeLog(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, v)
	if len(v) > 128 {
		v = v[:128]
	}
	return v
}
