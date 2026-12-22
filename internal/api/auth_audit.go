// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// clientIP is the address sign-ins are counted and audited against. Behind a
// proxy every request arrives from the proxy, so X-Forwarded-For is used only
// when HAVEN_TRUST_PROXY is set: otherwise anybody could pick the address they
// are counted under.
//
// A proxy appends the address it saw to the end of the header, and anything
// before that is whatever the client sent. So the entry to believe is counted
// from the right: HAVEN_TRUST_PROXY_HOPS proxies you operate (default 1) each
// appended one, and the address just left of them is the client. Taking the
// first entry would let a caller choose the address it is throttled and
// audited under by prepending one. When the header is shorter than the hop
// count or the chosen entry is not an IP, the connection's own address is used.
func clientIP(r *http.Request) string {
	if envTrue("HAVEN_TRUST_PROXY") {
		var parts []string
		for _, line := range r.Header.Values("X-Forwarded-For") {
			for _, p := range strings.Split(line, ",") {
				parts = append(parts, strings.TrimSpace(p))
			}
		}
		if hops := trustedHops(); hops <= len(parts) {
			if ip := net.ParseIP(parts[len(parts)-hops]); ip != nil {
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

// trustedHops is how many proxies append to X-Forwarded-For in front of Haven
// (HAVEN_TRUST_PROXY_HOPS, default 1, minimum 1).
func trustedHops() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("HAVEN_TRUST_PROXY_HOPS")))
	if err != nil || n < 1 {
		return 1
	}
	return n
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

// TrustProxyWarnings checks HAVEN_TRUST_PROXY and HAVEN_TRUST_PROXY_HOPS at
// start-up. The number of proxies cannot be learned from a request, so a
// wrong value is only caught by saying what is in effect. getenv is
// os.Getenv in production. The identity server has its own pair
// (HAVEN_IDP_TRUST_PROXY, HAVEN_IDP_TRUST_PROXY_HOPS); neither is derived from
// the other because the two can sit behind different chains.
func TrustProxyWarnings(getenv func(string) string) []string {
	var w []string
	trustRaw := strings.TrimSpace(getenv("HAVEN_TRUST_PROXY"))
	hopsRaw := strings.TrimSpace(getenv("HAVEN_TRUST_PROXY_HOPS"))
	trust := false
	switch strings.ToLower(trustRaw) {
	case "1", "true", "yes", "on":
		trust = true
	}
	badHops := false
	if hopsRaw != "" {
		if n, err := strconv.Atoi(hopsRaw); err != nil || n < 1 {
			badHops = true
			w = append(w, "HAVEN_TRUST_PROXY_HOPS="+hopsRaw+" is not a positive integer; using 1")
		}
	}
	switch {
	case trust && hopsRaw == "":
		w = append(w, "HAVEN_TRUST_PROXY is on and HAVEN_TRUST_PROXY_HOPS is unset: assuming exactly 1 proxy appends to X-Forwarded-For, so the client is the last entry. "+
			"Behind a CDN plus an ingress set HAVEN_TRUST_PROXY_HOPS=2 (and HAVEN_IDP_TRUST_PROXY_HOPS=2 on the identity server), or every client shares the CDN's address for login throttling. "+
			"Set it to 1 explicitly to silence this")
	case !trust && hopsRaw != "" && !badHops:
		w = append(w, "HAVEN_TRUST_PROXY_HOPS is set but HAVEN_TRUST_PROXY is not on: the hop count is ignored and X-Forwarded-For is not trusted")
	}
	if getenv("HAVEN_IDP_TRUST_PROXY_HOPS") != "" && hopsRaw == "" {
		w = append(w, "HAVEN_IDP_TRUST_PROXY_HOPS (the identity server's setting) is set in this process but the console reads HAVEN_TRUST_PROXY_HOPS: set that one too")
	}
	if getenv("HAVEN_IDP_TRUST_PROXY") != "" && trustRaw == "" {
		w = append(w, "HAVEN_IDP_TRUST_PROXY (the identity server's setting) is set in this process but the console reads HAVEN_TRUST_PROXY: set that one too")
	}
	return w
}
