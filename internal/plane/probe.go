// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package plane

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	probeTTL     = 10 * time.Second
	probeTimeout = 3 * time.Second
	// certWarnDays is the remaining validity under which the certificate card asks for attention.
	certWarnDays = 14
)

// cachedProbe runs a probe in the background at most once per TTL and hands the last
// result to callers without waiting for it. Until the first probe finishes there is no
// result, and the caller keeps its "Not checked" card.
type cachedProbe struct {
	mu      sync.Mutex
	card    Card
	have    bool
	at      time.Time
	running bool
}

func (p *cachedProbe) get(fn func() Card) (Card, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running && (!p.have || time.Since(p.at) > probeTTL) {
		p.running = true
		go func() {
			c := fn()
			p.mu.Lock()
			p.card, p.have, p.at, p.running = c, true, time.Now(), false
			p.mu.Unlock()
		}()
	}
	return p.card, p.have
}

// probeSet holds the probes a Reader runs. The zero value is ready to use.
type probeSet struct {
	mu    sync.Mutex
	db    cachedProbe
	certs map[string]*cachedProbe
}

func (s *probeSet) cert(u string) *cachedProbe {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.certs == nil {
		s.certs = map[string]*cachedProbe{}
	}
	p, ok := s.certs[u]
	if !ok {
		p = &cachedProbe{}
		s.certs[u] = p
	}
	return p
}

// dbHostPort reduces a configured database address (host:port, or a postgres:// URL) to
// host:port. Credentials, path and query are discarded here and never reach a card or a log.
func dbHostPort(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return ""
		}
		port := u.Port()
		if port == "" {
			port = "5432"
		}
		return net.JoinHostPort(u.Hostname(), port)
	}
	if _, _, err := net.SplitHostPort(raw); err != nil {
		return net.JoinHostPort(raw, "5432")
	}
	return raw
}

// probePostgres opens a TCP connection to addr and closes it. It proves the server accepts
// connections, not that queries work; the card says so.
func probePostgres(addr string, timeout time.Duration) Card {
	card := Card{Label: "Postgres primary", Live: true}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		card.Value = "unreachable"
		card.Meta = "TCP connect failed"
		return card
	}
	_ = conn.Close()
	card.Value = "reachable"
	card.Meta = fmt.Sprintf("TCP connect ok in %d ms · external, queries not checked", time.Since(start).Milliseconds())
	card.OK = true
	return card
}

// probeCert reads the leaf certificate's expiry from a TLS handshake with rawURL. Chain
// verification is skipped on purpose: the probe reports expiry only, and says so.
func probeCert(rawURL string, timeout time.Duration, now time.Time) Card {
	card := Card{Label: "Certificate", Live: true}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		card.Value, card.Meta = "unknown", "identity server URL not parseable"
		return card
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		ServerName:         u.Hostname(),
		InsecureSkipVerify: true, // #nosec G402 -- expiry probe only; trust is not asserted, the card says "chain not verified"
		MinVersion:         tls.VersionTLS12,
	}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		card.Value, card.Meta = "unreachable", "TLS handshake failed"
		return card
	}
	defer func() { _ = conn.Close() }()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		card.Value, card.Meta = "unknown", "server presented no certificate"
		return card
	}
	notAfter := certs[0].NotAfter
	days := int(notAfter.Sub(now).Hours() / 24)
	switch {
	case !notAfter.After(now):
		card.Value = "expired"
		card.Meta = "expired on " + notAfter.UTC().Format("2006-01-02")
	case days < certWarnDays:
		card.Value = fmt.Sprintf("%dd left", days)
		card.Meta = "expires " + notAfter.UTC().Format("2006-01-02") + " · renew soon · chain not verified"
	default:
		card.Value = fmt.Sprintf("%dd left", days)
		card.Meta = "expires " + notAfter.UTC().Format("2006-01-02") + " · chain not verified"
		card.OK = true
	}
	return card
}

// applyProbes upgrades the external-plane Postgres and certificate cards with real
// probe results when they are available. Anything not probeable stays "Not checked".
func (r *Reader) applyProbes(out *StatusResponse, hint *IdentityServerHint) {
	if addr := dbHostPort(r.dbAddr); addr != "" {
		if c, ok := r.probes.db.get(func() Card { return probePostgres(addr, probeTimeout) }); ok {
			out.Postgres = c
			setCondition(out, "DatabaseReady", boolStatus(c.OK), "TCPProbe", c.Meta)
		}
	}
	if hint != nil && strings.HasPrefix(strings.ToLower(hint.URL), "https://") {
		u := hint.URL
		if c, ok := r.probes.cert(u).get(func() Card { return probeCert(u, probeTimeout, time.Now()) }); ok {
			out.Cert = c
			setCondition(out, "CertificateReady", boolStatus(c.OK), "TLSProbe", c.Meta)
		}
	}
}

func boolStatus(ok bool) string {
	if ok {
		return "True"
	}
	return "False"
}

func setCondition(out *StatusResponse, typ, status, reason, msg string) {
	for i := range out.Conditions {
		if out.Conditions[i].Type == typ {
			out.Conditions[i].Status, out.Conditions[i].Reason, out.Conditions[i].Message = status, reason, msg
		}
	}
}
