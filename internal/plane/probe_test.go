// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package plane

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDBHostPortDropsCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"":                 "",
		"db.internal:5433": "db.internal:5433",
		"db.internal":      "db.internal:5432",
		"postgres://u:s3cret@db.internal/haven?sslmode=require": "db.internal:5432",
		"postgres://u:s3cret@10.0.0.5:6000/haven":               "10.0.0.5:6000",
	} {
		got := dbHostPort(in)
		if got != want {
			t.Errorf("dbHostPort(%q) = %q, want %q", in, got, want)
		}
		if strings.Contains(got, "s3cret") {
			t.Errorf("credentials leaked: %q", got)
		}
	}
}

func TestProbePostgres(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	c := probePostgres(addr, time.Second)
	if !c.OK || c.Value != "reachable" {
		t.Fatalf("listening port: %+v", c)
	}
	if strings.Contains(c.Meta, addr) {
		t.Fatalf("card meta must not carry the address: %q", c.Meta)
	}
	_ = ln.Close()
	c = probePostgres(addr, time.Second)
	if c.OK || c.Value != "unreachable" {
		t.Fatalf("closed port: %+v", c)
	}
}

func selfSignedServer(t *testing.T, notAfter time.Time) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     notAfter,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestProbeCert(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name     string
		notAfter time.Time
		ok       bool
		value    string
	}{
		{"healthy", now.Add(60*24*time.Hour + time.Hour), true, "60d left"},
		{"warn", now.Add(5*24*time.Hour + time.Hour), false, "5d left"},
		{"expired", now.Add(-time.Hour), false, "expired"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := selfSignedServer(t, tc.notAfter)
			c := probeCert(srv.URL, 2*time.Second, now)
			if c.OK != tc.ok || c.Value != tc.value {
				t.Fatalf("got %+v, want ok=%v value=%q", c, tc.ok, tc.value)
			}
		})
	}
	c := probeCert("https://127.0.0.1:1", time.Second, now)
	if c.OK || c.Value != "unreachable" {
		t.Fatalf("closed port: %+v", c)
	}
}

func TestApplyProbesIsAsyncAndCached(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	srv := selfSignedServer(t, time.Now().Add(90*24*time.Hour))
	r := &Reader{dbAddr: ln.Addr().String()}
	hint := &IdentityServerHint{Connected: true, URL: srv.URL}

	first := externalFromIdentityServer(StatusResponse{}, *hint)
	r.applyProbes(&first, hint)
	if !first.Postgres.Unchecked || !first.Cert.Unchecked {
		t.Fatalf("first call must not wait for probes: %+v %+v", first.Postgres, first.Cert)
	}
	deadline := time.Now().Add(5 * time.Second)
	var out StatusResponse
	for time.Now().Before(deadline) {
		out = externalFromIdentityServer(StatusResponse{}, *hint)
		r.applyProbes(&out, hint)
		if !out.Postgres.Unchecked && !out.Cert.Unchecked {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if out.Postgres.Value != "reachable" || !out.Cert.OK {
		t.Fatalf("probes did not land: %+v %+v", out.Postgres, out.Cert)
	}
}

func TestApplyProbesLeavesUnconfiguredUnchecked(t *testing.T) {
	r := &Reader{}
	hint := &IdentityServerHint{Connected: true, URL: "http://127.0.0.1:8081"}
	out := externalFromIdentityServer(StatusResponse{}, *hint)
	r.applyProbes(&out, hint)
	if !out.Postgres.Unchecked || !out.Cert.Unchecked {
		t.Fatalf("no db address and http URL must stay unchecked: %+v %+v", out.Postgres, out.Cert)
	}
}
