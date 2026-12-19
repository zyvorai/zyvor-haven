// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package storetest

import (
	"bytes"
	"testing"

	"github.com/zyvorai/haven/internal/idp"
	"github.com/zyvorai/haven/internal/idp/core"
)

func init() {
	Register(
		Case{"ClientLogoRoundtrip", clientLogoRoundtrip},
		Case{"ClientLogoCascade", clientLogoCascade},
	)
}

func clientLogoStore(t *testing.T, s core.Store) core.ClientLogoStore {
	t.Helper()
	m, found := core.StoreAs[core.ClientLogoStore](s)
	if !found {
		t.Skip("store does not implement core.ClientLogoStore")
	}
	return m
}

func clientLogoRoundtrip(t *testing.T, s core.Store) {
	m := clientLogoStore(t, s)
	mkRealm(t, s, "acme")
	mkRealm(t, s, "other")
	ok(t, s.CreateClient(ctx, core.Client{ID: "c-1", Realm: "acme", ClientID: "web", Name: "Web", Enabled: true,
		LogoType: "image/png", LogoVersion: "ignored: only PutClientLogo sets the logo"}))
	ok(t, s.CreateClient(ctx, core.Client{ID: "c-2", Realm: "other", ClientID: "web", Enabled: true}))

	// Nothing set: not found, and the client says so.
	_, err := m.GetClientLogo(ctx, "acme", "web")
	is(t, err, idp.ErrNotFound)
	c, err := s.GetClient(ctx, "acme", "c-1")
	ok(t, err)
	eq(t, [2]string{c.LogoType, c.LogoVersion}, [2]string{})

	data := []byte("\x89PNG\r\n\x1a\nnot really an image, the store keeps bytes")
	ok(t, m.PutClientLogo(ctx, "acme", "c-1", core.ClientLogo{Type: "image/png", Data: data, Version: "v1"}))
	got, err := m.GetClientLogo(ctx, "acme", "web")
	ok(t, err)
	if got.Type != "image/png" || got.Version != "v1" || !bytes.Equal(got.Data, data) {
		t.Fatalf("logo roundtrip: %+v", got)
	}
	got.Data[0] = 'X' // the caller's copy is its own
	again, err := m.GetClientLogo(ctx, "acme", "web")
	ok(t, err)
	if !bytes.Equal(again.Data, data) {
		t.Fatal("stored logo aliases the returned slice")
	}
	for _, read := range []func() (core.Client, error){
		func() (core.Client, error) { return s.GetClient(ctx, "acme", "c-1") },
		func() (core.Client, error) { return s.GetClientByClientID(ctx, "acme", "web") },
		func() (core.Client, error) {
			l, err := s.ListClients(ctx, "acme")
			if err != nil || len(l) != 1 {
				return core.Client{}, err
			}
			return l[0], nil
		},
	} {
		c, err := read()
		ok(t, err)
		eq(t, [2]string{c.LogoType, c.LogoVersion}, [2]string{"image/png", "v1"})
	}
	// Realm isolation: the same client id in another realm has no logo.
	_, err = m.GetClientLogo(ctx, "other", "web")
	is(t, err, idp.ErrNotFound)
	is(t, m.PutClientLogo(ctx, "other", "c-1", core.ClientLogo{Type: "image/png", Data: data, Version: "x"}), idp.ErrNotFound)
	is(t, m.PutClientLogo(ctx, "acme", "nope", core.ClientLogo{Type: "image/png", Data: data, Version: "x"}), idp.ErrNotFound)

	// An ordinary client update neither sets nor clears the logo.
	up, err := s.GetClient(ctx, "acme", "c-1")
	ok(t, err)
	up.Name, up.LogoType, up.LogoVersion = "Web2", "", ""
	ok(t, s.UpdateClient(ctx, up))
	c, err = s.GetClient(ctx, "acme", "c-1")
	ok(t, err)
	eq(t, [2]string{c.Name, c.LogoVersion}, [2]string{"Web2", "v1"})
	if _, err := m.GetClientLogo(ctx, "acme", "web"); err != nil {
		t.Fatalf("logo lost by a client update: %v", err)
	}

	// Replace, then remove (idempotent).
	ok(t, m.PutClientLogo(ctx, "acme", "c-1", core.ClientLogo{Type: "image/svg+xml", Data: []byte("<svg/>"), Version: "v2"}))
	got, err = m.GetClientLogo(ctx, "acme", "web")
	ok(t, err)
	eq(t, [2]string{got.Type, got.Version}, [2]string{"image/svg+xml", "v2"})
	ok(t, m.DeleteClientLogo(ctx, "acme", "c-1"))
	ok(t, m.DeleteClientLogo(ctx, "acme", "c-1"))
	_, err = m.GetClientLogo(ctx, "acme", "web")
	is(t, err, idp.ErrNotFound)
	c, err = s.GetClient(ctx, "acme", "c-1")
	ok(t, err)
	eq(t, [2]string{c.LogoType, c.LogoVersion}, [2]string{})
	is(t, m.DeleteClientLogo(ctx, "acme", "nope"), idp.ErrNotFound)
}

func clientLogoCascade(t *testing.T, s core.Store) {
	m := clientLogoStore(t, s)
	mkRealm(t, s, "acme")
	ok(t, s.CreateClient(ctx, core.Client{ID: "c-1", Realm: "acme", ClientID: "web", Enabled: true}))
	ok(t, m.PutClientLogo(ctx, "acme", "c-1", core.ClientLogo{Type: "image/png", Data: []byte("x"), Version: "v"}))
	ok(t, s.DeleteClient(ctx, "acme", "c-1"))
	_, err := m.GetClientLogo(ctx, "acme", "web")
	is(t, err, idp.ErrNotFound)
	// A new client with the same client id starts without the old logo.
	ok(t, s.CreateClient(ctx, core.Client{ID: "c-2", Realm: "acme", ClientID: "web", Enabled: true}))
	_, err = m.GetClientLogo(ctx, "acme", "web")
	is(t, err, idp.ErrNotFound)
	ok(t, m.PutClientLogo(ctx, "acme", "c-2", core.ClientLogo{Type: "image/png", Data: []byte("y"), Version: "w"}))
	ok(t, s.DeleteRealm(ctx, "acme"))
	_, err = m.GetClientLogo(ctx, "acme", "web")
	is(t, err, idp.ErrNotFound)
}
