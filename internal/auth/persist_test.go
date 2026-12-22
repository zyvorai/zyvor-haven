// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package auth

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func persistent(t *testing.T, path, key string) *Store {
	t.Helper()
	t.Setenv(sessionFileEnv, path)
	t.Setenv(sessionKeyEnv, key)
	return NewStoreFromEnv()
}

func TestSessionPersistRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions")
	a := persistent(t, path, "k1")
	sess := a.Issue("alice", "admin", "sso")
	a.SetIDToken(sess.Token, "idtok-secret")

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{sess.Token, "alice", "idtok-secret"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Fatalf("file contains %q in plaintext", leak)
		}
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", st.Mode().Perm())
	}

	b := persistent(t, path, "k1")
	got, ok := b.Get(sess.Token)
	if !ok || got.User != "alice" || got.Role != "admin" || got.Auth != "sso" || got.IDToken != "idtok-secret" || got.Token != sess.Token {
		t.Fatalf("restored session = %+v ok=%v", got, ok)
	}
	b.Revoke(sess.Token)
	c := persistent(t, path, "k1")
	if _, ok := c.Get(sess.Token); ok {
		t.Fatal("revoked session came back after restart")
	}
}

func TestSessionPersistDropsExpired(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions")
	a := persistent(t, path, "k1")
	a.ttl = -time.Minute
	old := a.Issue("old", "admin", "local")
	a.ttl = time.Hour
	fresh := a.Issue("new", "admin", "local")
	b := persistent(t, path, "k1")
	if _, ok := b.Get(old.Token); ok {
		t.Fatal("expired session restored")
	}
	if _, ok := b.Get(fresh.Token); !ok {
		t.Fatal("live session lost")
	}
	if len(b.active) != 1 {
		t.Fatalf("active = %d, want 1", len(b.active))
	}
}

func TestSessionPersistTamperedOrWrongKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions")
	a := persistent(t, path, "k1")
	s := a.Issue("alice", "admin", "local")

	if _, ok := persistent(t, path, "other").Get(s.Token); ok {
		t.Fatal("wrong key must not restore sessions")
	}
	raw, _ := os.ReadFile(path)
	raw[len(raw)-3] ^= 0xff
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if b := persistent(t, path, "k1"); len(b.active) != 0 {
		t.Fatal("tampered file must start empty")
	}
	for _, junk := range [][]byte{nil, []byte("hello"), []byte("HVS1")} {
		_ = os.WriteFile(path, junk, 0o600)
		if b := persistent(t, path, "k1"); len(b.active) != 0 {
			t.Fatal("corrupt file must start empty")
		}
	}
	// A broken file does not stop new sign-ins, and the next write replaces it.
	b := persistent(t, path, "k1")
	n := b.Issue("bob", "admin", "local")
	if _, ok := persistent(t, path, "k1").Get(n.Token); !ok {
		t.Fatal("session not persisted after recovering from a corrupt file")
	}
}

func TestSessionNoKeyOrNoFileStaysInMemory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions")
	s := persistent(t, path, "")
	s.Issue("alice", "admin", "local")
	if _, err := os.Stat(path); err == nil {
		t.Fatal("file written without a key")
	}
	t.Setenv(sessionFileEnv, "")
	s = NewStoreFromEnv()
	s.Issue("alice", "admin", "local")
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("unexpected files: %v", ents)
	}
}
