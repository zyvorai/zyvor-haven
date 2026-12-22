// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

// Optional session persistence. With HAVEN_CONSOLE_SESSION_FILE set, the console keeps its
// sessions in an AES-256-GCM encrypted file so a restart does not sign everyone out. The key
// is derived from HAVEN_CONSOLE_SESSION_KEY. Sessions are indexed by the SHA-256 of their
// token, so the bearer tokens themselves are never written, even inside the encrypted file.

const (
	sessionFileEnv = "HAVEN_CONSOLE_SESSION_FILE"
	sessionKeyEnv  = "HAVEN_CONSOLE_SESSION_KEY"
	sessionMagic   = "HVS1"
)

type persistedSession struct {
	Key       string    `json:"k"` // sha256(token), hex
	User      string    `json:"u"`
	Role      string    `json:"r"`
	Auth      string    `json:"a"`
	ExpiresAt time.Time `json:"e"`
	IDToken   string    `json:"i,omitempty"`
}

// tokenKey is the map and file index for a bearer token.
func tokenKey(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func deriveSessionKey(secret string) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("haven-console-session-file-v1"))
	return m.Sum(nil)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// enablePersistence loads path (dropping expired sessions) and turns on write-through.
// A missing file is normal; an unreadable, tampered or wrong-key file starts empty and logs
// a WARN that never contains the file's content.
func (s *Store) enablePersistence(path, secret string) {
	gcm, err := newGCM(deriveSessionKey(secret))
	if err != nil {
		log.Printf("WARN: console session persistence disabled: %v", err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persistPath, s.gcm = path, gcm
	loaded, err := loadSessions(path, gcm, time.Now())
	switch {
	case err == nil:
		for k, v := range loaded {
			s.active[k] = v
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		log.Printf("WARN: console session file %q ignored, starting with no sessions: %v", path, err) // #nosec G706 -- operator-set path, quoted
	}
}

func loadSessions(path string, gcm cipher.AEAD, now time.Time) (map[string]Session, error) {
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- operator-chosen HAVEN_CONSOLE_SESSION_FILE
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(raw) < len(sessionMagic)+ns+gcm.Overhead() || string(raw[:len(sessionMagic)]) != sessionMagic {
		return nil, errors.New("not a session file")
	}
	nonce := raw[len(sessionMagic) : len(sessionMagic)+ns]
	plain, err := gcm.Open(nil, nonce, raw[len(sessionMagic)+ns:], []byte(sessionMagic))
	if err != nil {
		return nil, errors.New("authentication failed (tampered file or wrong key)")
	}
	var recs []persistedSession
	if err := json.Unmarshal(plain, &recs); err != nil {
		return nil, errors.New("malformed contents")
	}
	out := make(map[string]Session, len(recs))
	for _, r := range recs {
		if r.Key == "" || !r.ExpiresAt.After(now) {
			continue
		}
		out[r.Key] = Session{User: r.User, Role: r.Role, Auth: r.Auth, ExpiresAt: r.ExpiresAt, IDToken: r.IDToken}
	}
	return out, nil
}

// persistLocked writes the live sessions atomically. The caller holds s.mu.
func (s *Store) persistLocked() {
	if s.persistPath == "" {
		return
	}
	if err := s.writeLocked(); err != nil {
		log.Printf("WARN: console sessions not saved to %s: %v", s.persistPath, err)
	}
}

func (s *Store) writeLocked() error {
	now := time.Now()
	recs := make([]persistedSession, 0, len(s.active))
	for k, v := range s.active {
		if now.After(v.ExpiresAt) {
			continue
		}
		recs = append(recs, persistedSession{Key: k, User: v.User, Role: v.Role, Auth: v.Auth, ExpiresAt: v.ExpiresAt, IDToken: v.IDToken})
	}
	plain, err := json.Marshal(recs)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	blob := append([]byte(sessionMagic), nonce...)
	blob = s.gcm.Seal(blob, nonce, plain, []byte(sessionMagic))

	tmp, err := os.CreateTemp(filepath.Dir(s.persistPath), ".sessions-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }() // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(blob); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	return os.Rename(name, s.persistPath)
}
