// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package memstore

import (
	"bytes"
	"context"
	"sync"

	"github.com/zyvorai/haven/internal/idp/core"
)

// Client logos (core.ClientLogoStore). The image bytes are kept beside the
// Store, keyed by the client's internal ID; Client.LogoType and LogoVersion live
// in the client record itself.
type logoState struct {
	mu   sync.Mutex
	data map[string][]byte
}

var logoStates sync.Map // *Store -> *logoState

var _ core.ClientLogoStore = (*Store)(nil)

func (s *Store) logoData() *logoState {
	if v, ok := logoStates.Load(s); ok {
		return v.(*logoState)
	}
	v, _ := logoStates.LoadOrStore(s, &logoState{data: map[string][]byte{}})
	return v.(*logoState)
}

// logoDrop forgets the image of a deleted client (s.mu held; the feature lock
// is never held while taking s.mu).
func (s *Store) logoDrop(id string) {
	m := s.logoData()
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, id)
}

// PutClientLogo implements core.ClientLogoStore.
func (s *Store) PutClientLogo(_ context.Context, realm, id string, l core.ClientLogo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok || c.Realm != realm {
		return nf("client " + id)
	}
	c.LogoType, c.LogoVersion = l.Type, l.Version
	s.clients[id] = c
	m := s.logoData()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[id] = bytes.Clone(l.Data)
	return nil
}

// DeleteClientLogo implements core.ClientLogoStore.
func (s *Store) DeleteClientLogo(_ context.Context, realm, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	if !ok || c.Realm != realm {
		return nf("client " + id)
	}
	c.LogoType, c.LogoVersion = "", ""
	s.clients[id] = c
	m := s.logoData()
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, id)
	return nil
}

// GetClientLogo implements core.ClientLogoStore.
func (s *Store) GetClientLogo(_ context.Context, realm, clientID string) (core.ClientLogo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clientByClientID(realm, clientID)
	if !ok || c.LogoType == "" {
		return core.ClientLogo{}, nf("logo of client " + clientID)
	}
	m := s.logoData()
	m.mu.Lock()
	defer m.mu.Unlock()
	return core.ClientLogo{Type: c.LogoType, Version: c.LogoVersion, Data: bytes.Clone(m.data[c.ID])}, nil
}
