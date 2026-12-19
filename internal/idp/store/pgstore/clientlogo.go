// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package pgstore

import (
	"context"

	"github.com/zyvorai/haven/internal/idp"
	"github.com/zyvorai/haven/internal/idp/core"
)

var _ core.ClientLogoStore = (*Store)(nil)

// PutClientLogo implements core.ClientLogoStore.
func (s *Store) PutClientLogo(ctx context.Context, realm, id string, l core.ClientLogo) error {
	return s.exec1(ctx, `UPDATE clients SET logo_type=$3, logo_version=$4, logo=$5 WHERE realm=$1 AND id=$2`,
		realm, id, l.Type, l.Version, l.Data)
}

// DeleteClientLogo implements core.ClientLogoStore.
func (s *Store) DeleteClientLogo(ctx context.Context, realm, id string) error {
	return s.exec1(ctx, `UPDATE clients SET logo_type='', logo_version='', logo=NULL WHERE realm=$1 AND id=$2`, realm, id)
}

// GetClientLogo implements core.ClientLogoStore.
func (s *Store) GetClientLogo(ctx context.Context, realm, clientID string) (core.ClientLogo, error) {
	var l core.ClientLogo
	err := s.pool.QueryRow(ctx, `SELECT logo_type, logo_version, logo FROM clients
		WHERE realm=$1 AND client_id=$2 AND logo_type<>''`, realm, clientID).Scan(&l.Type, &l.Version, &l.Data)
	if err != nil {
		return core.ClientLogo{}, mapErr(err)
	}
	if l.Data == nil {
		return core.ClientLogo{}, idp.ErrNotFound
	}
	return l, nil
}
