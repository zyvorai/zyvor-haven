// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package core

import "context"

// ClientLogo is the validated logo image of a client (package
// internal/idp/clientlogo). Type is the content type, Version the content
// hash.
type ClientLogo struct {
	Type    string
	Data    []byte
	Version string
}

// ClientLogoStore keeps the logo of a client. A store that does not implement
// it simply has no client logos: the pages keep their generated initial tile.
type ClientLogoStore interface {
	// PutClientLogo sets the logo of the client with this (internal) ID, and
	// updates Client.LogoType and LogoVersion with it; ErrNotFound for an
	// unknown client.
	PutClientLogo(ctx context.Context, realm, id string, l ClientLogo) error
	// DeleteClientLogo removes the logo; it is idempotent, ErrNotFound only for
	// an unknown client.
	DeleteClientLogo(ctx context.Context, realm, id string) error
	// GetClientLogo returns the logo of the client with this public client id,
	// or ErrNotFound when the client does not exist or has none.
	GetClientLogo(ctx context.Context, realm, clientID string) (ClientLogo, error)
}
