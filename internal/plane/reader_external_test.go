// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package plane

import "testing"

func TestExternalPlaneDoesNotClaimWhatItCannotCheck(t *testing.T) {
	out := externalFromIdentityServer(StatusResponse{}, IdentityServerHint{Connected: true, URL: "http://127.0.0.1:8081", Version: "0.2.1", RealmCount: 1})

	if !out.Postgres.Unchecked || !out.Cert.Unchecked {
		t.Fatalf("external database and plain-HTTP certificate must be unchecked: postgres=%+v cert=%+v", out.Postgres, out.Cert)
	}
	if out.Backup.Unchecked || out.Backup.OK {
		t.Fatalf("missing backups are a real gap, not an unchecked state: %+v", out.Backup)
	}
	got := map[string]string{}
	for _, c := range out.Conditions {
		got[c.Type] = c.Status
	}
	for typ, want := range map[string]string{"DatabaseReady": "Unknown", "CertificateReady": "Unknown", "BackupConfigured": "False", "IdentityProviderReady": "True"} {
		if got[typ] != want {
			t.Errorf("condition %s = %q, want %q (all: %v)", typ, got[typ], want, got)
		}
	}
	if out.PhaseCard.Meta != "Identity server v0.2.1 · 1 realms · external" {
		t.Errorf("phase meta = %q", out.PhaseCard.Meta)
	}
}
