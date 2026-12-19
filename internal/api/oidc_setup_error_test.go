// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"strings"
	"testing"

	"github.com/zyvorai/haven/internal/idp"
)

func TestOIDCSetupErrorNotFoundNamesBootstrapRealm(t *testing.T) {
	msg := oidcSetupError(&idp.StatusError{Code: 404, Body: []byte("not found")}, "platform")
	for _, want := range []string{"identity backend returned 404", `"platform"`, "HAVEN_BOOTSTRAP_REALM", "may not exist"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in %q", want, msg)
		}
	}
	other := oidcSetupError(&idp.StatusError{Code: 500, Body: []byte("boom")}, "platform")
	if strings.Contains(other, "HAVEN_BOOTSTRAP_REALM") || !strings.Contains(other, "reconnect the identity server") {
		t.Errorf("non-404 message changed: %q", other)
	}
}
