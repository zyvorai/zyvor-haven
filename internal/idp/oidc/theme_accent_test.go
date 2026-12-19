// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"strings"
	"testing"
)

// The hosted pages use the apple.com blue everywhere: a #0071e3 pill button
// (white label), #0066cc links on light and #2997ff on dark, and no purple,
// indigo or orange anywhere in the shared stylesheet.
func TestThemeAppleBlueAccent(t *testing.T) {
	css := themeCSS + spotCSS + consoleCSS
	for _, want := range []string{
		"--accent:#0071e3", "--accent-h:#0077ed", "--accent-a:#006edb", "--on-accent:#fff",
		"--link:#0066cc", "--link:#2997ff", "border-radius:980px",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("theme CSS lacks %q", want)
		}
	}
	for _, banned := range []string{"5e5ce6", "bf5af2", "4b3fd1", "9db8ff", "ff5e3a", "ff5e8a", "ff9f0a", "b25e00", "rgba(94,92,230", "rgba(191,90,242"} {
		if strings.Contains(css, banned) {
			t.Errorf("theme CSS still contains %q", banned)
		}
	}
}
