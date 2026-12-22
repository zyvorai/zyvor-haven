// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"strings"
	"testing"
)

func TestTrustProxyWarnings(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want []string
	}{
		{"nothing set", nil, nil},
		{"explicit single", map[string]string{"HAVEN_TRUST_PROXY": "true", "HAVEN_TRUST_PROXY_HOPS": "1"}, nil},
		{"two proxies", map[string]string{"HAVEN_TRUST_PROXY": "1", "HAVEN_TRUST_PROXY_HOPS": "2"}, nil},
		{"trust, hops unset", map[string]string{"HAVEN_TRUST_PROXY": "1"}, []string{"HOPS is unset: assuming exactly 1 proxy"}},
		{"hops without trust", map[string]string{"HAVEN_TRUST_PROXY_HOPS": "2"}, []string{"hop count is ignored"}},
		{"bad hops", map[string]string{"HAVEN_TRUST_PROXY": "1", "HAVEN_TRUST_PROXY_HOPS": "x"}, []string{"not a positive integer"}},
		{"idp hops only", map[string]string{"HAVEN_TRUST_PROXY": "1", "HAVEN_IDP_TRUST_PROXY_HOPS": "2"},
			[]string{"HOPS is unset", "identity server's setting"}},
		{"idp trust only", map[string]string{"HAVEN_IDP_TRUST_PROXY": "1"}, []string{"identity server's setting"}},
	}
	for _, c := range cases {
		got := TrustProxyWarnings(func(k string) string { return c.env[k] })
		if len(got) != len(c.want) {
			t.Errorf("%s: got %d warnings %q, want %d", c.name, len(got), got, len(c.want))
			continue
		}
		for i, sub := range c.want {
			if !strings.Contains(got[i], sub) {
				t.Errorf("%s: warning %d = %q, want it to contain %q", c.name, i, got[i], sub)
			}
		}
	}
}
