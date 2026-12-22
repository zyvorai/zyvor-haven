// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"strings"
	"testing"
)

func TestProxyWarnings(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want []string // substrings, one per expected warning; nil = none
	}{
		{"nothing set", nil, nil},
		{"single ingress, explicit", map[string]string{"HAVEN_IDP_TRUST_PROXY": "1", "HAVEN_IDP_TRUST_PROXY_HOPS": "1"}, nil},
		{"two proxies", map[string]string{"HAVEN_IDP_TRUST_PROXY": "1", "HAVEN_IDP_TRUST_PROXY_HOPS": "2"}, nil},
		{"trust, hops unset", map[string]string{"HAVEN_IDP_TRUST_PROXY": "1"}, []string{"HOPS is unset: assuming exactly 1 proxy"}},
		{"hops without trust", map[string]string{"HAVEN_IDP_TRUST_PROXY_HOPS": "2"}, []string{"hop count is ignored"}},
		{"trust=true is not 1", map[string]string{"HAVEN_IDP_TRUST_PROXY": "true"}, []string{"only the value 1"}},
		{"bad hops", map[string]string{"HAVEN_IDP_TRUST_PROXY": "1", "HAVEN_IDP_TRUST_PROXY_HOPS": "two"}, []string{"not a positive integer"}},
		{"zero hops", map[string]string{"HAVEN_IDP_TRUST_PROXY": "1", "HAVEN_IDP_TRUST_PROXY_HOPS": "0"}, []string{"not a positive integer"}},
		{"console hops only", map[string]string{"HAVEN_IDP_TRUST_PROXY": "1", "HAVEN_TRUST_PROXY_HOPS": "2"},
			[]string{"HOPS is unset", "console's setting"}},
		{"console trust only", map[string]string{"HAVEN_TRUST_PROXY": "true"}, []string{"console's setting"}},
		{"both sides set", map[string]string{"HAVEN_IDP_TRUST_PROXY": "1", "HAVEN_IDP_TRUST_PROXY_HOPS": "2",
			"HAVEN_TRUST_PROXY": "1", "HAVEN_TRUST_PROXY_HOPS": "2"}, nil},
	}
	for _, c := range cases {
		got := proxyWarnings(func(k string) string { return c.env[k] })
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
