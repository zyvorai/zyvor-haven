// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"net/netip"
	"net/url"
	"strings"
)

// issuerCloudProblems lists why baseURL (HAVEN_IDP_BASE_URL, the root of every
// realm issuer) cannot be trusted by a cloud OIDC identity provider (AWS IAM,
// GCP Workload Identity Federation, Azure federated credentials): they fetch
// the discovery document and keys from the public internet over HTTPS. It is
// advice, not a check: a Haven that does not federate to a cloud works fine
// with any of these. See docs/cloud-federation.md.
func issuerCloudProblems(baseURL string) []string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return []string{"the base URL does not parse"}
	}
	var out []string
	if u.Scheme != "https" {
		out = append(out, "the scheme is not https")
	}
	if u.Port() != "" {
		out = append(out, "it has a port number (AWS advises against one in an issuer URL)")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		out = append(out, "it has a query or fragment")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			out = append(out, "the host is a private or loopback address")
		} else {
			out = append(out, "the host is a bare IP address (use a DNS name with a public CA certificate)")
		}
		return out
	}
	switch {
	case host == "localhost", strings.HasSuffix(host, ".localhost"):
		out = append(out, "the host is localhost")
	case !strings.Contains(host, "."):
		out = append(out, "the host is a single-label name, not a public DNS name")
	default:
		for _, sfx := range []string{".local", ".internal", ".lan", ".home", ".corp", ".intranet", ".svc", ".test", ".example", ".invalid"} {
			if strings.HasSuffix(host, sfx) {
				out = append(out, "the host ends in "+sfx+", which is not publicly resolvable")
				break
			}
		}
	}
	return out
}
