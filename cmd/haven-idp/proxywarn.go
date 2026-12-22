// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"strconv"
	"strings"
)

// proxyWarnings checks the client-address settings at start-up. The number of
// proxies in front of Haven cannot be learned from a request (a longer
// X-Forwarded-For chain proves nothing: the left part is client-supplied), so
// the only protection against a wrong value is to say loudly what is in
// effect. getenv is os.Getenv in production.
//
// The console has its own pair (HAVEN_TRUST_PROXY, HAVEN_TRUST_PROXY_HOPS);
// they are not derived from these because the two services can sit behind
// different chains. A console variable in this process's environment is
// reported because it has no effect here.
func proxyWarnings(getenv func(string) string) []string {
	var w []string
	trustRaw := strings.TrimSpace(getenv("HAVEN_IDP_TRUST_PROXY"))
	hopsRaw := strings.TrimSpace(getenv("HAVEN_IDP_TRUST_PROXY_HOPS"))
	trust := trustRaw == "1"

	if trustRaw != "" && !trust {
		w = append(w, "HAVEN_IDP_TRUST_PROXY="+trustRaw+" does not turn proxy trust on: only the value 1 does; the client address is the connection's own address")
	}
	badHops := false
	if hopsRaw != "" {
		if n, err := strconv.Atoi(hopsRaw); err != nil || n < 1 {
			badHops = true
			w = append(w, "HAVEN_IDP_TRUST_PROXY_HOPS="+hopsRaw+" is not a positive integer; using 1")
		}
	}
	switch {
	case trust && hopsRaw == "":
		w = append(w, "HAVEN_IDP_TRUST_PROXY=1 and HAVEN_IDP_TRUST_PROXY_HOPS is unset: assuming exactly 1 proxy appends to X-Forwarded-For, so the client is the last entry. "+
			"Behind a CDN plus an ingress set HAVEN_IDP_TRUST_PROXY_HOPS=2 (and HAVEN_TRUST_PROXY_HOPS=2 on the console), or every client shares the CDN's address for login throttling. "+
			"Set it to 1 explicitly to silence this")
	case !trust && hopsRaw != "" && !badHops:
		w = append(w, "HAVEN_IDP_TRUST_PROXY_HOPS is set but HAVEN_IDP_TRUST_PROXY is not 1: the hop count is ignored and X-Forwarded-For is not trusted")
	}
	if getenv("HAVEN_TRUST_PROXY_HOPS") != "" && hopsRaw == "" {
		w = append(w, "HAVEN_TRUST_PROXY_HOPS (the console's setting) is set in this process but haven-idp reads HAVEN_IDP_TRUST_PROXY_HOPS: set that one too")
	}
	if getenv("HAVEN_TRUST_PROXY") != "" && trustRaw == "" {
		w = append(w, "HAVEN_TRUST_PROXY (the console's setting) is set in this process but haven-idp reads HAVEN_IDP_TRUST_PROXY (value 1): set that one too")
	}
	return w
}
