// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/zyvorai/haven/internal/idp"
)

const (
	signinsDefaultLimit = 50
	signinsMaxLimit     = 200
)

// signinView is one sign-in outcome as the console shows it. It carries only
// what the identity server's audit trail stores: no password, token or request
// body ever reaches the audit, and none is added here.
type signinView struct {
	Time     int64  `json:"time"`
	User     string `json:"user,omitempty"`
	Outcome  string `json:"outcome"` // "success" or "failure"
	Reason   string `json:"reason,omitempty"`
	ClientID string `json:"clientId,omitempty"`
	Source   string `json:"source,omitempty"`
}

// ConsoleSignins is GET /api/v1/console/signins?realm=&limit=: the newest
// sign-in outcomes of a realm (success, invalid credentials, account locked,
// temporarily disabled, rate limited, ...), newest first. Read-only; the same
// admin session as the other console routes.
func (s *Server) ConsoleSignins(w http.ResponseWriter, r *http.Request) {
	realm := strings.TrimSpace(r.URL.Query().Get("realm"))
	if realm == "" {
		realm = idp.BootstrapRealm()
	}
	limit := signinsDefaultLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be a positive number"})
			return
		}
		limit = min(n, signinsMaxLimit)
	}
	if s.Backend == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "identity server is not connected"})
		return
	}
	lister, ok := s.provider().(idp.LoginEventLister)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "this identity server does not expose sign-in events"})
		return
	}
	evs, err := lister.ListLoginEvents(r.Context(), realm, limit)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	out := make([]signinView, 0, len(evs))
	for _, e := range evs {
		v := signinView{Time: e.Time, User: e.User, Reason: e.Detail, ClientID: e.ClientID, Source: e.IP, Outcome: "failure"}
		if e.Type == "LOGIN" {
			v.Outcome = "success"
		}
		out = append(out, v)
		if len(out) >= limit {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"realm": realm, "events": out})
}
