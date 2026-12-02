// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zyvorai/haven/internal/auth"
	"github.com/zyvorai/haven/internal/idp"
)

// errProvider fails every call it implements with err.
type errProvider struct {
	idp.Provider
	err error
}

func (p *errProvider) RegenerateClientSecret(context.Context, string, string) (*idp.ClientSecret, error) {
	return nil, p.err
}

func (p *errProvider) ListUsers(context.Context, string, string) ([]idp.User, error) {
	return nil, p.err
}

func TestBackendStatusMapping(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code int
		want string
	}{
		{"404 stays 404", &idp.StatusError{Code: 404, Body: []byte(`{"error":"not found"}`)}, 404, "not found"},
		{"501 stays 501", &idp.StatusError{Code: 501, Body: []byte(`{"error":"secret rotation is not supported for this client"}`)}, 501, "not supported by the identity backend (secret rotation"},
		{"wrapped 404", errors.Join(errors.New("ctx"), &idp.StatusError{Code: 404}), 404, "not found"},
		{"500 is a bad gateway", &idp.StatusError{Code: 500, Body: []byte("boom")}, 502, "identity backend returned 500"},
		{"transport error is a bad gateway", errors.New("dial tcp: refused"), 502, "refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{Backend: idp.NewStaticBackend(&errProvider{err: tc.err}, "http://idp.test", "haven-admin")}
			rec := httptest.NewRecorder()
			s.RegenerateClientSecret(rec, httptest.NewRequest(http.MethodPost, "/", nil), "platform", "nonexistent")
			if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.want) {
				t.Fatalf("got %d %s, want %d containing %q", rec.Code, rec.Body, tc.code, tc.want)
			}
			rec = httptest.NewRecorder()
			s.ListUsers(rec, httptest.NewRequest(http.MethodGet, "/", nil), "platform")
			if rec.Code != tc.code {
				t.Fatalf("ListUsers: got %d, want %d", rec.Code, tc.code)
			}
		})
	}
}

func TestUnknownAPIRoutesAreJSON(t *testing.T) {
	h := NewRouter(idp.NewStaticBackend(&errProvider{}, "http://idp.test", "haven-admin"), nil, auth.NewStoreFromEnv())
	for _, p := range []string{"/api/nonexistent", "/api/v1/nonexistent", "/api/v1/healthz"} {
		rec := do(t, h, http.MethodGet, p, "", "")
		if rec.Code != http.StatusNotFound || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			t.Errorf("%s: %d %q %q", p, rec.Code, rec.Header().Get("Content-Type"), rec.Body)
		}
	}
}
