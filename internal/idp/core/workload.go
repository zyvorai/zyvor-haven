// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package core

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
)

// Workload identity: a registered workload client (no secret) exchanges a
// platform-issued JWT (for example a Kubernetes projected service-account
// token) for a short-lived Haven access token. One WorkloadIdentity pins ONE
// issuer, ONE audience and ONE subject to ONE client; nothing is matched by
// pattern. See docs/workload-identity.md.

// Workload limits.
const (
	MaxWorkloadsPerRealm      = 500
	DefaultWorkloadTTLSeconds = 600
	MaxWorkloadTTLSeconds     = 3600
	MaxWorkloadScopes         = 32
	MaxWorkloadJWKSBytes      = 64 << 10
	MaxWorkloadAudiences      = 16
	MaxWorkloadSubjectLen     = 255
)

// DefaultWorkloadSubjectTemplate is the subject of a workload token when the
// identity sets no SubjectTemplate: "workload-<clientId>".
const DefaultWorkloadSubjectTemplate = "workload-{client_id}"

var (
	// subjectStaticRE is the only text a SubjectTemplate may contain outside
	// {variables}: no space, quote, backslash, wildcard or control character.
	subjectStaticRE = regexp.MustCompile(`^[A-Za-z0-9:._/@-]*$`)
	// subjectUUIDRE refuses a rendered subject that looks like a user id, so a
	// workload token can never present itself as a person.
	subjectUUIDRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// subjectVarRE finds {variable} references.
	subjectVarRE = regexp.MustCompile(`\{[^{}]*\}`)
)

// ValidateSubjectTemplate checks a workload SubjectTemplate. The template is
// static text plus the variables {client_id} and {realm}; nothing else is
// interpolated and there is no expression language. The empty template is
// valid (it means the default).
func ValidateSubjectTemplate(t string) error {
	if t == "" {
		return nil
	}
	if len(t) > MaxWorkloadSubjectLen {
		return errors.New("subject template is too long")
	}
	static := subjectVarRE.ReplaceAllStringFunc(t, func(v string) string {
		if v == "{client_id}" || v == "{realm}" {
			return ""
		}
		return "\x00" // marks an unknown variable
	})
	if strings.Contains(static, "\x00") {
		return errors.New("subject template: only {client_id} and {realm} are allowed")
	}
	if !subjectStaticRE.MatchString(static) {
		return errors.New("subject template: static text may use only letters, digits and : . _ / @ -")
	}
	// Render with worst-case values to check the result is acceptable.
	if _, err := RenderWorkloadSubject(t, "client", "realm"); err != nil {
		return err
	}
	return nil
}

// RenderWorkloadSubject expands a (validated) template. The values are
// checked again, so a hostile client id or realm name cannot widen the result.
func RenderWorkloadSubject(t, clientID, realm string) (string, error) {
	if t == "" {
		t = DefaultWorkloadSubjectTemplate
	}
	if !subjectStaticRE.MatchString(clientID) || !subjectStaticRE.MatchString(realm) {
		return "", errors.New("subject: client id or realm has unsafe characters")
	}
	out := strings.NewReplacer("{client_id}", clientID, "{realm}", realm).Replace(t)
	if out == "" || len(out) > MaxWorkloadSubjectLen || !subjectStaticRE.MatchString(out) || subjectUUIDRE.MatchString(out) {
		return "", errors.New("subject template renders an unacceptable subject")
	}
	return out, nil
}

// ScopeRE is the shape of one scope allowed on workload and agent identities.
// It deliberately excludes space, so a scope can never smuggle a second one.
var ScopeRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._/-]{0,63}$`)

// WorkloadIdentity binds a trusted external token (issuer, audience, subject,
// all exact) to a Haven client. Exactly one of JWKSURI and JWKS is set.
type WorkloadIdentity struct {
	ID            string
	Realm         string
	Name          string // unique per realm
	ClientID      string // the registered workload client (public, no flows); unique per realm
	Issuer        string // exact iss of the external token
	JWKSURI       string // https URL of the issuer's keys (fetched through safehttp)
	JWKS          string // inline JWKS JSON (alternative to JWKSURI; for private cluster issuers)
	Audience      string // the external token's aud must contain exactly this
	Subject       string // the external token's sub must equal exactly this
	AllowedScopes []string
	TTLSeconds    int // lifetime of the issued Haven token
	// Cloud federation options (docs/cloud-federation.md). All default to the
	// previous behaviour: no audience can be requested, azp is present and the
	// subject is "workload-<clientId>".
	Audiences       []string // allow-list for the audience/resource request parameter; empty = none may be requested
	OmitAzp         bool     // leave azp out of issued tokens (AWS IAM OIDC reads azp as the audience)
	SubjectTemplate string   // sub of issued tokens; "" = DefaultWorkloadSubjectTemplate
	Enabled         bool
	CreatedBy       string
	CreatedAt       time.Time
}

// WorkloadStore is the optional store extension for workload identities;
// reach it with StoreAs[WorkloadStore]. Absent = feature off.
type WorkloadStore interface {
	// CreateWorkloadIdentity inserts w (ID/CreatedAt filled when empty).
	// ErrConflict when the name or the client is already bound in the realm;
	// ErrNotFound when the realm does not exist.
	CreateWorkloadIdentity(ctx context.Context, w WorkloadIdentity) (WorkloadIdentity, error)
	GetWorkloadIdentity(ctx context.Context, realm, id string) (WorkloadIdentity, error)
	GetWorkloadIdentityByClient(ctx context.Context, realm, clientID string) (WorkloadIdentity, error)
	ListWorkloadIdentities(ctx context.Context, realm string) ([]WorkloadIdentity, error)
	SetWorkloadEnabled(ctx context.Context, realm, id string, enabled bool) (WorkloadIdentity, error)
	DeleteWorkloadIdentity(ctx context.Context, realm, id string) error
}

// TokenSubject is the sub claim of a token issued for w.
func (w WorkloadIdentity) TokenSubject() (string, error) {
	return RenderWorkloadSubject(w.SubjectTemplate, w.ClientID, w.Realm)
}
