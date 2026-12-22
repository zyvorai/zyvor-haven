// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package idp

import (
	"encoding/json"
	"time"
)

// Session is an SSO session as shown by the Admin API. It never carries the
// cookie secret or its hash.
type Session struct {
	ID         string    `json:"id"`
	UserID     string    `json:"userId"`
	Username   string    `json:"username"` // empty when the user no longer exists
	IPAddress  string    `json:"ipAddress,omitempty"`
	UserAgent  string    `json:"userAgent,omitempty"`
	Start      time.Time `json:"start"`
	LastAccess time.Time `json:"lastAccess"`
	Expires    time.Time `json:"expires"` // earlier of the idle and absolute expiry
	Clients    []string  `json:"clients"`
}

type Realm struct {
	ID                  string `json:"id,omitempty"`
	Realm               string `json:"realm"`
	DisplayName         string `json:"displayName,omitempty"`
	Enabled             bool   `json:"enabled"`
	RegistrationAllowed bool   `json:"registrationAllowed,omitempty"`
	VerifyEmail         bool   `json:"verifyEmail,omitempty"`
	BruteForceProtected bool   `json:"bruteForceProtected,omitempty"`

	// RealmHardening carries optional settings read by Haven Guard. A nil
	// pointer means the source did not report the value, which is never
	// treated as a finding.
	*RealmHardening
}

// RealmHardening holds the realm settings Haven Guard evaluates beyond the
// core fields. Fields are pointers so "absent" and "false" stay distinct.
type RealmHardening struct {
	SSLRequired           *string `json:"sslRequired,omitempty"`
	PasswordPolicy        *string `json:"passwordPolicy,omitempty"`
	AccessTokenLifespan   *int    `json:"accessTokenLifespan,omitempty"`
	SSOSessionIdleTimeout *int    `json:"ssoSessionIdleTimeout,omitempty"`
	// SSOSessionMaxLifespan and OfflineSessionIdleTimeout are read by Guard
	// rules HAVEN022/HAVEN023 (seconds). nil = the source did not report them.
	SSOSessionMaxLifespan     *int  `json:"ssoSessionMaxLifespan,omitempty"`
	OfflineSessionIdleTimeout *int  `json:"offlineSessionIdleTimeout,omitempty"`
	EventsEnabled             *bool `json:"eventsEnabled,omitempty"`
	AdminEventsEnabled        *bool `json:"adminEventsEnabled,omitempty"`
	RevokeRefreshToken        *bool `json:"revokeRefreshToken,omitempty"`
	// Read by Guard rules HAVEN024-027. nil = the source did not report them.
	EventsExpiration                 *int  `json:"eventsExpiration,omitempty"`
	RefreshTokenMaxReuse             *int  `json:"refreshTokenMaxReuse,omitempty"`
	FailureFactor                    *int  `json:"failureFactor,omitempty"`
	OfflineSessionMaxLifespanEnabled *bool `json:"offlineSessionMaxLifespanEnabled,omitempty"`
}

type Client struct {
	ID                        string            `json:"id,omitempty"`
	ClientID                  string            `json:"clientId"`
	Name                      string            `json:"name,omitempty"`
	Description               string            `json:"description,omitempty"`
	Enabled                   bool              `json:"enabled"`
	PublicClient              bool              `json:"publicClient"`
	BearerOnly                bool              `json:"bearerOnly,omitempty"`
	Protocol                  string            `json:"protocol,omitempty"`
	RedirectURIs              []string          `json:"redirectUris,omitempty"`
	WebOrigins                []string          `json:"webOrigins,omitempty"`
	StandardFlowEnabled       bool              `json:"standardFlowEnabled"`
	ImplicitFlowEnabled       bool              `json:"implicitFlowEnabled,omitempty"`
	DirectAccessGrantsEnabled bool              `json:"directAccessGrantsEnabled"`
	ServiceAccountsEnabled    bool              `json:"serviceAccountsEnabled,omitempty"`
	Attributes                map[string]string `json:"attributes,omitempty"`
	// FullScopeAllowed and DefaultClientScopes are read by Guard rules HAVEN028/029.
	FullScopeAllowed    *bool    `json:"fullScopeAllowed,omitempty"`
	DefaultClientScopes []string `json:"defaultClientScopes,omitempty"`
	Secret              string   `json:"secret,omitempty"`
	// BackchannelLogoutURL receives OIDC Back-Channel Logout tokens. Empty/omitted = not notified.
	BackchannelLogoutURL string `json:"backchannelLogoutUrl,omitempty"`
	// DeviceFlowEnabled lets the client use the OAuth 2.0 Device Authorization Grant (RFC 8628).
	DeviceFlowEnabled bool `json:"deviceFlowEnabled,omitempty"`
	// ClaimMappings and ClaimDefaults derive custom string claims in the ID token
	// and userinfo from the user's groups and roles (docs/claim-mapping.md).
	ClaimMappings []ClaimMapping    `json:"claimMappings,omitempty"`
	ClaimDefaults map[string]string `json:"claimDefaults,omitempty"`
	// Logo is the application logo shown on the hosted sign-in, consent, device and
	// sign-out pages, written as a data URI of an image Haven stores and serves
	// itself ("data:image/png;base64,..."; PNG, JPEG, WebP or SVG, at most 64 KB).
	// On update, omitted keeps the current logo, "" removes it. It is never
	// returned: read LogoURI instead. It is never a URL the browser loads.
	Logo *string `json:"logo,omitempty"`
	// LogoURI is the read-only same-origin path of the stored logo
	// ("/realms/{realm}/clients/{clientId}/logo?v=HASH"); empty without a logo.
	// Ignored on write.
	LogoURI string `json:"logoUri,omitempty"`
}

// ClaimMapping is one claim mapping rule; see core.ClaimMapping.
type ClaimMapping struct {
	Claim    string `json:"claim"`
	From     string `json:"from"`
	Match    string `json:"match"`
	Prefix   bool   `json:"prefix,omitempty"`
	Value    string `json:"value"`
	Priority int    `json:"priority,omitempty"`
}

type ClientSecret struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type User struct {
	ID              string   `json:"id,omitempty"`
	Username        string   `json:"username"`
	Email           string   `json:"email,omitempty"`
	FirstName       string   `json:"firstName,omitempty"`
	LastName        string   `json:"lastName,omitempty"`
	Enabled         bool     `json:"enabled"`
	EmailVerified   bool     `json:"emailVerified"`
	RequiredActions []string `json:"requiredActions,omitempty"`
}

type Role struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type RoleMappings struct {
	RealmMappings []Role `json:"realmMappings,omitempty"`
}

type Group struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

type IdentityProvider struct {
	Alias                     string            `json:"alias"`
	DisplayName               string            `json:"displayName,omitempty"`
	ProviderID                string            `json:"providerId"`
	Enabled                   bool              `json:"enabled"`
	TrustEmail                bool              `json:"trustEmail,omitempty"`
	StoreToken                bool              `json:"storeToken,omitempty"`
	FirstBrokerLoginFlowAlias string            `json:"firstBrokerLoginFlowAlias,omitempty"`
	Config                    map[string]string `json:"config,omitempty"`
}

type ClientScope struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

type AdminEvent struct {
	Time           int64  `json:"time"`
	RealmID        string `json:"realmId,omitempty"`
	OperationType  string `json:"operationType,omitempty"`
	ResourceType   string `json:"resourceType,omitempty"`
	ResourcePath   string `json:"resourcePath,omitempty"`
	Representation string `json:"representation,omitempty"`
	Error          string `json:"error,omitempty"`
}

// LoginEvent is one sign-in outcome from the identity server's audit trail:
// type LOGIN (success) or LOGIN_ERROR (failure). Detail is the audited reason
// (invalid_credentials, account_locked, user_temporarily_disabled,
// rate_limited, ...), never a credential. User is the username when the account
// still exists, empty for an unknown account.
type LoginEvent struct {
	Time     int64  `json:"time"`
	Type     string `json:"type"`
	User     string `json:"user,omitempty"`
	ClientID string `json:"clientId,omitempty"`
	IP       string `json:"ip,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

type Key struct {
	ProviderID       string `json:"providerId,omitempty"`
	ProviderPriority int    `json:"providerPriority,omitempty"`
	Status           string `json:"status,omitempty"`
	Type             string `json:"type,omitempty"`
	Kid              string `json:"kid,omitempty"`
}

type ServerInfo struct {
	SystemInfo struct {
		Version string `json:"version"`
		Uptime  string `json:"uptime,omitempty"`
	} `json:"systemInfo,omitempty"`
	MemoryInfo struct {
		Total int64 `json:"total,omitempty"`
		Free  int64 `json:"free,omitempty"`
	} `json:"memoryInfo,omitempty"`
}

type Status struct {
	Connected         bool   `json:"connected"`
	Version           string `json:"version,omitempty"`
	RealmCount        int    `json:"realmCount"`
	IdentityServerURL string `json:"identityServerUrl"`
}

type PasswordReset struct {
	Type      string `json:"type"`
	Value     string `json:"value"`
	Temporary bool   `json:"temporary"`
}

type APIError struct {
	Error          string          `json:"error"`
	IdentityServer json.RawMessage `json:"identityServer,omitempty"`
	Status         int             `json:"status,omitempty"`
}

// ImportUser is a user carried over from another identity system. PasswordHash
// is an already-hashed credential in one of the encodings accepted by
// password.ValidateEncoded (a plaintext password is never accepted here).
type ImportUser struct {
	Username        string   `json:"username"`
	Email           string   `json:"email,omitempty"`
	FirstName       string   `json:"firstName,omitempty"`
	LastName        string   `json:"lastName,omitempty"`
	Enabled         bool     `json:"enabled"`
	EmailVerified   bool     `json:"emailVerified"`
	RequiredActions []string `json:"requiredActions,omitempty"`
	PasswordHash    string   `json:"passwordHash,omitempty"`
	Roles           []string `json:"roles,omitempty"`  // realm role names
	Groups          []string `json:"groups,omitempty"` // group paths, e.g. "/staff"
}

// ImportError is one user that could not be imported.
type ImportError struct {
	Username string `json:"username"`
	Reason   string `json:"reason"` // never contains hashes or passwords
}

// ImportResult summarizes an import. Existing users are skipped, not changed.
type ImportResult struct {
	Created int           `json:"created"`
	Skipped int           `json:"skipped"` // already existed
	Errors  []ImportError `json:"errors,omitempty"`
}
