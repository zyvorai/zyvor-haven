// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// DeletionPolicy decides what happens to the IdP client when the OIDCClient
// is deleted.
type DeletionPolicy string

const (
	DeletionDelete DeletionPolicy = "Delete"
	DeletionRetain DeletionPolicy = "Retain"
)

// PlaneRef points at the IdentityPlane that hosts the client.
type PlaneRef struct {
	Name string `json:"name"`
	// Namespace defaults to the OIDCClient's namespace. A different namespace
	// is honoured only when the plane lists the client's namespace in the
	// annotation haven.zyvor.dev/allow-oidcclients-from.
	Namespace string `json:"namespace,omitempty"`
}

// OIDCClientFlows selects the grants the client may use.
type OIDCClientFlows struct {
	// AuthorizationCode defaults to true unless the client is a pure service
	// account (serviceAccount true and no redirectUris).
	AuthorizationCode *bool `json:"authorizationCode,omitempty"`
	// ClientCredentials enables the service account; it is the same switch as
	// spec.serviceAccount.
	ClientCredentials *bool `json:"clientCredentials,omitempty"`
}

// OIDCClientSecretKeys names the keys written to the Secret.
type OIDCClientSecretKeys struct {
	ClientID     string `json:"clientId,omitempty"`
	ClientSecret string `json:"clientSecret,omitempty"`
	Issuer       string `json:"issuer,omitempty"`
}

// OIDCClientSecretRef is where the generated client secret is written.
type OIDCClientSecretRef struct {
	// Name defaults to <metadata.name>-oidc.
	Name string               `json:"name,omitempty"`
	Keys OIDCClientSecretKeys `json:"keys,omitempty"`
}

// OIDCClaimMapping is one claim mapping rule. Per claim, the matching rule with
// the highest priority wins; ties go to the rule listed first.
type OIDCClaimMapping struct {
	// Claim is the claim name (lower-case letters, digits, underscore; not a reserved claim such as sub or groups).
	Claim string `json:"claim"`
	// From is group or role.
	From string `json:"from"`
	// Match is a group path without the leading slash, or a role name. No wildcards.
	Match string `json:"match"`
	// Prefix matches names that start with Match instead of equal to it.
	Prefix bool `json:"prefix,omitempty"`
	// Value is the claim value (a string).
	Value string `json:"value"`
	// Priority is 0 to 10000; higher wins.
	Priority int `json:"priority,omitempty"`
}

type OIDCClientSpec struct {
	PlaneRef PlaneRef `json:"planeRef"`
	// Realm defaults to the plane's first realm.
	Realm string `json:"realm,omitempty"`
	// ClientID defaults to metadata.name.
	ClientID     string   `json:"clientId,omitempty"`
	DisplayName  string   `json:"displayName,omitempty"`
	Public       bool     `json:"public,omitempty"`
	RedirectURIs []string `json:"redirectUris,omitempty"`
	WebOrigins   []string `json:"webOrigins,omitempty"`
	// PKCE defaults to true. Only S256 exists; false is rejected for public
	// clients.
	PKCE           *bool            `json:"pkce,omitempty"`
	ServiceAccount bool             `json:"serviceAccount,omitempty"`
	Flows          *OIDCClientFlows `json:"flows,omitempty"`
	// BackchannelLogoutURL receives an OIDC Back-Channel Logout 1.0 logout_token
	// when a session this client took part in ends. https only (http on
	// loopback). Empty clears it.
	BackchannelLogoutURL string `json:"backchannelLogoutUrl,omitempty"`
	// Logo is the application logo of the hosted sign-in, consent, device and
	// sign-out pages, as a data URI of an uploaded image ("data:image/png;base64,...";
	// PNG, JPEG, WebP or SVG, at most 64 KB). Haven stores it and serves it from
	// its own origin; it is never a URL the browser loads. Empty leaves the logo
	// of the client as it is.
	Logo string `json:"logo,omitempty"`
	// ClaimMappings derive custom string claims in the ID token and userinfo from
	// the user's groups and roles, for example fluxvm_role=admin for group
	// fluxvm-admins. At most 20 rules; see docs/claim-mapping.md.
	ClaimMappings []OIDCClaimMapping `json:"claimMappings,omitempty"`
	// ClaimDefaults is the value of a claim when no rule for it matches.
	ClaimDefaults map[string]string `json:"claimDefaults,omitempty"`
	// SecretRef is used for confidential clients only.
	SecretRef *OIDCClientSecretRef `json:"secretRef,omitempty"`
	// DeletionPolicy defaults to Delete.
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

type OIDCClientStatus struct {
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
	ClientUUID         string             `json:"clientUuid,omitempty"`
	ObservedGeneration int64              `json:"observedGeneration,omitempty"`
	Issuer             string             `json:"issuer,omitempty"`
	SecretName         string             `json:"secretName,omitempty"`
	LastSyncTime       *metav1.Time       `json:"lastSyncTime,omitempty"`
	// Plane, Realm and ClientID record what was created so a later edit of
	// those immutable fields is reported instead of orphaning the client.
	Plane    string `json:"plane,omitempty"`
	Realm    string `json:"realm,omitempty"`
	ClientID string `json:"clientId,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=oidc

type OIDCClient struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              OIDCClientSpec   `json:"spec,omitempty"`
	Status            OIDCClientStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

type OIDCClientList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OIDCClient `json:"items"`
}
