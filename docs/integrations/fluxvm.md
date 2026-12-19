# FluxVM Studio

**Not run.** Registration values only; the Rust build was not run for this work.

FluxVM validates bearer JWTs (service callers), it does not run a browser login.

## Register

```bash
haven-idp client create --product fluxvm --base-url https://fluxvm.example.com \
  --url https://haven.example.com --admin-realm platform --realm platform --secret-file ./fluxvm.secret
```

Client `fluxvm`, confidential service account (client credentials), no redirect URIs. Callers fetch a token with the client-credentials grant and send `Authorization: Bearer`.

## FluxVM settings (`config.toml`)

```toml
[auth]
oidc_issuer   = "https://haven.example.com/realms/platform"
oidc_audience = "fluxvm"   # Haven puts the client id in aud
```

## Kubernetes

```yaml
apiVersion: identity.haven.dev/v1alpha1
kind: OIDCClient
metadata: {name: fluxvm, namespace: fluxvm}
spec:
  planeRef: {name: platform, namespace: identity}
  displayName: FluxVM
  serviceAccount: true
  secretRef: {name: fluxvm-oidc}
```

## Known gap

FluxVM's `jsonwebtoken` supports ES256, so signature checks should pass. FluxVM takes the role from `fluxvm_role` or `role` claims. Haven can emit one with a per-client claim mapping (see [claim-mapping.md](../claim-mapping.md)), but only in the ID token and userinfo, so FluxVM sees it only if the bearer it validates is the ID token; otherwise every Haven caller stays read-only. Keep static `[[auth.tokens]]` for administrators.
