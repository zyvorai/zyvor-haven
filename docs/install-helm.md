# Install with Helm

Installing the Haven chart, from the OCI registry or from a clone.

[Back to the README](https://github.com/zyvorai/zyvor-haven#readme) · [Documentation map](documentation-map.md)

---

## Helm install

**Releases:** the current release is 0.2.1 (see the [Releases page](https://github.com/zyvorai/zyvor-haven/releases) and the [changelog](https://github.com/zyvorai/zyvor-haven/blob/main/CHANGELOG.md)); 0.2.0 was the first release of the current code. There is no `0.1.0` artifact on GHCR, and the `0.1.1` to `0.1.4` charts and images predate the removal of the Keycloak engine, so do not use them with these docs.

With the CloudNativePG and cert-manager operators installed:

```bash
helm install haven oci://ghcr.io/zyvorai/charts/haven --version 0.2.1 \
  --namespace haven-system --create-namespace \
  --set controller.enabled=true \
  --set console.enabled=true
```

From a clone:

```bash
make images                # haven-console, haven-controller and haven-idp, tagged with HAVEN_VERSION; needs Docker
# make the three images available to your cluster (import or push them), then:
helm install haven ./charts/haven --namespace haven-system --create-namespace \
  --set controller.enabled=true \
  --set console.enabled=true
```

Controller and console default to `enabled: false`; the chart installs RBAC by default.

### The console admin gate is closed by default

Single sign-on to the console is refused until you say who may sign in. Set a group or a realm role of the console's realm:

```bash
  --set console.sso.adminGroups=haven-admins      # or console.sso.adminRoles=...
```

`console.sso.allowAnyUser=true` lets every realm user in and is for local development only and is **ignored** unless the identity server URL is a loopback host, which an in-cluster install never is (the console logs an `ERROR` and SSO sign-in stays refused). See [console.md](console.md#who-may-sign-in).

### The console needs the admin client secret

The console reads Secret `platform-idp` (key `admin-client-secret`) from the release namespace, but the controller writes it to the plane's namespace. Until it is copied, the console pod does not start. After applying a plane named `platform` in namespace `identity` ([deploy-native.md](deploy-native.md)):

```bash
kubectl -n identity get secret platform-idp -o jsonpath='{.data.admin-client-secret}' | base64 -d |
  kubectl -n haven-system create secret generic platform-idp --from-file=admin-client-secret=/dev/stdin
```

Repeat the copy if that secret changes. For another plane or namespace, adjust the names and set `identity.url` and `identity.adminClientSecretRef` to match.
