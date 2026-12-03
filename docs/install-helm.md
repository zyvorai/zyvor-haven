# Install with Helm

Installing the Haven chart from the OCI registry.

[Back to the README](https://github.com/zyvorai/haven#readme) · [Documentation map](documentation-map.md)

---

## Helm install

No published chart or image matches `main` today: there is no `0.1.0` artifact on GHCR, and the `0.1.1` to `0.1.4`
charts there were published before the Keycloak engine was removed. Install the chart from a clone instead:

```bash
make images        # haven-console, haven-controller and haven-idp as :0.1.0; needs Docker
# make the three images available to your cluster (import or push them), then:
helm install haven ./charts/haven --namespace haven-system --create-namespace \
  --set controller.enabled=true \
  --set console.enabled=true
```

Controller and console default to `enabled: false`; the chart installs RBAC by default.
