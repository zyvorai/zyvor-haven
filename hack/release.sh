#!/usr/bin/env bash
# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#
# The logic of .github/workflows/release.yml, so that it can be run and tested outside Actions.
# Nothing here pushes, tags or publishes.
#
#   EVENT=push REF_NAME=v1.2.3 hack/release.sh meta
#   OWNER=zyvorai hack/release.sh package OUTDIR
#   OWNER=zyvorai VERSION=1.2.3 hack/release.sh unpublished | public
#   OWNER=zyvorai VERSION=1.2.3 hack/release.sh notes
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

die() { echo "error: $*" >&2; exit 1; }
owner() { local o="${OWNER:?OWNER is required}"; printf '%s' "$o" | tr '[:upper:]' '[:lower:]'; }
PACKAGES="haven-console haven-controller haven-idp charts/haven"

# manifest_status PACKAGE REFERENCE: HTTP status of an anonymous pull from ghcr.io.
manifest_status() {
  local repo body code token
  repo="$(owner)/$1"
  body="$(curl -sS -w '\n%{http_code}' "https://ghcr.io/token?scope=repository:${repo}:pull")" || { echo 000; return; }
  code="${body##*$'\n'}"
  # No anonymous token (401/403): the package does not exist or is private.
  [ "$code" = 200 ] || { echo "$code"; return; }
  token="$(sed -n 's/.*"token":"\([^"]*\)".*/\1/p' <<<"$body")"
  curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json' \
    "https://ghcr.io/v2/${repo}/manifests/$2" || true
}

case "${1:-}" in
  meta)
    case "${EVENT:?EVENT is required}" in
      push) tag="${REF_NAME:?REF_NAME is required}"; publish=true ;;
      workflow_dispatch)
        tag="${INPUT_TAG:-}"
        if [ "${INPUT_DRY_RUN:-true}" = false ]; then
          publish=true
          [ -n "$tag" ] || die "publishing needs the tag input"
        else
          publish=false
          [ -n "$tag" ] || tag="v$(sed -n 's/^HAVEN_VERSION=//p' versions.env)"
        fi
        ;;
      *) die "unsupported event: $EVENT" ;;
    esac
    [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "not a release tag (vX.Y.Z or vX.Y.Z-pre): $tag"
    version="${tag#v}"
    case "$version" in *-*) latest=false ;; *) latest=true ;; esac
    printf 'tag=%s\nversion=%s\npublish=%s\nlatest=%s\n' "$tag" "$version" "$publish" "$latest" |
      tee -a "${GITHUB_OUTPUT:-/dev/null}"
    ;;

  package)
    out="${2:?usage: release.sh package OUTDIR}"
    mkdir -p "$out"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cp -R charts/haven "$tmp/haven"
    # A fork publishes under its own namespace.
    sed "s|repository: ghcr\.io/zyvorai/|repository: ghcr.io/$(owner)/|" charts/haven/values.yaml >"$tmp/haven/values.yaml"
    helm lint --strict "$tmp/haven"
    helm lint --strict "$tmp/haven" --set controller.enabled=true --set console.enabled=true \
      --set idp.enabled=true --set idp.baseUrl=https://auth.example.com
    helm package "$tmp/haven" --destination "$out"
    version="$(sed -n 's/^HAVEN_VERSION=//p' versions.env)"
    bash hack/check-versions.sh --chart "$out/haven-$version.tgz"
    rendered="$(helm template haven "$out/haven-$version.tgz" --set controller.enabled=true --set console.enabled=true \
      --set idp.enabled=true --set idp.baseUrl=https://auth.example.com)"
    for img in controller console idp; do
      grep -qF "ghcr.io/$(owner)/haven-$img:$version" <<<"$rendered" || die "packaged chart does not run haven-$img:$version"
    done
    ;;

  unpublished)
    # Refuse to overwrite a released version. The chart is pushed last, so its presence marks one.
    status="$(manifest_status charts/haven "${VERSION:?VERSION is required}")"
    case "$status" in
      403 | 401 | 404) echo "chart $VERSION is not published yet" ;;
      200) die "chart $VERSION is already published; choose a new version" ;;
      *) die "cannot tell whether chart $VERSION is published (HTTP $status)" ;;
    esac
    ;;

  public)
    bad=0
    for pkg in $PACKAGES; do
      status="$(manifest_status "$pkg" "${VERSION:?VERSION is required}")"
      echo "ghcr.io/$(owner)/$pkg:$VERSION anonymous pull: HTTP $status"
      [ "$status" = 200 ] || bad=1
    done
    [ "$bad" = 0 ] || die "not publicly pullable. Set the package to public (GitHub → Packages → Package settings), then re-run the failed jobs."
    ;;

  notes)
    o="$(owner)"
    v="${VERSION:?VERSION is required}"
    cat <<NOTES
## Images (multi-arch: linux/amd64, linux/arm64)

\`\`\`text
ghcr.io/$o/haven-console:$v
ghcr.io/$o/haven-controller:$v
ghcr.io/$o/haven-idp:$v
\`\`\`

## Helm

\`\`\`bash
helm install haven oci://ghcr.io/$o/charts/haven --version $v \\
  --namespace haven-system --create-namespace \\
  --set controller.enabled=true \\
  --set console.enabled=true
\`\`\`

Install CloudNativePG and cert-manager first. The console starts only after the plane's admin client secret is copied into the release namespace ([install guide](https://github.com/${GITHUB_REPOSITORY:-$o/zyvor-haven}/blob/v$v/docs/install-helm.md)). See [CHANGELOG.md](https://github.com/${GITHUB_REPOSITORY:-$o/zyvor-haven}/blob/v$v/CHANGELOG.md).
Haven is licensed under the [Zyvor Production Licence v2.0](https://github.com/${GITHUB_REPOSITORY:-$o/zyvor-haven}/blob/v$v/LICENSE).
NOTES
    ;;

  *) die "usage: release.sh meta|package|unpublished|public|notes" ;;
esac
