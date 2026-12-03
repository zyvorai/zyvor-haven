#!/usr/bin/env bash
# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#
# Fails when versions, licence labels or project URLs drift apart.
# Sources of truth: HAVEN_VERSION in versions.env, the SPDX id in LICENSE.
#
#   hack/check-versions.sh                    # consistency of the tree
#   hack/check-versions.sh --tag v1.2.3       # also: the tag matches and CHANGELOG.md dates the release
#   hack/check-versions.sh --chart FILE.tgz   # also: a packaged chart carries the same version and licence
set -euo pipefail

ROOT="${HAVEN_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT"

TAG=""
CHART_TGZ=""
while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="${2:?--tag needs a value}"; shift 2 ;;
    --chart) CHART_TGZ="${2:?--chart needs a file}"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

FAILED=0
fail() { echo "DRIFT: $*" >&2; FAILED=1; }

# expect WHAT ACTUAL WANTED
expect() { [ "$2" = "$3" ] || fail "$1 is '$2', want '$3'"; }

VERSION="$(sed -n 's/^HAVEN_VERSION=//p' versions.env)"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "versions.env: HAVEN_VERSION '$VERSION' is not a semantic version" >&2; exit 1; }
LICENCE="$(sed -n 's/^SPDX-License-Identifier: *\([A-Za-z0-9.+-]*\).*/\1/p' LICENSE | head -1)"
[ -n "$LICENCE" ] || { echo "LICENSE: no SPDX-License-Identifier line" >&2; exit 1; }
SOURCE_URL="https://github.com/zyvorai/zyvor-haven"

# --- versions ---------------------------------------------------------------
chart_field() { sed -n "s/^$1: *\"\{0,1\}\([^\"]*\)\"\{0,1\} *$/\1/p" "$2"; }
expect "charts/haven/Chart.yaml version" "$(chart_field version charts/haven/Chart.yaml)" "$VERSION"
expect "charts/haven/Chart.yaml appVersion" "$(chart_field appVersion charts/haven/Chart.yaml)" "$VERSION"

# Image tags in the chart values stay empty so that they follow appVersion.
if grep -nE '^ *tag: *[^"# ]|^ *tag: *"[^"]+"' charts/haven/values.yaml >&2; then
  fail "charts/haven/values.yaml pins an image tag; leave it \"\" so it follows appVersion"
fi

for f in deploy/overlays/dev/idp.yaml deploy/overlays/prod/idp.yaml; do
  grep -qE "^ *image: ghcr\.io/zyvorai/haven-idp:${VERSION//./\\.}( |$)" "$f" || fail "$f does not use ghcr.io/zyvorai/haven-idp:$VERSION"
done

expect "ui/web/package.json version" "$(sed -n 's/^  "version": "\(.*\)",$/\1/p' ui/web/package.json)" "$VERSION"
expect "ui/web/package-lock.json version" "$(sed -n 's/^  "version": "\(.*\)",$/\1/p' ui/web/package-lock.json | head -1)" "$VERSION"
grep -qF "badge/version-${VERSION//-/--}-" README.md || fail "README.md version badge is not $VERSION"
grep -qF "{value: \"$VERSION\"" docs/README.md || fail "docs/README.md version figure is not $VERSION"
for f in docs/social/*.html; do
  while read -r v; do expect "$f version" "$v" "v$VERSION"; done < <(grep -oE '\bv[0-9]+\.[0-9]+\.[0-9]+\b' "$f" || true)
done

# Any numbered reference to a Haven image or chart. CHANGELOG.md is history.
tracked() { git ls-files -z -- . ':!CHANGELOG.md' ':!hack/check-versions-test.sh' ':!*_test.go' ':!**/testdata/**'; }
while IFS=: read -r file line ref; do
  [ -n "$ref" ] || continue
  expect "$file:$line image tag" "${ref##*:}" "$VERSION"
done < <(tracked | xargs -0 grep -nIoE 'ghcr\.io/zyvorai/haven-(idp|console|controller):v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?' /dev/null || true)
while IFS=: read -r file line ref; do
  [ -n "$ref" ] || continue
  expect "$file:$line chart version" "${ref##* }" "$VERSION"
done < <(tracked | xargs -0 grep -nIoE 'charts/haven --version [0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?' /dev/null || true)

# --- licence ----------------------------------------------------------------
expect "charts/haven/Chart.yaml artifacthub.io/license" "$(sed -n 's/^ *artifacthub\.io\/license: *//p' charts/haven/Chart.yaml)" "$LICENCE"
cmp -s LICENSE "LICENSES/$LICENCE.txt" || fail "LICENSES/$LICENCE.txt differs from LICENSE"
for f in Dockerfile.console Dockerfile.controller Dockerfile.idp .github/workflows/release.yml; do
  grep -q 'org\.opencontainers\.image\.licenses' "$f" || fail "$f sets no org.opencontainers.image.licenses label"
done
while IFS=: read -r file line ref; do
  [ -n "$ref" ] || continue
  value="${ref#*=}"; value="${value//\"/}"
  expect "$file:$line image licence label" "$value" "$LICENCE"
done < <(grep -noE 'org\.opencontainers\.image\.licenses="?[^" ]+"?' Dockerfile.* .github/workflows/*.yml /dev/null || true)

# --- URLs and chart contents ------------------------------------------------
# The Go module path stays github.com/zyvorai/haven; only web links are checked.
if tracked | xargs -0 grep -nIE 'zyvorai\.github\.io/haven|https://github\.com/zyvorai/haven([^A-Za-z0-9_-]|$)' /dev/null |
  grep -vE '^(hack/check-versions\.sh|[^:]+\.go|go\.mod):' >&2; then
  fail "old project URL (use $SOURCE_URL and https://zyvorai.github.io/zyvor-haven/)"
fi
cmp -s config/crd/haven.identity_identityplanes.yaml charts/haven/crds/haven.identity_crds.yaml ||
  fail "charts/haven/crds differs from config/crd"

# --- release only -----------------------------------------------------------
if [ -n "$TAG" ]; then
  expect "tag" "$TAG" "v$VERSION"
  grep -qE "^## \[${VERSION//./\\.}\] (—|-) [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md ||
    fail "CHANGELOG.md has no dated '## [$VERSION] — YYYY-MM-DD' heading"
fi

if [ -n "$CHART_TGZ" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  tar -xzf "$CHART_TGZ" -C "$tmp"
  # helm rewrites Chart.yaml when packaging, so quoting differs from the source.
  expect "packaged chart version" "$(chart_field version "$tmp/haven/Chart.yaml")" "$VERSION"
  expect "packaged chart appVersion" "$(chart_field appVersion "$tmp/haven/Chart.yaml")" "$VERSION"
  expect "packaged chart licence" "$(sed -n 's/^ *artifacthub\.io\/license: *//p' "$tmp/haven/Chart.yaml")" "$LICENCE"
fi

[ "$FAILED" -eq 0 ] || exit 1
echo "consistent: version $VERSION, licence $LICENCE"
