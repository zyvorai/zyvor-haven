#!/usr/bin/env bash
# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#
# Proves hack/check-versions.sh and hack/release.sh reject what they should.
# Each case edits a throwaway copy of the tracked files.
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
VERSION="$(sed -n 's/^HAVEN_VERSION=//p' "$SRC/versions.env")"
PASS=0

fresh() {
  rm -rf "$WORK/t"
  mkdir -p "$WORK/t"
  (cd "$SRC" && git ls-files -z | xargs -0 tar -cf -) | tar -xf - -C "$WORK/t"
  git -C "$WORK/t" init -q
  git -C "$WORK/t" add -A
}
check() { HAVEN_ROOT="$WORK/t" bash "$WORK/t/hack/check-versions.sh" "$@" >"$WORK/out" 2>&1; }
edit() { # edit FILE SED-EXPRESSION
  sed "$2" "$WORK/t/$1" >"$WORK/edit"
  if cmp -s "$WORK/edit" "$WORK/t/$1"; then echo "FAIL: edit of $1 changed nothing: $2"; exit 1; fi
  cat "$WORK/edit" >"$WORK/t/$1"
}
ok() { PASS=$((PASS + 1)); echo "ok: $1"; }
must_pass() { local n="$1"; shift; if check "$@"; then ok "$n"; else cat "$WORK/out"; echo "FAIL: $n"; exit 1; fi; }
must_fail() { local n="$1"; shift; if check "$@"; then echo "FAIL (accepted): $n"; exit 1; else ok "$n"; fi; }
mutate() { fresh; edit "$2" "$3"; must_fail "$1"; }

fresh
must_pass "the tree as committed"
mutate "chart version" charts/haven/Chart.yaml 's/^version: .*/version: 9.9.9/'
mutate "chart appVersion" charts/haven/Chart.yaml 's/^appVersion: .*/appVersion: "9.9.9"/'
mutate "pinned values tag" charts/haven/values.yaml 's/tag: ""$/tag: "9.9.9"/'
mutate "dev overlay image" deploy/overlays/dev/idp.yaml "s/haven-idp:$VERSION/haven-idp:9.9.9/"
mutate "image tag in docs" docs/architecture.md "s/haven-idp:$VERSION/haven-idp:9.9.9/"
mutate "UI version" ui/web/package.json 's/^  "version": ".*",/  "version": "9.9.9",/'
mutate "README badge" README.md 's/badge\/version-[0-9.]*-/badge\/version-9.9.9-/'
mutate "chart licence" charts/haven/Chart.yaml 's/\(artifacthub.io\/license: \).*/\1Apache-2.0/'
mutate "workflow licence label" .github/workflows/release.yml 's/\(image\.licenses=\)LicenseRef-Zyvor-Production-2\.0/\1LicenseRef-Zyvor-Production-1.0/'
mutate "Dockerfile licence label" Dockerfile.idp 's/\(image\.licenses="\)[^"]*/\1Apache-2.0/'
mutate "old Pages URL" charts/haven/Chart.yaml 's#zyvorai.github.io/zyvor-haven/#zyvorai.github.io/haven/#'
mutate "chart CRD" charts/haven/crds/haven.identity_crds.yaml '1s/.*/# changed/'

fresh
must_fail "tag that is not the version" --tag v9.9.9
if grep -qE "^## \[$VERSION\] " "$WORK/t/CHANGELOG.md"; then
  edit CHANGELOG.md "s/^## \[$VERSION\] .*/## [Pending]/"
fi
must_fail "release without a dated changelog heading" --tag "v$VERSION"
printf '\n## [%s] — 2000-01-01\n' "$VERSION" >>"$WORK/t/CHANGELOG.md"
must_pass "release with a matching tag and dated heading" --tag "v$VERSION"

meta() { (cd "$SRC" && env -u GITHUB_OUTPUT "$@" bash hack/release.sh meta); }
want() { # want NAME EXPECTED-LINE ENV...
  local n="$1" line="$2"; shift 2
  meta "$@" | grep -qxF "$line" || { echo "FAIL: $n"; meta "$@" || true; exit 1; }
  ok "$n"
}
want "tag push publishes" "publish=true" EVENT=push REF_NAME=v1.2.3
want "tag push moves latest" "latest=true" EVENT=push REF_NAME=v1.2.3
want "pre-release leaves latest" "latest=false" EVENT=push REF_NAME=v1.2.3-rc.1
want "manual run is a dry run by default" "publish=false" EVENT=workflow_dispatch INPUT_TAG=v1.2.3
want "manual dry run needs no tag" "tag=v$VERSION" EVENT=workflow_dispatch INPUT_TAG= INPUT_DRY_RUN=true
want "manual publish" "publish=true" EVENT=workflow_dispatch INPUT_TAG=v1.2.3 INPUT_DRY_RUN=false
for bad in "EVENT=push REF_NAME=main" "EVENT=push REF_NAME=v1" "EVENT=workflow_dispatch INPUT_TAG= INPUT_DRY_RUN=false" "EVENT=workflow_dispatch INPUT_TAG=v1.2.3;id"; do
  # shellcheck disable=SC2086
  if meta $bad >/dev/null 2>&1; then echo "FAIL (accepted): $bad"; exit 1; fi
  ok "rejects $bad"
done

echo "$PASS checks passed"
