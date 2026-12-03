#!/usr/bin/env bash
# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#
# Makes the haven-idp image of `make dev` available to the current cluster. Called by the Makefile,
# which documents the variables.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${IDP_IMAGE:?}" "${VERSION:?}"
DEV_IMAGE="${DEV_IMAGE:-build}"
DEV_LOAD="${DEV_LOAD:-auto}"
read -r -a docker <<<"${DOCKER:-docker}"
read -r -a kubectl <<<"${KUBECTL:-kubectl}"

case "$DEV_IMAGE" in
  pull) echo "using $IDP_IMAGE from its registry"; exit 0 ;;
  build) ;;
  *) echo "DEV_IMAGE must be build or pull" >&2; exit 2 ;;
esac

context="$("${kubectl[@]}" config current-context 2>/dev/null || true)"
if [ "$DEV_LOAD" = auto ]; then
  case "$context" in
    kind-*) DEV_LOAD=kind ;;
    k3d-*) DEV_LOAD=k3d ;;
    minikube) DEV_LOAD=minikube ;;
    docker-desktop | orbstack | rancher-desktop) DEV_LOAD=none ;;
    *)
      if "${kubectl[@]}" get nodes -o jsonpath='{.items[*].status.nodeInfo.kubeletVersion}' 2>/dev/null | grep -q '+k3s'; then
        DEV_LOAD=k3s
      else
        cat >&2 <<MSG
cannot tell how to load an image into cluster '$context'. Either
  set DEV_LOAD=kind|k3d|k3s|minikube|none, or
  push the image yourself and run: make dev IDP_IMAGE=<registry>/haven-idp:<tag> DEV_IMAGE=pull
MSG
        exit 1
      fi
      ;;
  esac
fi
case "$DEV_LOAD" in kind | k3d | k3s | minikube | none) ;; *) echo "unknown DEV_LOAD: $DEV_LOAD" >&2; exit 2 ;; esac

"${docker[@]}" build --label "org.opencontainers.image.version=$VERSION" -f Dockerfile.idp -t "$IDP_IMAGE" .
[ "$DEV_LOAD" != none ] || exit 0

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
"${docker[@]}" save -o "$tmp/idp.tar" "$IDP_IMAGE"
case "$DEV_LOAD" in
  kind) kind load image-archive "$tmp/idp.tar" --name "${context#kind-}" ;;
  k3d) k3d image import "$tmp/idp.tar" --cluster "${context#k3d-}" ;;
  k3s) sudo k3s ctr -n k8s.io images import "$tmp/idp.tar" ;;
  minikube) minikube image load "$tmp/idp.tar" ;;
esac
