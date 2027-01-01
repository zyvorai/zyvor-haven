#!/usr/bin/env bash
# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
# shellcheck shell=bash
#
# haven_ui_admin_secret creates or updates Secret haven-ui/haven-idp-admin and prints where
# the value came from: plane (copied from identity/platform-idp), kept, or generated.
# The value is passed on stdin, never on a command line.
haven_ui_admin_secret() {
  local key=HAVEN_IDP_ADMIN_CLIENT_SECRET plane current value="" state
  plane=$(kubectl -n identity get secret platform-idp --ignore-not-found \
    -o 'jsonpath={.data.admin-client-secret}') || return 1
  current=$(kubectl -n haven-ui get secret haven-idp-admin --ignore-not-found \
    -o "jsonpath={.data.${key}}") || return 1
  if [ -n "$plane" ]; then
    value=$(printf '%s' "$plane" | base64 -d) || return 1
    state=plane
  else
    if [ -n "$current" ]; then
      value=$(printf '%s' "$current" | base64 -d) || return 1
    fi
    case "$value" in
      ""|CHANGE_ME*) ;;
      *) echo kept; return 0 ;;
    esac
    value=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    [ "${#value}" -eq 64 ] || return 1
    state=generated
  fi
  printf '%s' "$value" \
    | kubectl -n haven-ui create secret generic haven-idp-admin \
        --from-file="${key}=/dev/stdin" --dry-run=client -o yaml \
    | kubectl apply -f - >/dev/null || return 1
  echo "$state"
}
