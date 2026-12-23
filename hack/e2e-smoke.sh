#!/usr/bin/env bash
# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#
# Browser smoke test: builds haven-idp and haven-console, starts `haven-idp dev` and the console
# on loopback, signs in with the dev test user (password parsed from the idp banner) and runs
# the Playwright test in ui/web/e2e. Both servers are stopped by PID on exit.
#
#   hack/e2e-smoke.sh               # build everything, then run
#   SKIP_UI_BUILD=1 hack/e2e-smoke.sh   # reuse cmd/haven-console/dist
#
# Ports: IDP_PORT (default 18081) and CONSOLE_PORT (default 18080).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

IDP_PORT="${IDP_PORT:-18081}"
CONSOLE_PORT="${CONSOLE_PORT:-18080}"
REALM=demo
WORK="$(mktemp -d "${TMPDIR:-/tmp}/haven-e2e.XXXXXX")"
IDP_PID=""
CONSOLE_PID=""

cleanup() {
  status=$?
  for pid in "$CONSOLE_PID" "$IDP_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  for pid in "$CONSOLE_PID" "$IDP_PID"; do
    [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
  done
  if [ "$status" -ne 0 ]; then
    echo "--- haven-idp log (password redacted) ---" >&2
    sed -E 's#(Test user +[^ ]+ / ).*#\1<redacted>#; s#(CLIENT_SECRET=)[^ \\]+#\1<redacted>#' "$WORK/idp.log" 2>/dev/null | tail -n 40 >&2 || true
    echo "--- haven-console log ---" >&2
    tail -n 40 "$WORK/console.log" 2>/dev/null >&2 || true
  fi
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT INT TERM

for port in "$IDP_PORT" "$CONSOLE_PORT"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "port $port is already in use" >&2
    exit 1
  fi
done

if [ -z "${SKIP_UI_BUILD:-}" ]; then
  (cd ui/web && npm ci --no-audit --no-fund && npm run build)
  mkdir -p cmd/haven-console/dist
  find cmd/haven-console/dist -mindepth 1 ! -name .gitkeep -delete
  cp -r ui/web/dist/. cmd/haven-console/dist/
fi

go build -o "$WORK/haven-idp" ./cmd/haven-idp
go build -o "$WORK/haven-console" ./cmd/haven-console

CONSOLE_URL="http://127.0.0.1:$CONSOLE_PORT"
IDP_URL="http://127.0.0.1:$IDP_PORT"

"$WORK/haven-idp" dev --port "$IDP_PORT" --realm "$REALM" \
  --redirect "$CONSOLE_URL/api/v1/auth/oidc/callback" >"$WORK/idp.log" 2>&1 &
IDP_PID=$!

# The banner is printed once the server is up; it carries the test user and the admin secret.
for _ in $(seq 1 60); do
  grep -q "Ctrl-C to stop" "$WORK/idp.log" 2>/dev/null && break
  kill -0 "$IDP_PID" 2>/dev/null || { echo "haven-idp exited early" >&2; exit 1; }
  sleep 0.5
done
grep -q "Ctrl-C to stop" "$WORK/idp.log" || { echo "haven-idp did not print its banner" >&2; exit 1; }

E2E_USER="$(sed -n 's/^  Test user  *\([^ ]*\) \/ .*/\1/p' "$WORK/idp.log" | head -n 1)"
# First token only: the banner adds "(new on every start; pin it with ...)" after the password.
E2E_PASSWORD="$(sed -n 's/^  Test user  *[^ ]* \/ \([^ ]*\).*$/\1/p' "$WORK/idp.log" | head -n 1)"
ADMIN_SECRET="$(sed -n 's/.*HAVEN_IDP_ADMIN_CLIENT_SECRET=\([^ \\]*\).*/\1/p' "$WORK/idp.log" | head -n 1)"
[ -n "$E2E_USER" ] && [ -n "$E2E_PASSWORD" ] && [ -n "$ADMIN_SECRET" ] || { echo "could not read the dev banner" >&2; exit 1; }

HAVEN_DATA_DIR="$WORK/data" \
HAVEN_IDP_BACKEND=native \
HAVEN_IDP_URL="$IDP_URL" \
HAVEN_IDP_ADMIN_REALM="$REALM" \
HAVEN_BOOTSTRAP_REALM="$REALM" \
HAVEN_IDP_ADMIN_CLIENT_SECRET="$ADMIN_SECRET" \
HAVEN_CONSOLE_ALLOW_ANY_USER=true \
HAVEN_CONSOLE_PUBLIC_URL="$CONSOLE_URL" \
LISTEN_ADDR="127.0.0.1:$CONSOLE_PORT" \
  "$WORK/haven-console" >"$WORK/console.log" 2>&1 &
CONSOLE_PID=$!

for _ in $(seq 1 60); do
  curl -fsS "$CONSOLE_URL/api/v1/health" >/dev/null 2>&1 && break
  kill -0 "$CONSOLE_PID" 2>/dev/null || { echo "haven-console exited early" >&2; exit 1; }
  sleep 0.5
done
curl -fsS "$CONSOLE_URL/api/v1/health" >/dev/null || { echo "haven-console did not become healthy" >&2; exit 1; }

cd ui/web
HAVEN_E2E_CONSOLE_URL="$CONSOLE_URL" \
HAVEN_E2E_USER="$E2E_USER" \
HAVEN_E2E_PASSWORD="$E2E_PASSWORD" \
HAVEN_E2E_OUT="$WORK/results" \
  npm run e2e
