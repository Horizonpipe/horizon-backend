#!/usr/bin/env bash
# Register an already-uploaded release on the hybrid OVH host, where HP_DEPLOYMENT_MODE
# may be something other than non-saas. Flips the mode for the call and puts it back.
#
# Usage: bash deploy/ovh/register-platform-release-hybrid.sh <version> [git-sha]
set -euo pipefail
ENV=/opt/horizon/horizon-backend/.env
BACKEND=/opt/horizon/horizon-backend
STASH="/tmp/hp-env-register-stash.$$"
VERSION="${1:-}"
GIT_SHA="${2:-}"

if [[ -z "$VERSION" ]]; then
  echo "usage: $0 <version> [git-sha]" >&2
  exit 2
fi

cp "$ENV" "$STASH"
# Restore on every exit path. Without this a failed registration leaves the live .env
# holding the flipped deployment mode.
restore_env() {
  cp "$STASH" "$ENV"
  chmod 600 "$ENV"
  chown ubuntu:ubuntu "$ENV" 2>/dev/null || true
  rm -f "$STASH"
}
trap restore_env EXIT

sed -i 's/^HP_DEPLOYMENT_MODE=.*/HP_DEPLOYMENT_MODE=non-saas/' "$ENV"
cd "$BACKEND"
node scripts/register-platform-release.cjs --version "$VERSION" --git-sha "$GIT_SHA"
