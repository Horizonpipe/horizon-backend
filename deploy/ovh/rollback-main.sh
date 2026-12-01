#!/usr/bin/env bash
# Roll back horizon-backend / horizon-frontend on main branch (not ovh-live backup branch).
# Usage: rollback-main.sh {backend|frontend|both} {HEAD~1|commit-hash}
set -euo pipefail

TARGET="${1:-both}"
REF="${2:-HEAD~1}"
REPO_ROOT="${HP_REPO_ROOT:-/opt/horizon}"
BACKEND="${HP_BACKEND_DIR:-$REPO_ROOT/horizon-backend}"
FRONTEND="${HP_FRONTEND_DIR:-$REPO_ROOT/horizon-frontend}"

# shellcheck source=deploy/ovh/pm2-helpers.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pm2-helpers.sh"
HP_BACKEND_DIR="$BACKEND"

rollback_one() {
  local label="$1"
  local dir="$2"
  echo "[$label] rollback $dir → $REF"
  cd "$dir"
  git fetch origin main
  git checkout main 2>/dev/null || git checkout -B main origin/main
  git reset --hard "$REF"
  echo "[$label] now at $(git rev-parse --short HEAD) $(git log -1 --format=%s)"
}

case "$TARGET" in
  backend) rollback_one backend "$BACKEND" ;;
  frontend) rollback_one frontend "$FRONTEND" ;;
  both)
    rollback_one backend "$BACKEND"
    rollback_one frontend "$FRONTEND"
    ;;
  *) echo "unknown target: $TARGET (use backend|frontend|both)" >&2; exit 1 ;;
esac

if [[ "$TARGET" == "backend" || "$TARGET" == "both" ]]; then
  echo "[rollback] npm install (backend)"
  cd "$BACKEND"
  npm install --omit=dev
fi

echo "[rollback] pm2 restart"
# Restart, not reload: a rollback can move routes, and reload leaves the old
# workers' route table in place.
pm2_ecosystem restart
pm2_deploy save

echo "[rollback] done"
