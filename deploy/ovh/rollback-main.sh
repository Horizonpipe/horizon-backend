#!/usr/bin/env bash
# Roll back horizon-backend / horizon-frontend on main branch (not ovh-live backup branch).
# Usage: rollback-main.sh {backend|frontend|both} {HEAD~1|commit-hash}
set -euo pipefail

TARGET="${1:-both}"
REF="${2:-HEAD~1}"
REPO_ROOT="${HP_REPO_ROOT:-/opt/horizon}"
BACKEND="${HP_BACKEND_DIR:-$REPO_ROOT/horizon-backend}"
FRONTEND="${HP_FRONTEND_DIR:-$REPO_ROOT/horizon-frontend}"
BACKEND_KEY="${HP_BACKEND_DEPLOY_KEY:-$REPO_ROOT/.ssh/github_ovh_deploy}"
FRONTEND_KEY="${HP_FRONTEND_DEPLOY_KEY:-$REPO_ROOT/.ssh/github_ovh_frontend}"

# shellcheck source=deploy/ovh/pm2-helpers.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pm2-helpers.sh"
HP_BACKEND_DIR="$BACKEND"

# Git runs as the deploy user, not as whoever ran the script. As root these leave
# root-owned .git/HEAD, .git/index and refs behind, which the next deploy cannot write.
# sudo drops the caller's environment, so the deploy key is passed explicitly — the same
# shape github-deploy.sh uses — otherwise the fetch would fall back to that user's own
# SSH config and fail.
git_as_deploy_user() {
  local key="$1"; shift
  run_as_deploy_user env \
    GIT_SSH_COMMAND="ssh -i ${key} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new" \
    git "$@"
}

rollback_one() {
  local label="$1"
  local dir="$2"
  local key="$3"
  echo "[$label] rollback $dir → $REF"
  git_as_deploy_user "$key" -C "$dir" fetch origin main
  git_as_deploy_user "$key" -C "$dir" checkout main 2>/dev/null \
    || git_as_deploy_user "$key" -C "$dir" checkout -B main origin/main
  git_as_deploy_user "$key" -C "$dir" reset --hard "$REF"
  echo "[$label] now at $(git_as_deploy_user "$key" -C "$dir" rev-parse --short HEAD) $(git_as_deploy_user "$key" -C "$dir" log -1 --format=%s)"
}

case "$TARGET" in
  backend) rollback_one backend "$BACKEND" "$BACKEND_KEY" ;;
  frontend) rollback_one frontend "$FRONTEND" "$FRONTEND_KEY" ;;
  both)
    rollback_one backend "$BACKEND" "$BACKEND_KEY"
    rollback_one frontend "$FRONTEND" "$FRONTEND_KEY"
    ;;
  *) echo "unknown target: $TARGET (use backend|frontend|both)" >&2; exit 1 ;;
esac

if [[ "$TARGET" == "backend" || "$TARGET" == "both" ]]; then
  echo "[rollback] npm install (backend)"
  # Also as the deploy user: as root this leaves a root-owned node_modules that the next
  # deploy's npm install cannot rewrite.
  run_as_deploy_user bash -lc "cd '$BACKEND' && npm install --omit=dev"
fi

echo "[rollback] pm2 restart"
# Restart, not reload: a rollback can move routes, and reload leaves the old
# workers' route table in place.
pm2_ecosystem restart
pm2_deploy save

echo "[rollback] done"
