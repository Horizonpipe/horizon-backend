#!/usr/bin/env bash
# Pull horizon-frontend to origin/main on the OVH server.
set -euo pipefail

# shellcheck source=deploy/ovh/pm2-helpers.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../deploy/ovh" && pwd)/pm2-helpers.sh"

FRONTEND="${HP_FRONTEND_DIR:-/opt/horizon/horizon-frontend}"
FRONTEND_KEY="${HP_FRONTEND_DEPLOY_KEY:-/opt/horizon/.ssh/github_ovh_frontend}"

# As the deploy user: run as root this leaves root-owned files under .git that the next
# deploy cannot write. sudo drops the environment, so the key goes in per call.
git_as_deploy_user() {
  run_as_deploy_user env \
    GIT_SSH_COMMAND="ssh -i ${FRONTEND_KEY} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new" \
    git -C "$FRONTEND" "$@"
}

git_as_deploy_user fetch origin main
git_as_deploy_user reset --hard origin/main
echo "frontend at $(git_as_deploy_user log -1 --oneline)"
