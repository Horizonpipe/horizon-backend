#!/usr/bin/env bash
# One-shot: pull latest main, enable OVH ops, reload PM2.
set -euo pipefail

# shellcheck source=deploy/ovh/pm2-helpers.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pm2-helpers.sh"

REPO_ROOT="/opt/horizon"
BACKEND="$REPO_ROOT/horizon-backend"
FRONTEND="$REPO_ROOT/horizon-frontend"
DEPLOY_KEY="$REPO_ROOT/.ssh/github_ovh_deploy"
FRONTEND_KEY="${HP_FRONTEND_DEPLOY_KEY:-$REPO_ROOT/.ssh/github_ovh_frontend}"
WEBHOOK_SECRET="${GITHUB_WEBHOOK_SECRET:-hp-ovh-webhook-$(openssl rand -hex 24)}"

# Git and npm run as the deploy user. As root they leave root-owned .git entries and
# node_modules that the next deploy cannot write. sudo drops the environment, so the key
# is passed per call rather than exported.
git_as_deploy_user() {
  local key="$1"; shift
  run_as_deploy_user env \
    GIT_SSH_COMMAND="ssh -i ${key} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new" \
    git "$@"
}

mkdir -p /var/log/horizon
touch /var/log/horizon/ops-events.jsonl
chown ubuntu:ubuntu /var/log/horizon /var/log/horizon/ops-events.jsonl 2>/dev/null || true

ssh-keyscan -t ed25519 github.com >> ~/.ssh/known_hosts 2>/dev/null || true

echo "[deploy] backend pull"
git_as_deploy_user "$DEPLOY_KEY" -C "$BACKEND" fetch origin main
git_as_deploy_user "$DEPLOY_KEY" -C "$BACKEND" reset --hard origin/main
run_as_deploy_user bash -lc "cd '$BACKEND' && npm install --omit=dev"

echo "[deploy] frontend pull"
git_as_deploy_user "$FRONTEND_KEY" -C "$FRONTEND" fetch origin main
git_as_deploy_user "$FRONTEND_KEY" -C "$FRONTEND" reset --hard origin/main

chmod +x "$BACKEND/deploy/ovh/"*.sh 2>/dev/null || true

ENV_FILE="$BACKEND/.env"
if [[ -f "$ENV_FILE" ]]; then
  grep -q '^HP_OVH_OPS_ENABLED=' "$ENV_FILE" || echo 'HP_OVH_OPS_ENABLED=1' >> "$ENV_FILE"
  if grep -q '^GITHUB_WEBHOOK_SECRET=' "$ENV_FILE"; then
    echo "[deploy] GITHUB_WEBHOOK_SECRET already set"
  else
    echo "GITHUB_WEBHOOK_SECRET=${WEBHOOK_SECRET}" >> "$ENV_FILE"
    echo "[deploy] wrote GITHUB_WEBHOOK_SECRET=${WEBHOOK_SECRET}"
  fi
  grep -q '^HP_REPO_ROOT=' "$ENV_FILE" || echo 'HP_REPO_ROOT=/opt/horizon' >> "$ENV_FILE"
else
  echo "[deploy] WARNING: .env missing"
fi

echo "[deploy] pm2 restart"
# Restart, not reload: this pulls new code, which can move routes.
pm2_ecosystem restart
pm2_deploy save

echo "[deploy] done $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "WEBHOOK_URL=http://40.160.72.39/ops/webhook/github"
grep '^GITHUB_WEBHOOK_SECRET=' "$ENV_FILE" | sed 's/=.*/=***/' || true
