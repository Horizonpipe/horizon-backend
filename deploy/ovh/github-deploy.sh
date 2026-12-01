#!/usr/bin/env bash
# Pull latest main for backend + frontend and reload PM2 (GitHub push or manual deploy).
set -euo pipefail

REPO_ROOT="${HP_REPO_ROOT:-/opt/horizon}"
BACKEND="${HP_BACKEND_DIR:-$REPO_ROOT/horizon-backend}"
FRONTEND="${HP_FRONTEND_DIR:-$REPO_ROOT/horizon-frontend}"
BACKEND_KEY="${HP_BACKEND_DEPLOY_KEY:-$REPO_ROOT/.ssh/github_ovh_deploy}"
FRONTEND_KEY="${HP_FRONTEND_DEPLOY_KEY:-$REPO_ROOT/.ssh/github_ovh_frontend}"
BRANCH="${HP_OVH_DEPLOY_BRANCH:-main}"

# PM2_USER and run_as_deploy_user used to be defined here. They live in the shared helper
# now so every deploy script gets the same rule from one place.
# shellcheck source=deploy/ovh/pm2-helpers.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pm2-helpers.sh"
HP_BACKEND_DIR="$BACKEND"

git_fetch_reset() {
  local label="$1"
  local dir="$2"
  local key="$3"
  if [[ ! -f "$key" ]]; then
    echo "[github-deploy] missing deploy key: $key (run deploy/ovh/setup-github-deploy-keys.sh)" >&2
    exit 1
  fi
  echo "[github-deploy] $label -> origin/$BRANCH"
  run_as_deploy_user env GIT_SSH_COMMAND="ssh -i ${key} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new" \
    git -C "$dir" fetch origin "$BRANCH"
  run_as_deploy_user git -C "$dir" reset --hard "origin/$BRANCH"
}

# Production .env must never come from git (even if accidentally tracked). Preserve across reset.
preserve_backend_env() {
  local env_file="$BACKEND/.env"
  local stash="/tmp/horizon-backend-env.stash.$$"
  if [[ -s "$env_file" ]] && grep -q '^DATABASE_URL=' "$env_file" 2>/dev/null; then
    cp "$env_file" "$stash"
    echo "[github-deploy] stashed valid .env ($(grep -cE '^[A-Z]' "$env_file") keys)"
  fi
  git_fetch_reset backend "$BACKEND" "$BACKEND_KEY"
  if [[ -f "$stash" ]]; then
    cp "$stash" "$env_file"
    chmod 600 "$env_file"
    chown "${PM2_USER}:${PM2_USER}" "$env_file" 2>/dev/null || true
    rm -f "$stash"
    echo "[github-deploy] restored stashed .env after git reset"
  fi
  run_as_deploy_user bash -lc "cd '$BACKEND' && npm install --omit=dev"
  ensure_hybrid_manifest_only_env "$env_file"
}

ensure_hybrid_manifest_only_env() {
  local env_file="$1"
  if [[ ! -f "$env_file" ]]; then
    return 0
  fi
  if ! grep -q '^HP_PLATFORM_APPLY_PEER_URLS=' "$env_file" 2>/dev/null; then
    return 0
  fi
  if grep -q '^HP_PLATFORM_APPLY_MANIFEST_ONLY=' "$env_file" 2>/dev/null; then
    sed -i 's/^HP_PLATFORM_APPLY_MANIFEST_ONLY=.*/HP_PLATFORM_APPLY_MANIFEST_ONLY=1/' "$env_file"
  else
    echo 'HP_PLATFORM_APPLY_MANIFEST_ONLY=1' >> "$env_file"
  fi
  chmod 600 "$env_file"
  chown "${PM2_USER}:${PM2_USER}" "$env_file" 2>/dev/null || true
  echo "[github-deploy] ensured HP_PLATFORM_APPLY_MANIFEST_ONLY=1 (hybrid BASE→SaaS push)"
}

preserve_backend_env

git_fetch_reset frontend "$FRONTEND" "$FRONTEND_KEY"

# Never overwrite production secrets — git pull must not touch .env (gitignored).
if [[ ! -s "$BACKEND/.env" ]] || ! grep -q '^DATABASE_URL=' "$BACKEND/.env" 2>/dev/null; then
  echo "[github-deploy] ERROR: $BACKEND/.env missing or invalid (no DATABASE_URL)." >&2
  echo "[github-deploy] Restore: sudo bash deploy/ovh/restore-production-env.sh" >&2
  exit 1
fi

ensure_ffmpeg() {
  if command -v ffmpeg >/dev/null 2>&1 && command -v ffprobe >/dev/null 2>&1; then
    echo "[github-deploy] ffmpeg present"
    return 0
  fi
  echo "[github-deploy] installing ffmpeg (PipeShare video preview ladder)"
  apt-get update -qq
  apt-get install -y ffmpeg
}

ensure_ffmpeg

# Orphan root PM2 god (/root/.pm2) steals :3000 from ubuntu PM2 — remove before restart.
if [[ -x "$BACKEND/deploy/ovh/deduplicate-pm2.sh" ]]; then
  bash "$BACKEND/deploy/ovh/deduplicate-pm2.sh"
else
  for pid in $(ps -eo user=,pid=,args= | awk '$1=="root" && /node.*horizon-backend\/server.js/ {print $2}'); do
    echo "[github-deploy] stopping orphan root node pid=$pid"
    sudo kill "$pid" 2>/dev/null || true
  done
fi

echo "[github-deploy] pm2 restart"
run_as_deploy_user bash -lc "cd '$BACKEND' && pm2 restart deploy/ovh/ecosystem.config.cjs --update-env && pm2 save"

if [[ -f "$BACKEND/deploy/ovh/tune-nginx-upload-capacity.sh" ]]; then
  echo "[github-deploy] nginx upload/heartbeat tuning"
  bash "$BACKEND/deploy/ovh/tune-nginx-upload-capacity.sh"
fi

echo "[github-deploy] done $(date -u +%Y-%m-%dT%H:%M:%SZ)"
