#!/usr/bin/env bash
# Publish a numbered platform release from your NON-SaaS server to Wasabi.
# SaaS customers only receive updates when you apply a version in horizonpipe-cpanel/releases.html
#
# Usage:
#   bash deploy/ovh/publish-platform-release.sh ["Short title"] ["Longer plain-English description"]
#
# Requires: aws CLI, tar, git, HP_DEPLOYMENT_MODE=non-saas, Wasabi credentials in .env
set -euo pipefail

# shellcheck source=deploy/ovh/pm2-helpers.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pm2-helpers.sh"

ROOT="${HP_REPO_ROOT:-/opt/horizon}"
BACKEND_DIR="${ROOT}/horizon-backend"
FRONTEND_DIR="${ROOT}/horizon-frontend"
ENV_FILE="${BACKEND_DIR}/.env"
STAGING="/tmp/hp-platform-release-$$"
TITLE="${1:-}"
DESCRIPTION="${2:-}"
DRAFT_FILE="${BACKEND_DIR}/platform-release-draft.json"

cleanup() { rm -rf "$STAGING"; }
trap cleanup EXIT

if [[ ! -f "$ENV_FILE" ]]; then
  echo "[publish] missing $ENV_FILE" >&2
  exit 1
fi

# Only load vars this script needs — do not `source` the full .env (values may contain spaces).
load_publish_env() {
  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" =~ ^(WASABI_|HP_|SAAS_|PUBLIC_ORIGIN|SAAS_CPANEL_BASE_URL) ]] || continue
    key="${line%%=*}"
    val="${line#*=}"
    val="${val%\"}"
    val="${val#\"}"
    val="${val%\'}"
    val="${val#\'}"
    export "${key}=${val}"
  done < "$ENV_FILE"
}
load_publish_env

if [[ "${HP_DEPLOYMENT_MODE:-hybrid}" == "saas" ]]; then
  echo "[publish] HP_DEPLOYMENT_MODE must be non-saas or hybrid on this host" >&2
  exit 1
fi

if [[ -n "${HP_PLATFORM_RELEASE_BUCKET:-}" ]]; then
  PUBLISH_BUCKET="${HP_PLATFORM_RELEASE_BUCKET}"
elif [[ -n "${SAAS_WASABI_BUCKET:-}" ]]; then
  PUBLISH_BUCKET="${SAAS_WASABI_BUCKET}"
else
  PUBLISH_BUCKET="${WASABI_BUCKET:-}"
fi

if [[ -z "${PUBLISH_BUCKET:-}" || -z "${WASABI_ACCESS_KEY_ID:-}" || -z "${WASABI_SECRET_ACCESS_KEY:-}" ]]; then
  echo "[publish] release bucket and Wasabi credentials required in .env" >&2
  exit 1
fi

if [[ "${PUBLISH_BUCKET}" == "${SAAS_WASABI_BUCKET:-}" && -n "${SAAS_WASABI_ENDPOINT:-}" ]]; then
  PUBLISH_ENDPOINT="${SAAS_WASABI_ENDPOINT}"
  PUBLISH_REGION="${SAAS_WASABI_REGION:-us-east-2}"
else
  PUBLISH_ENDPOINT="${WASABI_ENDPOINT:-https://s3.us-east-1.wasabisys.com}"
  PUBLISH_REGION="${WASABI_REGION:-us-east-1}"
fi

command -v aws >/dev/null 2>&1 || { echo "[publish] install aws CLI first (deploy/ovh/install-awscli.sh)" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "[publish] tar required" >&2; exit 1; }

API_BASE="${PUBLIC_ORIGIN:-${SAAS_CPANEL_BASE_URL:-http://127.0.0.1:3000}}"

aws_cp() {
  AWS_ACCESS_KEY_ID="${WASABI_ACCESS_KEY_ID}" \
  AWS_SECRET_ACCESS_KEY="${WASABI_SECRET_ACCESS_KEY}" \
  AWS_DEFAULT_REGION="${PUBLISH_REGION}" \
    aws s3 cp "$1" "s3://${PUBLISH_BUCKET}/$2" --endpoint-url "$PUBLISH_ENDPOINT"
}

mkdir -p "$STAGING"

echo "[publish] reading current manifest from Wasabi…"
MANIFEST_JSON="$STAGING/manifest.json"
if AWS_ACCESS_KEY_ID="${WASABI_ACCESS_KEY_ID}" \
  AWS_SECRET_ACCESS_KEY="${WASABI_SECRET_ACCESS_KEY}" \
  AWS_DEFAULT_REGION="${PUBLISH_REGION}" \
    aws s3 cp "s3://${PUBLISH_BUCKET}/platform/releases/manifest.json" "$MANIFEST_JSON" \
      --endpoint-url "$PUBLISH_ENDPOINT" 2>/dev/null; then
  LATEST="$(node -e "
    const fs = require('fs');
    const zlib = require('zlib');
    const raw = fs.readFileSync(process.argv[1]);
    const text = raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b
      ? zlib.gunzipSync(raw).toString('utf8')
      : raw.toString('utf8');
    const m = JSON.parse(text);
    console.log(m.latestPublished || '');
  " "$MANIFEST_JSON")"
else
  LATEST=""
fi

if [[ -n "$LATEST" ]]; then
  IFS=. read -r MA MI PA <<< "$LATEST"
  NEXT_VERSION="${MA}.${MI}.$((PA + 1))"
else
  NEXT_VERSION="0.0.1"
fi

echo "[publish] packaging v${NEXT_VERSION}…"
FRONTEND_TAR="$STAGING/frontend.tar.gz"
BACKEND_TAR="$STAGING/backend.tar.gz"

tar -czf "$FRONTEND_TAR" -C "$FRONTEND_DIR" \
  --exclude=node_modules \
  --exclude=.git \
  .

tar -czf "$BACKEND_TAR" -C "$BACKEND_DIR" \
  --exclude=node_modules \
  --exclude=.git \
  .

FE_KEY="platform/releases/${NEXT_VERSION}/artifacts/frontend.tar.gz"
BE_KEY="platform/releases/${NEXT_VERSION}/artifacts/backend.tar.gz"

echo "[publish] uploading artifacts…"
aws_cp "$FRONTEND_TAR" "$FE_KEY"
aws_cp "$BACKEND_TAR" "$BE_KEY"

GIT_SHA="$(git -C "$BACKEND_DIR" rev-parse --short HEAD 2>/dev/null || true)"
GIT_BRANCH="$(git -C "$BACKEND_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || true)"

# Registration mints its own five-minute admin session and deletes it again, because
# /saas/platform/releases/publish only accepts a real session. The old HP_RELEASE_ADMIN_TOKEN
# held a pasted 90-day session that broke the moment it lapsed; nothing needs refreshing now.
echo "[publish] registering release via API…"
if node "${BACKEND_DIR}/scripts/register-platform-release.cjs" \
  --version "$NEXT_VERSION" \
  --draft "$DRAFT_FILE" \
  --api-base "$API_BASE" \
  --git-sha "$GIT_SHA" \
  --git-branch "$GIT_BRANCH" \
  --frontend-key "$FE_KEY" \
  --backend-key "$BE_KEY" \
  --title "$TITLE" \
  --description "$DESCRIPTION"; then
  echo "[publish] done — v${NEXT_VERSION} published and registered (recommended for SaaS)."
else
  echo "[publish] artifacts uploaded for v${NEXT_VERSION}, but registration failed." >&2
  echo "[publish] Register by hand at: ${API_BASE}/horizonpipe-cpanel/releases.html → Register release" >&2
  exit 1
fi

if command -v git >/dev/null 2>&1; then
  # These tags are how you find the commit a release shipped from, so a failure is worth
  # seeing — but by this point the artifacts are uploaded and the version is registered,
  # so it must not abort the publish either. Hence: visible warning, non-fatal.
  #
  # Run as the deploy user. Run as root this leaves root-owned files under .git/refs/tags,
  # which the next deploy cannot write — that is exactly where the root-owned
  # platform-v0.0.69..78 tags in both repos came from.
  for repo_dir in "$BACKEND_DIR" "$FRONTEND_DIR"; do
    if ! run_as_deploy_user git -C "$repo_dir" tag -f "platform-v${NEXT_VERSION}"; then
      echo "[publish] WARNING: could not tag platform-v${NEXT_VERSION} in ${repo_dir}" >&2
    fi
  done
fi
