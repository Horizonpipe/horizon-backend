#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=deploy/ovh/pm2-helpers.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pm2-helpers.sh"

ENV=/opt/horizon/horizon-backend/.env
cp "$ENV" "/tmp/hp-env-backup-$(date +%s)"
set_kv() {
  local key="$1" val="$2"
  if grep -q "^${key}=" "$ENV"; then
    sed -i "s|^${key}=.*|${key}=${val}|" "$ENV"
  else
    echo "${key}=${val}" >> "$ENV"
  fi
}
set_kv WASABI_BUCKET horizon-client-portal
set_kv WASABI_REGION us-east-1
set_kv WASABI_ENDPOINT https://s3.us-east-1.wasabisys.com
grep -E '^WASABI_BUCKET=|^WASABI_REGION=|^WASABI_ENDPOINT=|^SAAS_WASABI' "$ENV"
# restart --update-env so the rewritten WASABI_* values reach the workers.
pm2_deploy restart horizon-backend --update-env
