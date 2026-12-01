#!/usr/bin/env bash
# Point OVH SaaS virtualbox at the saaspipeshare bucket (us-east-2).
# Usage: sudo bash deploy/ovh/setup-saas-virtualbox-bucket.sh
set -euo pipefail

# shellcheck source=deploy/ovh/pm2-helpers.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pm2-helpers.sh"

ENV=/opt/horizon/horizon-backend/.env
BUCKET="${SAAS_WASABI_BUCKET:-saaspipeshare}"
REGION="${SAAS_WASABI_REGION:-us-east-2}"
ENDPOINT="${SAAS_WASABI_ENDPOINT:-https://s3.us-east-2.wasabisys.com}"

merge_env() {
  local key="$1"
  local val="$2"
  if grep -q "^${key}=" "$ENV" 2>/dev/null; then
    sed -i "s|^${key}=.*|${key}=${val}|" "$ENV"
  else
    echo "${key}=${val}" >> "$ENV"
  fi
}

if [[ ! -f "$ENV" ]]; then
  echo "Missing $ENV" >&2
  exit 1
fi

merge_env SAAS_WASABI_BUCKET "$BUCKET"
merge_env SAAS_WASABI_REGION "$REGION"
merge_env SAAS_WASABI_ENDPOINT "$ENDPOINT"
merge_env WASABI_BUCKET "$BUCKET"
merge_env WASABI_REGION "$REGION"
merge_env WASABI_ENDPOINT "$ENDPOINT"
merge_env SAAS_TENANT_FOLDER_PREFIX "Tenants"
merge_env SAAS_REQUIRE_WASABI_PROVISION "1"
merge_env HP_DEPLOYMENT_MODE "saas"
merge_env SAAS_TENANT_CORS_ENABLED "1"

# .env must end up readable by the account PM2 runs as. This used to try a `horizon` user
# that does not exist and swallow both failures, leaving the file owned by root.
chown "${PM2_USER}:${PM2_USER}" "$ENV"
chmod 600 "$ENV"

echo "Updated $ENV for SaaS virtualbox bucket $BUCKET ($REGION)"

# restart --update-env so the rewritten SAAS_WASABI_* values reach the workers.
pm2_ecosystem restart

echo "Run tenant migration:"
echo "  node scripts/migrate-saas-virtualbox-tenant.cjs hstboot+1@gmail.com"
