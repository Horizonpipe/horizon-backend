#!/usr/bin/env bash
# Configure GoDaddy / Microsoft 365 SMTP for pipeshare.net sign-up verification emails.
#
# Mailbox: EmailVerification@pipeshare.net
# M365 (default): smtp.office365.com:587 — requires SMTP Authentication ON in GoDaddy Advanced Settings
# Legacy Workspace: SMTP_HOST=smtpout.secureserver.net SMTP_PORT=465
#
# On OVH after git pull:
#   SMTP_PASS='your-mailbox-password' bash /opt/horizon/horizon-backend/deploy/ovh/setup-pipeshare-signup-smtp.sh
#
# From your PC (SSH alias horizon-ovh):
#   ssh horizon-ovh "SMTP_PASS='your-mailbox-password' bash /opt/horizon/horizon-backend/deploy/ovh/setup-pipeshare-signup-smtp.sh"
set -euo pipefail

# shellcheck source=deploy/ovh/pm2-helpers.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pm2-helpers.sh"

ENV="${HP_BACKEND_ENV:-/opt/horizon/horizon-backend/.env}"
SMTP_USER="${SMTP_USER:-Mstrickland@pipeshare.net}"
SMTP_FROM_ADDR="${SMTP_FROM_ADDR:-EmailVerification@pipeshare.net}"
SMTP_PASS="${SMTP_PASS:-}"
SMTP_HOST="${SMTP_HOST:-smtp.office365.com}"
SMTP_PORT="${SMTP_PORT:-587}"
if [[ -z "${SMTP_SECURE:-}" ]]; then
  if [[ "$SMTP_PORT" == "465" ]]; then SMTP_SECURE=true; else SMTP_SECURE=false; fi
fi

if [[ -z "$SMTP_PASS" ]]; then
  echo "ERROR: Set SMTP_PASS to the Microsoft 365 password for ${SMTP_USER}." >&2
  echo "  SMTP_PASS='...' bash $0" >&2
  exit 1
fi

if [[ ! -f "$ENV" ]]; then
  echo "ERROR: $ENV not found" >&2
  exit 1
fi

# Strip CRLF so grep reliably removes prior SMTP blocks (Windows-edited .env files).
sed -i 's/\r$//' "$ENV" 2>/dev/null || true

grep -v -E '^(SMTP_|SIGNUP_MAIL_FROM_NAME)=' "$ENV" > /tmp/horizon.env.smtp || true
grep -v 'PipeShare.net sign-up' /tmp/horizon.env.smtp > /tmp/horizon.env.smtp2 || true
mv /tmp/horizon.env.smtp2 /tmp/horizon.env.smtp
{
  cat /tmp/horizon.env.smtp
  echo ''
  echo '# PipeShare.net sign-up verification email'
  echo "SMTP_HOST=${SMTP_HOST}"
  echo "SMTP_PORT=${SMTP_PORT}"
  echo "SMTP_SECURE=${SMTP_SECURE}"
  echo "SMTP_USER=${SMTP_USER}"
  echo "SMTP_PASS=${SMTP_PASS}"
  echo "SMTP_FROM=PipeShare <${SMTP_FROM_ADDR}>"
  echo 'SIGNUP_MAIL_FROM_NAME=PipeShare'
} > "${ENV}.new"
mv "${ENV}.new" "$ENV"
chmod 600 "$ENV"

# .env was just rewritten with the SMTP block. If this chown fails the file stays owned
# by root at mode 600 and the app restarts with no config at all, so do not swallow it.
chown "${PM2_USER}:${PM2_USER}" "$ENV"

# restart --update-env so the new SMTP_* values actually reach the workers.
pm2_deploy restart horizon-backend --update-env
echo "==> PM2 restarted horizon-backend"

echo "OK: auth ${SMTP_USER} → From ${SMTP_FROM_ADDR} via ${SMTP_HOST}:${SMTP_PORT}"
echo "    Test sign-up at https://pipeshare.net/ → Create account"
