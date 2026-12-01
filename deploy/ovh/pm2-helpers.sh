#!/usr/bin/env bash
# Shared PM2 invocation for the OVH deploy scripts. Source it, never execute it:
#
#   source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pm2-helpers.sh"
#
# PM2 belongs to the deploy user (ubuntu). A bare `pm2` as root builds a second
# daemon under /root/.pm2, which grabs :3000, serves whatever code it was started
# with, and leaves the real PM2 crash-looping on EADDRINUSE. Several scripts used
# to guard with `if id "$PM2_USER"` and then fall back to a bare `pm2` — the
# fallback fired exactly when something was already wrong, and two scripts reached
# it every run because they tested for a `horizon` user that does not exist here.
#
# So there is no fallback. If the deploy user is missing these refuse to run, which
# is recoverable; a root PM2 fighting the real one during a rollback is not.
#
# Recovery for an already-duplicated PM2: deploy/ovh/deduplicate-pm2.sh (that one
# does target /root/.pm2 on purpose — removing it is the whole job).

PM2_USER="${HP_PM2_USER:-ubuntu}"
HP_BACKEND_DIR="${HP_BACKEND_DIR:-/opt/horizon/horizon-backend}"

# Refuse rather than silently escalate to root.
require_deploy_user() {
  if ! id "$PM2_USER" >/dev/null 2>&1; then
    echo "[pm2] deploy user '$PM2_USER' does not exist on this host." >&2
    echo "[pm2] Refusing to run pm2 as root: that creates /root/.pm2 and takes :3000." >&2
    echo "[pm2] Set HP_PM2_USER to the account that owns PM2, then re-run." >&2
    return 1
  fi
}

# Run an arbitrary command as the deploy user (a no-op indirection when already them).
run_as_deploy_user() {
  require_deploy_user || return 1
  if [[ "$(id -un)" == "$PM2_USER" ]]; then
    "$@"
  else
    sudo -u "$PM2_USER" "$@"
  fi
}

# Run one pm2 command from the backend directory as the deploy user.
#   pm2_deploy restart horizon-backend --update-env
# Use `pm2_deploy save` as a separate call rather than chaining with &&.
pm2_deploy() {
  require_deploy_user || return 1
  run_as_deploy_user bash -lc "cd '$HP_BACKEND_DIR' && pm2 $*"
}

# Bring the app up from the ecosystem file. Route changes need restart, not reload
# (reload keeps the old workers' route table), so callers pass the action they mean.
#   pm2_ecosystem restart
pm2_ecosystem() {
  local action="${1:-restart}"
  pm2_deploy "$action" deploy/ovh/ecosystem.config.cjs --update-env
}
