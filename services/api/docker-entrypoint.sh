#!/usr/bin/env sh
set -eu

env_lower=$(printf '%s' "${ENTAS_ENV:-development}" | tr '[:upper:]' '[:lower:]')
secret="${ENTAS_SECRET_KEY:-}"

case "$env_lower" in
  production|prod|staging)
    if [ -z "$secret" ] || [ "${#secret}" -lt 32 ]; then
      echo "ERROR: ENTAS_SECRET_KEY (>= 32 chars) must be set when ENTAS_ENV=$env_lower." >&2
      exit 1
    fi
    case "$secret" in
      CHANGE_ME*|dev-only-*|replace-*)
        echo "ERROR: ENTAS_SECRET_KEY cannot use a placeholder value in $env_lower." >&2
        exit 1
        ;;
    esac
    ;;
  *)
    is_placeholder=0
    case "$secret" in
      ""|CHANGE_ME*|dev-only-*|replace-*)
        is_placeholder=1
        ;;
    esac
    if [ "$is_placeholder" -eq 1 ]; then
      ENTAS_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
      export ENTAS_SECRET_KEY
      echo "INFO: Generated ephemeral ENTAS_SECRET_KEY for local development container."
    elif [ "${#secret}" -lt 32 ]; then
      echo "ERROR: ENTAS_SECRET_KEY must be at least 32 characters." >&2
      exit 1
    fi
    ;;
esac

python -m app.cli migrate --timeout "${ENTAS_DB_WAIT_TIMEOUT:-45}"
exec "$@"
