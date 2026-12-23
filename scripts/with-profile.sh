#!/usr/bin/env bash
# with-profile.sh <profile> [command...]
#   With a command: source profiles/<profile>.env, then exec the command so the
#   session throttle, tool rates, UA tag and proxy all take effect.
#   Without a command: print `export VAR=...` lines for:  eval "$(... <profile>)"
set -euo pipefail

[ "$#" -ge 1 ] || { echo "usage: with-profile.sh <profile> [command...]" >&2; exit 2; }
prof="$1"; shift
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
env_file="$root/profiles/$prof.env"
[ -f "$env_file" ] || { echo "no such profile: $env_file" >&2; exit 2; }

if [ "$#" -ge 1 ]; then
  set -a; . "$env_file"; set +a
  echo "[profile] $prof active (rate=${BH_RATE_MIN:-unset}/min, tag='${BH_UA_TAG:-}', proxy=${BH_PROXY:-unset}, rules=${BH_RULES:-none})" >&2
  exec "$@"
else
  while IFS= read -r line; do
    case "$line" in ''|\#*) continue ;; esac
    printf 'export %s\n' "$line"
  done < "$env_file"
fi
