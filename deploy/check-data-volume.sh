#!/bin/sh
# Refuse to start the hub on the wrong data volume (docs/onboarding.md, "Data volume").
#
#   ./check-data-volume.sh [VOLUME]      # default: $CPEER_DATA_VOLUME, else cpeer-data
#
# Passes when VOLUME exists, or when no context-peer data volume exists at all (a new hub). Fails
# when VOLUME is missing but another *cpeer-data volume exists: the hub's streams are most likely
# there (a hub first started by an older compose file uses PROJECT_cpeer-data), and starting it now
# would create VOLUME empty and serve nothing of them. Run it before compose and podman run; the
# quadlet runs it as ExecStartPre. CPEER_ENGINE picks podman (default) or docker.
set -eu
volume="${1:-${CPEER_DATA_VOLUME:-cpeer-data}}"
engine="${CPEER_ENGINE:-podman}"
case "$volume" in ''|*[!A-Za-z0-9_.-]*) echo "invalid volume name: $volume" >&2; exit 2 ;; esac
names=$("$engine" volume ls --format '{{.Name}}')
if printf '%s\n' "$names" | grep -qx -- "$volume"; then
  exit 0
fi
others=$(printf '%s\n' "$names" | grep -- 'cpeer-data$' || true)
if [ -n "$others" ]; then
  {
    echo "data volume '$volume' does not exist, but these do:"
    printf '  %s\n' $others
    echo "The hub's streams are most likely in one of them. Use that name: CPEER_DATA_VOLUME=NAME"
    echo "(compose: in deploy/.env), -v NAME:/data (podman run) or Volume=NAME:/data (quadlet)."
    echo "Only for a deliberately new, empty hub: $engine volume create $volume"
  } >&2
  exit 1
fi
echo "no context-peer data volume yet: '$volume' will be created for a new hub" >&2
