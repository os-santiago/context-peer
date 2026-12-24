#!/bin/sh
# Refuse to start the hub on the wrong data volume (docs/onboarding.md, "Data volume").
#
#   ./check-data-volume.sh [--ignore NAME]... [VOLUME]   # default: $CPEER_DATA_VOLUME, else cpeer-data
#
# A context-peer data volume is any volume whose name contains "cpeer-data": cpeer-data (the README's
# podman run), PROJECT_cpeer-data (a hub first started by an older compose file) and renamed copies
# such as cpeer-data-old. Names are compared as fixed strings, never as patterns.
#
# Passes when VOLUME exists and is the only context-peer data volume, or when none exists at all (a
# new hub). Fails when VOLUME is missing but another data volume exists (the hub's streams are most
# likely there, and starting now would create VOLUME empty and serve nothing of them), and when
# VOLUME exists next to another data volume (it may be an empty one created by mistake, with the
# streams in the other). --ignore NAME declares a data volume that is known not to be the hub's (a
# backup, for example): repeat it for each. Run it before compose and podman run; the quadlet runs
# it as ExecStartPre. CPEER_ENGINE picks podman (default) or docker.
set -eu
valid() {
  case "$1" in ''|*[!A-Za-z0-9_.-]*) echo "invalid volume name: $1" >&2; exit 2 ;; esac
}
ignored=""
volume=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --ignore) [ "$#" -ge 2 ] || { echo "--ignore needs a volume name" >&2; exit 2; }
              valid "$2"; ignored="$ignored$2
"; shift 2 ;;
    -*) echo "usage: $0 [--ignore NAME]... [VOLUME]" >&2; exit 2 ;;
    *) [ -z "$volume" ] || { echo "usage: $0 [--ignore NAME]... [VOLUME]" >&2; exit 2; }
       volume="$1"; shift ;;
  esac
done
volume="${volume:-${CPEER_DATA_VOLUME:-cpeer-data}}"
engine="${CPEER_ENGINE:-podman}"
valid "$volume"
if printf '%s' "$ignored" | grep -Fqx -- "$volume"; then
  echo "$volume is both the data volume and ignored" >&2; exit 2
fi
names=$("$engine" volume ls --format '{{.Name}}')
# The other data volumes: every name containing cpeer-data, except VOLUME and the ignored ones.
others=$(printf '%s\n' "$names" | grep -F -- 'cpeer-data' | while IFS= read -r n; do
  [ "$n" != "$volume" ] || continue
  if printf '%s' "$ignored" | grep -Fqx -- "$n"; then continue; fi
  printf '%s\n' "$n"
done)
if printf '%s\n' "$names" | grep -Fqx -- "$volume"; then
  [ -n "$others" ] || exit 0
  {
    echo "data volume '$volume' exists, but so do these context-peer data volumes:"
    printf '%s\n' "$others" | sed 's/^/  /'
    echo "One of them may hold the hub's streams while '$volume' is an empty one. Check which volume"
    echo "the hub used last; if it is '$volume', pass each of the others with --ignore NAME (quadlet:"
    echo "on its ExecStartPre= line), or remove the ones that are not needed."
  } >&2
  exit 1
fi
if [ -n "$others" ]; then
  {
    echo "data volume '$volume' does not exist, but these do:"
    printf '%s\n' "$others" | sed 's/^/  /'
    echo "The hub's streams are most likely in one of them. Use that name: CPEER_DATA_VOLUME=NAME"
    echo "(compose: in deploy/.env), -v NAME:/data (podman run) or Volume=NAME:/data (quadlet)."
    echo "Only for a deliberately new, empty hub: $engine volume create $volume"
  } >&2
  exit 1
fi
echo "no context-peer data volume yet: '$volume' will be created for a new hub" >&2
