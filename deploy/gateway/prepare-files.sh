#!/bin/sh
# Give the onboarding gateway's unprivileged user (default uid 10001, as in its Containerfile and
# deploy/compose.yaml) exactly the hub files it uses, and nothing else. Run it in the hub directory
# (deploy/) as root, after gen-auth.sh NAME --gateway NAME and gen-tls.sh NAME, and again after
# every gen-tls.sh run (gen-auth.sh keeps the owners of the files it replaces).
#
#   sudo ./gateway/prepare-files.sh [--uid UID] [--gid GID] [--identity NAME]
#
# --gid defaults to --uid (as in the image). For the systemd unit pass the account's own group:
#   --uid "$(id -u cpeer-gateway)" --gid "$(id -g cpeer-gateway)"
# With rootless podman, run it through the user namespace so the ids are the container's:
#   podman unshare ./gateway/prepare-files.sh
#
# It also creates onboarding/reload-request (the systemd deployment's reload trigger) with the
# SELinux label of onboarding/ (chcon --reference, only when SELinux is enabled).
#
# Written in place by the gateway: auth.conf, roles.conf, trusted_keys.toml (the containers mount
# these files themselves), enrolled/, pki/enrolled/ and onboarding/. Read only: the CA key, the
# hub's TLS files (its HTTPS certificate) and the gateway identity's own credentials and client
# certificate. Never mounted or chowned: human/, secrets/ of other identities, pki/clients/ keys
# of other identities, observers/, leaves/ and the gen-*.sh scripts.
set -eu
uid=10001
gid=""
id=gateway
while [ "$#" -gt 0 ]; do
  case "$1" in
    --uid) uid="$2"; shift 2 ;;
    --gid) gid="$2"; shift 2 ;;
    --identity) id="$2"; shift 2 ;;
    *) echo "usage: $0 [--uid UID] [--gid GID] [--identity NAME]" >&2; exit 2 ;;
  esac
done
[ -n "$gid" ] || gid="$uid"
case "$uid" in ''|*[!0-9]*) echo "invalid uid: $uid" >&2; exit 2 ;; esac
case "$gid" in ''|*[!0-9]*) echo "invalid gid: $gid" >&2; exit 2 ;; esac
case "$id" in ''|*[!a-z0-9_-]*) echo "invalid identity: $id" >&2; exit 2 ;; esac
[ "$uid" -ne 0 ] && [ "$gid" -ne 0 ] || { echo "the gateway never runs as root" >&2; exit 2; }
for f in auth.conf trusted_keys.toml pki/ca-key.pem tls/ca.pem tls/server-cert.pem tls/server-key.pem \
         "secrets/$id.toml" "pki/clients/$id-cert.pem" "pki/clients/$id-key.pem"; do
  [ -f "$f" ] || { echo "$f is missing: run gen-auth.sh $id --gateway $id and gen-tls.sh $id first" >&2; exit 1; }
done
grep -qx "gateway $id" roles.conf 2>/dev/null || {
  echo "roles.conf has no 'gateway $id' grant: run gen-auth.sh $id --gateway $id" >&2; exit 1; }
command -v setpriv >/dev/null 2>&1 || { echo "setpriv (util-linux) is missing" >&2; exit 1; }
me=$(id -u)
# enrolled/, pki/enrolled/ and onboarding/ belong to the gateway's user, which can put anything in
# them, symlinks and hard links included. Root never follows a path inside them: it handles only the
# directories themselves (real directories in directories the gateway cannot write), and works inside
# them as the gateway's user (setpriv), so a planted link reaches nothing that user cannot already.
mkdir -p enrolled pki/enrolled onboarding
fresh=""
for d in enrolled pki/enrolled onboarding; do
  [ -d "$d" ] && [ ! -L "$d" ] || { echo "$d is not a directory" >&2; exit 1; }
  # Still root's (never given to the gateway): nothing in it was written by the gateway's user, so
  # root can give its entries away (without following links, chown -h). Otherwise leave them alone.
  [ "$(stat -c %u "$d")" = "$me" ] && fresh="$fresh $d"
done
# Contents first, directory last: while a directory is still root's, the gateway's user cannot add,
# remove or swap anything in it (for example a hard link to a root file) between find and chown.
for d in $fresh; do
  find "$d" -mindepth 1 -maxdepth 1 -exec chown -h "$uid:$gid" {} +
done
chown -h "$uid:$gid" auth.conf roles.conf trusted_keys.toml enrolled pki/enrolled onboarding \
  pki/ca-key.pem tls/server-key.pem "secrets/$id.toml" "pki/clients/$id-key.pem"
chmod 700 enrolled onboarding
# Traverse only (no listing) for the gateway's group: it reaches its files in tls/ and pki/ by name.
chgrp "$gid" tls pki
chmod 710 tls pki
chmod 755 pki/enrolled
chmod 600 auth.conf pki/ca-key.pem tls/server-key.pem "secrets/$id.toml" "pki/clients/$id-key.pem"
chmod 644 roles.conf trusted_keys.toml
# The gateway's user chose these names: every byte that is not printable ASCII (escape sequences,
# newlines) is shown as '?' so nothing it wrote reaches root's terminal as control characters. find
# writes to a file first, so a failing find still stops the script (set -e; a pipe would hide it).
# The file lives in the hub directory (root's, which the gateway's user cannot write), never in
# $TMPDIR: it is reopened by path, and a TMPDIR the gateway's user can write (sudo -E) would let it
# swap the file for a link that root then writes through.
listing=$(mktemp -p "$PWD" .prepare-files.XXXXXX)
trap 'rm -f "$listing"' EXIT
for d in enrolled pki/enrolled onboarding; do
  find "$d" -mindepth 1 -maxdepth 1 ! -user "$uid" -print0 > "$listing"
  others=$(LC_ALL=C tr -c '[:print:]\000' '?' < "$listing" | tr '\000' '\n')
  [ -z "$others" ] || printf 'left as they are (not owned by uid %s; check them, e.g. ls -lb):\n%s\n' "$uid" "$others" >&2
done
rm -f "$listing"
trap - EXIT
# The reload trigger of the systemd deployment (cpeer-hub-reload.path watches it; the gateway touches
# it). Created here, never by hand: with SELinux enforcing, a file that arrives with another label
# (copied or moved in, or made by a root shell elsewhere) cannot be watched by the .path unit, and
# writes to it then do nothing, without an error. It gets onboarding/'s own label (chcon only when
# SELinux is enabled). All of it runs as the gateway's user, from inside onboarding/ (no need to
# traverse the hub directory's parents).
selinux=0
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then selinux=1; fi
(cd onboarding && setpriv --reuid="$uid" --regid="$gid" --clear-groups -- env SELINUX="$selinux" sh -c '
  set -eu
  [ -e reload-request ] || [ -L reload-request ] || (set -C; : > reload-request)
  [ -f reload-request ] && [ ! -L reload-request ] || { echo "onboarding/reload-request is not a regular file" >&2; exit 1; }
  chmod 600 reload-request
  if [ "$SELINUX" = 1 ]; then chcon --reference=. reload-request; fi
')
echo "uid $uid (group $gid) owns the gateway's files; nothing else changed" >&2
