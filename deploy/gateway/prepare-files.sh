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
mkdir -p enrolled pki/enrolled onboarding
# The reload trigger of the systemd deployment (cpeer-hub-reload.path watches it; the gateway touches
# it). Created here, never by hand: with SELinux enforcing, a file that arrives with another label
# (copied or moved in, or made by a root shell elsewhere) cannot be watched by the .path unit, and
# writes to it then do nothing, without an error. It gets onboarding/'s own label; without SELinux
# this is a no-op.
[ -e onboarding/reload-request ] || [ -L onboarding/reload-request ] || : > onboarding/reload-request
[ -f onboarding/reload-request ] && [ ! -L onboarding/reload-request ] || {
  echo "onboarding/reload-request is not a regular file" >&2; exit 1; }
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
  chcon --reference=onboarding onboarding/reload-request
fi
chown "$uid:$gid" auth.conf roles.conf trusted_keys.toml enrolled pki/enrolled onboarding \
  pki/ca-key.pem tls/server-key.pem "secrets/$id.toml" "pki/clients/$id-key.pem"
chmod 700 enrolled onboarding
# Traverse only (no listing) for the gateway's group: it reaches its files in tls/ and pki/ by name.
chgrp "$gid" tls pki
chmod 710 tls pki
chmod 755 pki/enrolled
chmod 600 auth.conf pki/ca-key.pem tls/server-key.pem "secrets/$id.toml" "pki/clients/$id-key.pem" \
  onboarding/reload-request
chmod 644 roles.conf trusted_keys.toml
for f in enrolled/* onboarding/* onboarding/.lock pki/enrolled/*; do
  [ ! -e "$f" ] || chown "$uid:$gid" "$f"
done
echo "uid $uid (group $gid) owns the gateway's files; nothing else changed" >&2
