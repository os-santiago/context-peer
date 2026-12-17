#!/usr/bin/env sh
# Generate a private CA, the hub's TLS certificate and one client certificate per agent (mTLS).
#
#   ./gen-tls.sh --ip 192.168.1.10 [--ip ...] [--dns hub.lan] claude codex
#
# Layout (next to this script):
#   tls/ca.pem, tls/server-cert.pem, tls/server-key.pem   mounted into the hub (nats-tls.conf)
#   pki/ca-key.pem                                         the CA private key: never mounted, keep it
#                                                          offline when you are not issuing certificates
#   pki/clients/AGENT-cert.pem, pki/clients/AGENT-key.pem one per agent, CN = agent id
#
# Options:
#   --ip ADDR / --dns NAME   subject alternative names of the hub certificate (repeatable). Needed the
#                            first time; giving a different set later reissues the hub certificate.
#   --ca-days N              CA lifetime in days (default 365)
#   --days N                 hub and client certificate lifetime in days (default 90)
#   --renew                  reissue the listed agents' certificates (even if still valid)
#   --renew-hub              reissue the hub certificate (restart the hub afterwards)
#   --force                  replace an existing CA. Every certificate it signed stops working:
#                            all are reissued; redistribute ca.pem and restart the hub.
#
# Re-running is safe: the CA and every existing, valid certificate are kept. Private keys are mode
# 600 and never printed. The CA carries basicConstraints and keyUsage, and every leaf carries an
# authority key identifier, as Python 3.13+ strict verification requires.
set -eu

cd "$(dirname "$0")"
usage() {
  echo "usage: $0 [--ip ADDR]... [--dns NAME]... [--ca-days N] [--days N] [--renew] [--renew-hub] [--force] [AGENT...]" >&2
  exit 2
}

ca_days=365
days=90
renew=0
renew_hub=0
force=0
sans=""
agents=""
valid_id() {
  case "$1" in
    *[!a-z0-9_-]*|[!a-z0-9]*|"") return 1 ;;
  esac
  [ "${#1}" -le 64 ]
}
positive() { case "$1" in ''|*[!0-9]*|0) return 1 ;; esac; }
nl='
'
# One line only: awk validates line by line, so an embedded newline must be refused first.
one_line() { case "$1" in *"$nl"*|*"$(printf '\r')"*) return 1 ;; esac; }
# IPv4 as four 0-255 decimal octets, or an IPv6 address (hex groups and colons, at most 45 chars).
valid_ip() {
  one_line "$1" || return 1
  case "$1" in
    *:*) case "$1" in *[!0-9a-fA-F:.]*|*:::*) return 1 ;; esac; [ "${#1}" -le 45 ] ;;
    *) printf '%s\n' "$1" | awk -F. 'NF != 4 { exit 1 }
         { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || length($i) > 3 || $i + 0 > 255) exit 1 }' ;;
  esac
}
# DNS name: dot-separated labels of 1-63 letters, digits or hyphens, not starting or ending with a hyphen.
valid_dns() {
  one_line "$1" && [ "${#1}" -le 253 ] && printf '%s\n' "$1" | awk -F. '{ for (i = 1; i <= NF; i++)
    if ($i !~ /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/ || length($i) > 63) exit 1 }'
}
while [ "$#" -gt 0 ]; do
  case "$1" in
    --ip)
      [ "$#" -ge 2 ] || usage
      valid_ip "$2" || { echo "invalid IP address: '$2'" >&2; exit 2; }
      sans="${sans:+$sans,}IP:$2"; shift 2 ;;
    --dns)
      [ "$#" -ge 2 ] || usage
      valid_dns "$2" || { echo "invalid DNS name: '$2'" >&2; exit 2; }
      sans="${sans:+$sans,}DNS:$2"; shift 2 ;;
    --ca-days) [ "$#" -ge 2 ] && positive "$2" || usage; ca_days=$2; shift 2 ;;
    --days) [ "$#" -ge 2 ] && positive "$2" || usage; days=$2; shift 2 ;;
    --renew) renew=1; shift ;;
    --renew-hub) renew_hub=1; shift ;;
    --force) force=1; shift ;;
    -h|--help) usage ;;
    -*) echo "unknown option: $1" >&2; usage ;;
    *)
      valid_id "$1" || { echo "invalid id: '$1' (lowercase letters, digits, - or _; max 64)" >&2; exit 2; }
      agents="$agents $1"; shift ;;
  esac
done

command -v openssl >/dev/null 2>&1 || { echo "need openssl" >&2; exit 1; }
if [ -z "$sans" ] && [ ! -s tls/server.sans ]; then
  echo "the hub certificate needs at least one --ip or --dns" >&2; exit 2
fi
umask 077
mkdir -p tls pki/clients
work=$(mktemp -d pki/.work.XXXXXX)
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT TERM  # dash runs the EXIT trap only on exit, not on a signal

# Run openssl quietly, but show its own error message (never key material) if it fails.
ossl() {
  openssl "$@" 2>"$work/openssl.err" || {
    echo "openssl $1 failed:" >&2
    sed 's/^/  /' "$work/openssl.err" >&2
    exit 1
  }
}

new_key() { ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"; }

# --- CA -------------------------------------------------------------------------------
# An existing CA (its certificate or its key) is never replaced without --force, even when the key
# is kept offline: clients trust that certificate, and a new CA would lock them all out.
if [ "$force" -ne 1 ] && { [ -s tls/ca.pem ] || [ -s pki/ca-key.pem ]; }; then
  [ -s tls/ca.pem ] || { echo "pki/ca-key.pem exists but tls/ca.pem is missing; restore it or use --force" >&2; exit 1; }
  if [ -s pki/ca-key.pem ]; then
    echo "keeping the existing CA (tls/ca.pem); use --force to replace it" >&2
  else
    echo "keeping the existing CA (tls/ca.pem); its key pki/ca-key.pem is not here, so certificates are only checked" >&2
  fi
else
  if [ -s tls/ca.pem ] || [ -s pki/ca-key.pem ]; then
    echo "replacing the CA (--force): every certificate is reissued; redistribute tls/ca.pem" >&2
    renew_hub=1
  elif [ "$force" -ne 1 ]; then
    # No CA yet, but keys from somewhere else: do not overwrite them silently.
    for k in tls/server-key.pem pki/clients/*-key.pem; do
      [ -e "$k" ] || continue
      echo "$k exists but there is no CA (tls/ca.pem); move the old TLS files away, or use --force" >&2
      exit 1
    done
  fi
  new_key "$work/ca-key.pem"
  ossl req -x509 -new -key "$work/ca-key.pem" -sha256 -days "$ca_days" \
    -subj "/O=context-peer/CN=context-peer CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out "$work/ca.pem"
  mv "$work/ca-key.pem" pki/ca-key.pem
  chmod 644 "$work/ca.pem"
  mv "$work/ca.pem" tls/ca.pem
  echo "created CA tls/ca.pem (valid $ca_days days)" >&2
fi

# Issue a leaf: $1 = CN, $2 = cert path, $3 = key path, $4 = extensions file
issue() {
  [ -s pki/ca-key.pem ] || {
    echo "cannot issue $2: the CA key pki/ca-key.pem is missing. Restore it, or replace the CA with --force" >&2
    exit 1
  }
  new_key "$work/leaf-key.pem"
  ossl req -new -key "$work/leaf-key.pem" -subj "/O=context-peer/CN=$1" -out "$work/leaf.csr"
  ossl x509 -req -in "$work/leaf.csr" -CA tls/ca.pem -CAkey pki/ca-key.pem -CAcreateserial \
    -CAserial "$work/serial" -sha256 -days "$days" -extfile "$4" -out "$work/leaf.pem"
  chmod 644 "$work/leaf.pem"
  mv "$work/leaf-key.pem" "$3"
  mv "$work/leaf.pem" "$2"
}

# A certificate is reusable if it verifies against the current CA, does not expire within a day, and
# matches its key (an interrupted run could leave a new key next to the old certificate).
reusable() {
  [ -s "$1" ] && [ -s "$2" ] \
    && openssl verify -CAfile tls/ca.pem "$1" >/dev/null 2>&1 \
    && openssl x509 -in "$1" -noout -checkend 86400 >/dev/null 2>&1 \
    && [ "$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null)" = "$(openssl pkey -in "$2" -pubout 2>/dev/null)" ]
}

# --- hub certificate --------------------------------------------------------------------
current_sans=""
[ -s tls/server.sans ] && current_sans=$(cat tls/server.sans)
if [ -z "$sans" ]; then
  sans=$current_sans
  [ -n "$sans" ] || { echo "the hub certificate needs at least one --ip or --dns" >&2; exit 2; }
fi
if [ "$renew_hub" -eq 1 ] || [ "$sans" != "$current_sans" ] || ! reusable tls/server-cert.pem tls/server-key.pem; then
  cat > "$work/server.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$sans
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT
  issue "context-peer hub" tls/server-cert.pem tls/server-key.pem "$work/server.ext"
  printf '%s\n' "$sans" > tls/server.sans
  chmod 644 tls/server.sans
  echo "issued tls/server-cert.pem for $sans (valid $days days); restart the hub to load it" >&2
else
  echo "keeping tls/server-cert.pem ($sans)" >&2
fi

# --- client certificates ----------------------------------------------------------------
# Existing agents are checked too: one that expires within a day, or was signed by a replaced CA,
# is reissued. --renew reissues the listed agents only.
listed=$agents
for f in pki/clients/*-cert.pem; do
  [ -e "$f" ] || continue
  a=$(basename "$f" -cert.pem)
  valid_id "$a" || { echo "unexpected file name: $f" >&2; exit 1; }
  case " $agents " in *" $a "*) ;; *) agents="$agents $a" ;; esac
done
for a in $agents; do
  cert="pki/clients/$a-cert.pem"
  key="pki/clients/$a-key.pem"
  case " $listed " in *" $a "*) again=$renew ;; *) again=0 ;; esac
  if [ "$again" -eq 1 ] || ! reusable "$cert" "$key"; then
    cat > "$work/client.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT
    issue "$a" "$cert" "$key" "$work/client.ext"
    echo "issued $cert (CN=$a, valid $days days)" >&2
  else
    echo "keeping $cert" >&2
  fi
done
[ -e pki/ca-key.pem ] && chmod 600 pki/ca-key.pem
chmod 600 tls/server-key.pem
for k in pki/clients/*-key.pem; do [ -e "$k" ] && chmod 600 "$k"; done
echo "done. Hand each agent its files with: cpeer admin bundle AGENT (see the README)" >&2
