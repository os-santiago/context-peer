#!/usr/bin/env sh
# Generate deploy/auth.conf (hub side), client credentials files and deploy/trusted_keys.toml.
#
#   ./gen-auth.sh claude codex
#
# * auth.conf holds only bcrypt hashes. Plaintext passwords exist only in the client
#   credentials files (mode 600): agents in deploy/secrets/<agent>.toml, the operator in
#   $CPEER_HUMAN_DIR/human.toml (default deploy/human/), kept apart from agent secrets.
#   Copy each file to its owner over a secure channel. Passwords are never printed.
# * Every user may connect only as a client (allowed_connection_types STANDARD): never as a leaf
#   node, a websocket or MQTT client.
# * The `human` user is the operator: the only identity whose messages may carry approval
#   meaning, the only one that may write <project>.context, and the only one that may
#   create the stream, buckets and inbox consumers (`cpeer admin provision`). Run it
#   under a different Unix user or machine than any agent, so no agent can read its file.
# * Every user may publish messages only as itself (cpeer.msg.*.*.<user>.<to>; also the
#   format-1 cpeer.msg.*.*.<user> until --no-legacy-subjects), receive replies
#   only on _INBOX_<user>.>, read and ack only its own inbox consumer, and write only its
#   own presence, handoff and decision keys, plus <project>.environment.
# * Every identity also gets an Ed25519 signing key (`signing_key` in its credentials file).
#   Messages and documents are signed with it and verified by every reader against
#   trusted_keys.toml, the list of public keys. Distribute trusted_keys.toml to every client out
#   of band (it is public, but its integrity matters): clients must never take keys from the hub.
# * Existing passwords and keys are kept, so re-running with an extra name adds that user without
#   rotating the others.
# * Observers (./gen-auth.sh --observer tiamos): read-only identities for dashboards. They may only
#   send read requests to the JetStream API of the context-peer streams (stream info, direct get,
#   message get, queue list, inbox info) and receive replies on _INBOX_<name>.>. No message
#   publish, KV write, consumer creation or pulls. They have no inbox or signing key and
#   are not in trusted_keys.toml.
#   Their credentials are in observers/<name>.toml (user and password only).
# * Work queue (cpeer task / cpeer worker): every agent may write signed issue claims
#   ($KV.CPEER_CLAIMS.<project>.<issue>) and list the queue consumers. Further rights are granted
#   per project and kept in roles.conf (not secret), so later runs keep them:
#     --worker NAME:PROJECT:ROLE  NAME may pull, heartbeat, ack and dead-letter PROJECT's ROLE tasks
#                                 (ROLE: developer, reviewer or auditor) and write that role's task
#                                 records ($KV.CPEER_DONE.<project>.<role>.>, write-once);
#     --submitter NAME:PROJECT    NAME may submit tasks for PROJECT (human may for every project).
#     --gateway NAME              NAME is the onboarding gateway's identity (cpeer gateway): it may
#                                 only write its signed enrollment audit entries
#                                 ($KV.CPEER_LOG.<project>.enrollment.*.*.NAME). No messages, no
#                                 consumers: human creates enrolled agents' inboxes.
#   To revoke a grant, delete its line from roles.conf and rerun. Workers still verify every task's
#   signature and submitter: these permissions are defence in depth, not identity.
# * Enrolled identities (cpeer gateway, docs/onboarding.md): enrolled/NAME.toml holds the bcrypt hash
#   of a password the agent chose and, for an agent, its public signing key. They are kept on every
#   run like the others, without any plaintext password or seed on the hub. Revoke one with
#   cpeer admin enrollments revoke NAME.
#
# bcrypt hashing uses `htpasswd` (apache2-utils / httpd-tools) when installed, otherwise
# the official httpd image through podman or docker. Public keys are derived with `openssl`.
set -eu

cd "$(dirname "$0")"
usage() {
  echo "usage: $0 AGENT... [--observer NAME]... [--worker NAME:PROJECT:ROLE]... [--submitter NAME:PROJECT]..." >&2
  echo "       [--gateway NAME] [--no-legacy-subjects]" >&2
  exit 2
}
[ "$#" -ge 1 ] || usage

HTTPD_IMAGE="docker.io/library/httpd:2.4.72-alpine@sha256:5f1037c652aeef1cba075073b478cccb3427c3926acf939f838f3eba33425b34"
HUMAN_DIR="${CPEER_HUMAN_DIR:-human}"
# An existing installation (auth.conf present) must reuse the operator's credential. If it was
# moved away, as recommended, regenerating it would lock the operator out: stop instead.
if [ -s auth.conf ] && [ ! -s "$HUMAN_DIR/human.toml" ]; then
  echo "auth.conf exists but $HUMAN_DIR/human.toml does not. Point CPEER_HUMAN_DIR at the directory" >&2
  echo "that holds the operator's existing human.toml (keep it outside the agents' reach) and rerun;" >&2
  echo "to really start over, remove auth.conf first." >&2
  exit 1
fi
umask 077
# The onboarding gateway changes auth.conf, roles.conf and trusted_keys.toml under the exclusive
# lock onboarding/.lock. Hold the same lock from reading those files to installing the new ones, so
# an enrollment committed meanwhile is never overwritten by an older snapshot. Once onboarding/
# exists (prepare-files.sh gives it to the gateway's user), this needs root: fail rather than run
# unlocked.
if [ -e onboarding ] || [ -L onboarding ]; then
  lock_fail() {
    echo "onboarding/ exists (the onboarding gateway is set up) but $1." >&2
    echo "Run gen-auth.sh as root (sudo ./gen-auth.sh ...) with flock (util-linux) installed." >&2
    exit 1
  }
  [ -d onboarding ] && [ ! -L onboarding ] || lock_fail "it is not a directory"
  [ -x onboarding ] && [ -w onboarding ] || lock_fail "this user cannot use it"
  command -v flock >/dev/null 2>&1 || lock_fail "flock is not installed"
  if [ ! -e onboarding/.lock ] && [ ! -L onboarding/.lock ]; then
    # The gateway has not run yet. Create the lock for the directory's owner (the gateway user).
    [ "$(id -u)" = 0 ] || lock_fail "onboarding/.lock is missing"
    ( umask 077; : >> onboarding/.lock ) && chown --reference=onboarding onboarding/.lock \
      || lock_fail "onboarding/.lock cannot be created"
  fi
  [ -f onboarding/.lock ] && [ -w onboarding/.lock ] || lock_fail "onboarding/.lock cannot be opened"
  exec 9>>onboarding/.lock
  flock 9
  gateway_lock=1
fi
mkdir -p secrets observers "$HUMAN_DIR"

valid_id() {
  case "$1" in
    *[!a-z0-9_-]*|[!a-z0-9]*|"") return 1 ;;
  esac
  [ "${#1}" -le 64 ]
}

# Agents: those with existing credentials, then the arguments. All names are validated,
# including file names already in secrets/.
agents=""
add_agent() {
  valid_id "$1" || { echo "invalid id: '$1' (lowercase letters, digits, - or _; max 64)" >&2; exit 2; }
  [ "$1" != "human" ] || { echo "'human' is reserved for the operator; it is always generated" >&2; exit 2; }
  case " $agents " in *" $1 "*) ;; *) agents="$agents $1" ;; esac
}
# Format-1 message subjects (cpeer.msg.<p>.<t>.<from>) stay publishable until the operator ends the
# migration to per-recipient subjects (cpeer admin migrate --finish) and reruns with
# --no-legacy-subjects. Pass that flag on every later run.
legacy_subjects=1
observers=""
add_observer() {
  valid_id "$1" || { echo "invalid id: '$1' (lowercase letters, digits, - or _; max 64)" >&2; exit 2; }
  [ "$1" != "human" ] || { echo "'human' is reserved for the operator" >&2; exit 2; }
  case " $observers " in *" $1 "*) ;; *) observers="$observers $1" ;; esac
}
# Work-queue grants: one line each, "worker NAME PROJECT ROLE" or "submitter NAME PROJECT".
grants=""
valid_project() {
  case "$1" in
    *[!A-Za-z0-9_-]*|[!A-Za-z0-9]*|""|dlq) return 1 ;;
  esac
  [ "${#1}" -le 128 ]
}
add_grant() {
  # $1 = worker|submitter|gateway, $2 = name, $3 = project, $4 = role (worker only)
  valid_id "$2" || { echo "invalid id in a $1 grant: '$2'" >&2; exit 2; }
  [ "$2" != "human" ] || { echo "'human' needs no $1 grant" >&2; exit 2; }
  if [ "$1" = gateway ]; then
    line="gateway $2"
    case "
$grants
" in *"
$line
"*) ;; *) grants="${grants:+$grants
}$line" ;; esac
    return 0
  fi
  valid_project "$3" || { echo "invalid project in a $1 grant: '$3' (letters, digits, - or _; not 'dlq')" >&2; exit 2; }
  if [ "$1" = worker ]; then
    case "$4" in developer|reviewer|auditor) ;; *) echo "invalid role in a worker grant: '$4' (developer, reviewer or auditor)" >&2; exit 2 ;; esac
    line="worker $2 $3 $4"
  else
    line="submitter $2 $3"
  fi
  case "
$grants
" in *"
$line
"*) ;; *) grants="${grants:+$grants
}$line" ;; esac
}
load_roles() {
  # In a function: `set --` must not replace the script's own arguments.
  set -f  # no globbing while splitting lines
  while IFS= read -r rline || [ -n "$rline" ]; do
    case "$rline" in ''|'#'*) continue ;; esac
    # shellcheck disable=SC2086 # split on purpose; every field is validated by add_grant
    set -- $rline
    case "$1:$#" in
      worker:4) add_grant worker "$2" "$3" "$4" ;;
      submitter:3) add_grant submitter "$2" "$3" ;;
      gateway:2) add_grant gateway "$2" ;;
      *) echo "roles.conf: invalid line: $rline" >&2; exit 2 ;;
    esac
  done < roles.conf
  set +f
}
[ ! -f roles.conf ] || load_roles
for f in secrets/*.toml; do
  [ -e "$f" ] || continue
  add_agent "$(basename "$f" .toml)"
done
for f in observers/*.toml; do
  [ -e "$f" ] || continue
  add_observer "$(basename "$f" .toml)"
done
# Enrolled identities: a bcrypt hash and (agents) a public key only. A name may have one source.
enrolled_field() {
  # $1 = file, $2 = key: the value of a line written exactly as `key = "value"`.
  sed -n "s/^$2 = \"\\(.*\\)\"\$/\\1/p" "$1"
}
for f in enrolled/*.toml; do
  [ -e "$f" ] || continue
  e=$(basename "$f" .toml)
  valid_id "$e" || { echo "unexpected file name: $f" >&2; exit 1; }
  if [ -e "secrets/$e.toml" ] || [ -e "observers/$e.toml" ]; then
    echo "$e is enrolled and also has secrets/ or observers/ credentials; keep one" >&2; exit 1
  fi
  [ "$(enrolled_field "$f" user)" = "$e" ] || { echo "$f is not for '$e'" >&2; exit 1; }
  case "$(enrolled_field "$f" kind)" in
    agent) add_agent "$e" ;;
    observer) add_observer "$e" ;;
    *) echo "$f: kind must be agent or observer" >&2; exit 1 ;;
  esac
done
while [ "$#" -gt 0 ]; do
  case "$1" in
    --observer) [ "$#" -ge 2 ] || usage; add_observer "$2"; shift 2 ;;
    --no-legacy-subjects) legacy_subjects=""; shift ;;
    --gateway) [ "$#" -ge 2 ] || usage; add_grant gateway "$2"; shift 2 ;;
    --worker)
      [ "$#" -ge 2 ] || usage
      IFS=: read -r w_name w_project w_role w_rest <<EOF_GRANT
$2
EOF_GRANT
      [ -z "$w_rest" ] || { echo "invalid --worker '$2' (NAME:PROJECT:ROLE)" >&2; exit 2; }
      add_grant worker "$w_name" "$w_project" "$w_role"; shift 2 ;;
    --submitter)
      [ "$#" -ge 2 ] || usage
      IFS=: read -r w_name w_project w_rest <<EOF_GRANT
$2
EOF_GRANT
      [ -z "$w_rest" ] || { echo "invalid --submitter '$2' (NAME:PROJECT)" >&2; exit 2; }
      add_grant submitter "$w_name" "$w_project"; shift 2 ;;
    -*) echo "unknown option: $1" >&2; usage ;;
    *) add_agent "$1"; shift ;;
  esac
done
for o in $observers; do
  case " $agents " in *" $o "*) echo "'$o' cannot be both an agent and an observer" >&2; exit 2 ;; esac
done
if [ -n "$grants" ]; then
  printf '%s\n' "$grants" | while read -r _ g_name _; do
    case " $agents " in
      *" $g_name "*) ;;
      *) echo "'$g_name' has a work-queue grant but is not an agent (name it as an agent too)" >&2; exit 2 ;;
    esac
  done || exit 2
fi

gen_password() {
  # 32 random bytes, URL-safe, no quotes or backslashes.
  head -c 32 /dev/urandom | base64 | tr -d '\n/+=' | cut -c1-40
}

if command -v htpasswd >/dev/null 2>&1; then
  hasher="htpasswd"
elif command -v podman >/dev/null 2>&1; then
  hasher="podman run --rm -i $HTTPD_IMAGE htpasswd"
elif command -v docker >/dev/null 2>&1; then
  hasher="docker run --rm -i $HTTPD_IMAGE htpasswd"
else
  echo "need htpasswd, podman or docker to hash passwords" >&2; exit 1
fi

command -v openssl >/dev/null 2>&1 || { echo "need openssl to derive public keys" >&2; exit 1; }

public_key() {
  # Raw 32-byte Ed25519 seed (base64) -> raw public key (base64). The seed is wrapped in the fixed
  # PKCS#8 prefix and streamed to openssl through a pipe; it never touches a command line or disk.
  { printf '\060\056\002\001\000\060\005\006\003\053\145\160\004\042\004\040'
    printf '%s' "$1" | base64 -d; } | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | base64
}

trusted="trusted_keys.toml.tmp"
printf '# context-peer trusted keys (public). Distribute to every client out of band.\n' > "$trusted"

bcrypt() {
  # The password goes through stdin (-i), never on a command line.
  printf '%s' "$1" | $hasher -niBC 11 user | sed -n 's/^user://p' | tr -d '\r'
}

enrolled_hash() {
  # The stored bcrypt hash of enrolled file $1, checked so nothing else reaches auth.conf.
  h=$(enrolled_field "$1" password_hash)
  case "$h" in
    '$2'[aby]'$'[0-9][0-9]'$'*) ;;
    *) echo "$1: invalid password_hash" >&2; exit 1 ;;
  esac
  case "$h" in *[!./A-Za-z0-9\$]*) echo "$1: invalid password_hash" >&2; exit 1 ;; esac
  [ "${#h}" -eq 60 ] || { echo "$1: invalid password_hash" >&2; exit 1; }
  printf '%s' "$h"
}

user_block() {
  # $1 = user, $2 = credentials file, $3 = extra publish permissions (operator only)
  u="$1"; creds="$2"
  if [ -e "enrolled/$u.toml" ]; then
    # Enrolled agent: its own public key and the hash of the password it chose.
    hash=$(enrolled_hash "enrolled/$u.toml") || exit 1
    pub=$(enrolled_field "enrolled/$u.toml" public_key)
    case "$pub" in
      ed25519:*) pub=${pub#ed25519:} ;;
      *) echo "enrolled/$u.toml: invalid public_key" >&2; exit 1 ;;
    esac
    case "$pub" in *[!A-Za-z0-9+/=]*) echo "enrolled/$u.toml: invalid public_key" >&2; exit 1 ;; esac
    [ "${#pub}" -eq 44 ] || { echo "enrolled/$u.toml: invalid public_key" >&2; exit 1; }
  else
    if [ ! -s "$creds" ]; then
      printf 'user = "%s"\npassword = "%s"\n' "$u" "$(gen_password)" > "$creds"
      echo "created $creds" >&2
    fi
    pass=$(sed -n 's/^password = "\(.*\)"$/\1/p' "$creds")
    [ -n "$pass" ] || { echo "cannot read password from $creds" >&2; exit 1; }
    if ! grep -q '^signing_key = ' "$creds"; then
      printf 'signing_key = "%s"\n' "$(head -c 32 /dev/urandom | base64)" >> "$creds"
    fi
    seed=$(sed -n 's/^signing_key = "\(.*\)"$/\1/p' "$creds")
    pub=$(public_key "$seed")
    [ "${#pub}" -eq 44 ] || { echo "cannot derive the public key of $u" >&2; exit 1; }
    hash=$(bcrypt "$pass")
    case "$hash" in
      '$2'*) ;;
      *) echo "bcrypt hashing failed for $u" >&2; exit 1 ;;
    esac
  fi
  printf '%s = "ed25519:%s"\n' "$u" "$pub" >> "$trusted"
  if is_gateway "$u"; then
    gateway_block "$u" "$hash"
    return 0
  fi
  legacy_allow=""
  [ -z "$legacy_subjects" ] || legacy_allow=" \"cpeer.msg.*.*.$u\","
  queue_allow=$(queue_grants "$u")
  cat <<CONF
    {
      user: "$u"
      password: "$hash"
      allowed_connection_types: ["STANDARD"]
      permissions: {
        publish: {
          # Allow-list only. No consumer creation (a consumer's delivery subject is not checked
          # against publish permissions), no deletes or purges, nothing of other users.
          allow: [
            "cpeer.msg.*.*.$u.*",$legacy_allow
            "\$JS.API.INFO", "\$JS.API.STREAM.INFO.*", "\$JS.API.STREAM.MSG.GET.*", "\$JS.API.DIRECT.GET.>",
            "\$JS.API.CONSUMER.INFO.CPEER_MSG.inbox-$u",
            "\$JS.API.CONSUMER.MSG.NEXT.CPEER_MSG.inbox-$u",
            "\$JS.ACK.CPEER_MSG.inbox-$u.>",
            "\$KV.CPEER_PRESENCE.$u",
            "\$KV.CPEER_CTX.*.environment", "\$KV.CPEER_CTXV.*.environment.$u",
            "\$KV.CPEER_LOG.*.handoff.*.$u", "\$KV.CPEER_LOG.*.decision.*.*.$u",
            "\$KV.CPEER_CLAIMS.*.*", "\$JS.API.CONSUMER.LIST.CPEER_TASKS"$queue_allow$3
          ]
        }
        subscribe: { allow: ["_INBOX_$u.>"] }
      }
    }
CONF
}

is_gateway() {
  printf '%s\n' "$grants" | grep -qx "gateway $1"
}

gateway_block() {
  # The onboarding gateway (cpeer gateway): it may only write its own signed enrollment audit
  # entries. No messages, no consumers (a consumer can deliver anything to any subject), no
  # context, presence or claims: it reads nothing but the log bucket's stream info.
  cat <<CONF
    {
      user: "$1"
      password: "$2"
      allowed_connection_types: ["STANDARD"]
      permissions: {
        publish: {
          allow: [
            "\$JS.API.INFO", "\$JS.API.STREAM.INFO.KV_CPEER_LOG",
            "\$KV.CPEER_LOG.*.enrollment.*.*.$1"
          ]
        }
        subscribe: { allow: ["_INBOX_$1.>"] }
      }
    }
CONF
}

queue_grants() {
  # Extra allow-list entries of user $1 from its work-queue grants (each starts with a comma).
  [ -n "$grants" ] || return 0
  printf '%s\n' "$grants" | while read -r kind name project role; do
    [ "$name" = "$1" ] || continue
    if [ "$kind" = gateway ]; then
      continue  # its own block (gateway_block)
    elif [ "$kind" = worker ]; then
      c="tasks-$project-$role"
      printf ',\n            "$JS.API.CONSUMER.INFO.CPEER_TASKS.%s", "$JS.API.CONSUMER.MSG.NEXT.CPEER_TASKS.%s",' "$c" "$c"
      printf '\n            "$JS.ACK.CPEER_TASKS.%s.>", "cpeer.tasks.dlq.%s.%s", "$KV.CPEER_DONE.%s.%s.>"' \
        "$c" "$project" "$role" "$project" "$role"
    else
      printf ',\n            "cpeer.tasks.%s.*"' "$project"
    fi
  done
}

# Read-only: the JetStream API requests that read the context-peer streams, and replies.
# Same subjects the client uses: STREAM.INFO (KV key lists, bucket binding), DIRECT.GET.<stream>.>
# (KV gets), STREAM.MSG.GET (messages and history by sequence). Nothing else.
# An observer's file may hold only user and password. With python3 (3.11+) the file is parsed as
# TOML, so every spelling of a key counts (bare, quoted, escaped like "signing\u005fkey"). Without
# it, every line must be exactly as this script writes it.
observer_keys_ok() {
  if python3 -c 'import tomllib' 2>/dev/null; then
    status=0
    python3 - "$1" <<'PY' || status=$?
import sys, tomllib
try:
    with open(sys.argv[1], "rb") as fh:
        keys = set(tomllib.load(fh))
except (OSError, tomllib.TOMLDecodeError):
    sys.exit(3)
sys.exit(2 if "signing_key" in keys else (0 if keys <= {"user", "password"} else 4))
PY
  elif grep -Evq '^(user|password) = "[^"\\]*"$' "$1"; then
    status=4
  else
    status=0
  fi
  case "$status" in
    0) ;;
    2) echo "$1 has a signing_key; observers never sign. Remove that line and rerun" >&2; exit 1 ;;
    3) echo "$1 is not valid TOML" >&2; exit 1 ;;
    *) echo "$1 may hold only user and password; remove anything else and rerun" >&2; exit 1 ;;
  esac
}

# NATS wildcards match whole tokens only. Enumerate inboxes so replication consumers stay private.
observer_inboxes() {
  for identity in human $agents; do
    ! is_gateway "$identity" || continue  # no inbox
    printf ',\n            "$JS.API.CONSUMER.INFO.CPEER_MSG.inbox-%s"' "$identity"
  done
}

observer_block() {
  o="$1"; creds="observers/$o.toml"
  if [ -e "enrolled/$o.toml" ]; then
    hash=$(enrolled_hash "enrolled/$o.toml") || exit 1
    if [ -n "$(enrolled_field "enrolled/$o.toml" public_key)" ]; then
      echo "enrolled/$o.toml: an observer has no signing key" >&2; exit 1
    fi
  else
    if [ ! -s "$creds" ]; then
      printf 'user = "%s"\npassword = "%s"\n' "$o" "$(gen_password)" > "$creds"
      echo "created $creds" >&2
    fi
    observer_keys_ok "$creds"
    pass=$(sed -n 's/^password = "\(.*\)"$/\1/p' "$creds")
    [ -n "$pass" ] || { echo "cannot read password from $creds" >&2; exit 1; }
    hash=$(bcrypt "$pass")
    case "$hash" in
      '$2'*) ;;
      *) echo "bcrypt hashing failed for $o" >&2; exit 1 ;;
    esac
  fi
  cat <<CONF
    {
      user: "$o"
      password: "$hash"
      allowed_connection_types: ["STANDARD"]
      permissions: {
        publish: {
          # Observer: read requests to the JetStream API of the context-peer streams only.
          allow: [
            "\$JS.API.STREAM.INFO.CPEER_MSG", "\$JS.API.STREAM.INFO.KV_CPEER_PRESENCE",
            "\$JS.API.STREAM.INFO.KV_CPEER_LOG", "\$JS.API.STREAM.INFO.KV_CPEER_CTX",
            "\$JS.API.STREAM.INFO.KV_CPEER_CTXV",
            "\$JS.API.DIRECT.GET.CPEER_MSG", "\$JS.API.DIRECT.GET.CPEER_MSG.>",
            "\$JS.API.DIRECT.GET.KV_CPEER_PRESENCE", "\$JS.API.DIRECT.GET.KV_CPEER_PRESENCE.>",
            "\$JS.API.DIRECT.GET.KV_CPEER_LOG", "\$JS.API.DIRECT.GET.KV_CPEER_LOG.>",
            "\$JS.API.DIRECT.GET.KV_CPEER_CTX", "\$JS.API.DIRECT.GET.KV_CPEER_CTX.>",
            "\$JS.API.DIRECT.GET.KV_CPEER_CTXV", "\$JS.API.DIRECT.GET.KV_CPEER_CTXV.>",
            "\$JS.API.STREAM.MSG.GET.CPEER_MSG", "\$JS.API.STREAM.MSG.GET.KV_CPEER_PRESENCE",
            "\$JS.API.STREAM.MSG.GET.KV_CPEER_LOG", "\$JS.API.STREAM.MSG.GET.KV_CPEER_CTX",
            "\$JS.API.STREAM.MSG.GET.KV_CPEER_CTXV",
            "\$JS.API.STREAM.INFO.CPEER_TASKS", "\$JS.API.STREAM.INFO.CPEER_TASKS_DLQ",
            "\$JS.API.STREAM.INFO.KV_CPEER_CLAIMS",
            "\$JS.API.DIRECT.GET.CPEER_TASKS", "\$JS.API.DIRECT.GET.CPEER_TASKS.>",
            "\$JS.API.DIRECT.GET.CPEER_TASKS_DLQ", "\$JS.API.DIRECT.GET.CPEER_TASKS_DLQ.>",
            "\$JS.API.DIRECT.GET.KV_CPEER_CLAIMS", "\$JS.API.DIRECT.GET.KV_CPEER_CLAIMS.>",
            "\$JS.API.STREAM.MSG.GET.CPEER_TASKS", "\$JS.API.STREAM.MSG.GET.CPEER_TASKS_DLQ",
            "\$JS.API.STREAM.MSG.GET.KV_CPEER_CLAIMS", "\$JS.API.CONSUMER.LIST.CPEER_TASKS"$(observer_inboxes)
          ]
        }
        subscribe: { allow: ["_INBOX_$o.>"] }
      }
    }
CONF
}

HUMAN_EXTRA=',
            "$KV.CPEER_CTX.*.context", "$KV.CPEER_CTXV.*.context.human",
            "$JS.API.STREAM.CREATE.CPEER_MSG", "$JS.API.STREAM.CREATE.KV_CPEER_CTX",
            "$JS.API.STREAM.CREATE.KV_CPEER_CTXV",
            "$JS.API.STREAM.CREATE.KV_CPEER_LOG",
            "$JS.API.STREAM.CREATE.KV_CPEER_PRESENCE",
            "$JS.API.CONSUMER.DURABLE.CREATE.CPEER_MSG.*", "$JS.API.CONSUMER.INFO.CPEER_MSG.*",
            "$JS.API.CONSUMER.DELETE.CPEER_MSG.*",
            "$JS.API.STREAM.UPDATE.CPEER_MSG", "$JS.API.CONSUMER.LIST.CPEER_MSG",
            "cpeer.tasks.*.*",
            "$JS.API.STREAM.CREATE.CPEER_TASKS", "$JS.API.STREAM.CREATE.CPEER_TASKS_DLQ",
            "$JS.API.STREAM.CREATE.KV_CPEER_CLAIMS", "$JS.API.STREAM.CREATE.KV_CPEER_DONE",
            "$JS.API.STREAM.UPDATE.CPEER_TASKS", "$JS.API.STREAM.UPDATE.CPEER_TASKS_DLQ",
            "$JS.API.CONSUMER.DURABLE.CREATE.CPEER_TASKS.*", "$JS.API.CONSUMER.INFO.CPEER_TASKS.*"'

# Leaf nodes (cpeer admin leaf create): leaves/NAME.conf holds the leaf identity's user block and
# leaves/NAME.operator the operator's extra permissions for that leaf (docs/leaf-nodes.md).
LEAF_EXTRA=""
for f in leaves/*.operator; do
  [ -e "$f" ] || continue
  valid_id "$(basename "$f" .operator)" || { echo "unexpected file name: $f" >&2; exit 1; }
  LEAF_EXTRA="$LEAF_EXTRA$(cat "$f")"
done

if [ -s auth.conf ] && [ -n "$legacy_subjects" ]; then
  echo "WARNING: regenerating with format-1 publish rights. Migrated hubs must use --no-legacy-subjects." >&2
fi
keep_owner() {
  # A replaced file keeps its owner (the gateway's own user may own the files it changes). Only
  # root can give a file away; elsewhere, and without GNU chown, this is a no-op.
  [ -e "$2" ] && [ "$(id -u)" = 0 ] || return 0
  chown --reference="$2" "$1" 2>/dev/null || true
}

tmp="auth.conf.tmp"
trap 'rm -f "$tmp" "$trusted" roles.conf.tmp' EXIT
{
  echo "# Generated by gen-auth.sh: bcrypt hashes only. Plaintext passwords live in each"
  echo "# user's client credentials file. Keep this file private and never commit it."
  echo "authorization {"
  echo "  users = ["
  user_block human "$HUMAN_DIR/human.toml" "$HUMAN_EXTRA$LEAF_EXTRA"
  for a in $agents; do
    user_block "$a" "secrets/$a.toml" ""
  done
  for o in $observers; do
    observer_block "$o"
  done
  for f in leaves/*.conf; do
    [ -e "$f" ] || continue
    valid_id "$(basename "$f" .conf)" || { echo "unexpected file name: $f" >&2; exit 1; }
    cat "$f"
  done
  echo "  ]"
  echo "}"
} > "$tmp"
keep_owner "$tmp" auth.conf
mv "$tmp" auth.conf
if [ -n "${gateway_lock:-}" ]; then
  # Still under the lock. The gateway's copies of earlier auth.conf texts and its unfinished-write
  # record describe the file just replaced: never let it restore one of them over this auth.conf.
  # Kept until now, so a run that stops earlier leaves the gateway able to repair its own write.
  rm -f onboarding/auth.intent onboarding/auth.conf.next onboarding/auth.conf.prev
fi
if [ -n "$grants" ] || [ -f roles.conf ]; then
  { echo "# Work-queue grants for gen-auth.sh (not secret). One per line:"
    echo "#   worker NAME PROJECT ROLE | submitter NAME PROJECT | gateway NAME"
    [ -z "$grants" ] || printf '%s\n' "$grants"
  } > roles.conf.tmp
  chmod 644 roles.conf.tmp
  keep_owner roles.conf.tmp roles.conf
  mv roles.conf.tmp roles.conf
fi
chmod 644 "$trusted"
keep_owner "$trusted" trusted_keys.toml
mv "$trusted" trusted_keys.toml
chmod 600 auth.conf "$HUMAN_DIR/human.toml"
for f in secrets/*.toml enrolled/*.toml; do [ ! -e "$f" ] || chmod 600 "$f"; done  # none on an observer-only hub
for o in $observers; do [ ! -e "observers/$o.toml" ] || chmod 600 "observers/$o.toml"; done
echo "wrote auth.conf (bcrypt) and trusted_keys.toml for: human$agents${observers:+ (observers:$observers)}" >&2
cat >&2 <<WARN
WARNING: $HUMAN_DIR/human.toml is the operator's credential. It can approve, write the
project context and provision the hub. Move it to the operator's own Unix account or machine
(mode 600) and never place it where an agent process can read it.
WARN
