#!/bin/sh
# ForgeCommand container settings: one guided command that writes the Compose .env file in the repository root, so every later
# command is plain `docker compose ...` (no -f, no exports) in any new terminal.  Run from the repository root.  See `settings.sh -h`.
#
# Why the repository root: with no -f, Compose reads COMPOSE_FILE and every ${VALUE} from the .env file in the folder it runs in.  With
# `-f deploy/compose/compose.yaml` it reads deploy/compose/.env instead, and never the one in the root.
#
# It only rewrites the keys it manages (see `settings.sh -h`); every other line of .env, including FORGECOMMAND_STATE_VOLUME, is kept.
# It never writes a secret: the listener token is issued inside the controller and is not a Compose value.
set -eu

KEYS="COMPOSE_FILE COMPOSE_PROJECT_NAME FORGECOMMAND_IMAGE FORGECOMMAND_API_LISTEN FORGECOMMAND_API_ALLOW_PLAIN_HTTP FORGECOMMAND_API_ALLOW_HOST FORGECOMMAND_PUBLISH_PORT FORGECOMMAND_APPARMOR_PROFILE FORGECOMMAND_AGENT_PROGRAM FORGECOMMAND_WORKER_PUBLISH_ADDRESS FORGECOMMAND_MEMORY_LIMIT"
ENV_FILE=.env
F_BASE=deploy/compose/compose.yaml
F_AGENT=deploy/compose/compose.agent.yaml
F_SANDBOX=deploy/compose/compose.check-sandbox.yaml
F_WORKER=deploy/compose/compose.worker-listener.yaml

usage() {
  cat <<'USAGE'
Usage:
  settings.sh plan  [options]
  settings.sh apply --confirm DIGEST [options]
  settings.sh show

plan   Read-only. Shows the exact lines it would write to .env, what it keeps and a plan digest. Exits 4 (a plan, nothing changed).
apply  Rewrites only the lines it manages in .env (a copy of the old file is kept as .env.before-settings-TIME), then asks Compose
       to resolve the files and values, and puts the old file back if Compose does not use them. Needs the digest from plan.
show   Shows the settings now in .env.

Options (plan and apply; each starts from what .env holds now, so name only what changes):
  --overlay NAME           add an overlay file: agent, check-sandbox or worker-listener (repeat for several)
  --remove-overlay NAME    take an overlay file out (also removes the setting that only it uses)
  --agent-program PATH     absolute path of your agent program (needed with the agent overlay)
  --worker-address ADDR    host address workers connect to (needed with the worker-listener overlay)
  --apparmor PROFILE       AppArmor profile for the check-sandbox overlay; `unconfined` for a host without AppArmor
  --image IMAGE            the controller image to run
  --listen ADDR            turn on the authenticated listener inside the container, for example 0.0.0.0:8766.  It is https-only by default:
                           it starts only once the controller serves https itself (web_tls own) and stays closed until then
  --allow-plain-http       with --listen: serve the listener over plain http instead (writes FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1).
                           Sign-in credentials and tokens are then unencrypted; choose it only for a first install that you reach
                           through the host-loopback port (always the case here), never when the port is reachable by others
  --allow-host NAME        with --listen: a public host name a reverse proxy forwards to the listener, as the browser sends it (a bare name
                           such as dash.example.test, or NAME:PORT); repeat for several (writes FORGECOMMAND_API_ALLOW_HOST).  A plain-http
                           listener answers only address literals and localhost until its public name is given here
  --memory-limit SIZE      the most memory the controller container may use, for example 4g or 6g (default 4g). Checks of large repositories run in it;
                           raise it if they are killed for running out of memory
  --port N                 host port the controller is published on (always on the host's loopback)
  --project NAME           Compose project name
  --unset NAME             remove a setting: image, listen, port, memory-limit, apparmor, project, agent-program, worker-address, allow-plain-http or
                           allow-host (removing listen also removes allow-plain-http and allow-host)
  --confirm DIGEST         (apply) the plan digest that plan printed
  -h, --help               this text

The settings go in .env as COMPOSE_FILE, COMPOSE_PROJECT_NAME, FORGECOMMAND_IMAGE, FORGECOMMAND_API_LISTEN, FORGECOMMAND_API_ALLOW_PLAIN_HTTP, FORGECOMMAND_API_ALLOW_HOST,
FORGECOMMAND_PUBLISH_PORT, FORGECOMMAND_APPARMOR_PROFILE, FORGECOMMAND_AGENT_PROGRAM, FORGECOMMAND_WORKER_PUBLISH_ADDRESS and FORGECOMMAND_MEMORY_LIMIT. None of them is a secret.
USAGE
}

die() { # what failed, why it matters, what to do next
  printf 'settings.sh: %s\n  Why it matters: %s\n  What to do: %s\n' "$1" "$2" "$3" >&2
  exit 1
}

valid_hex() {
  case "$1" in *[!0-9a-f]*) return 1 ;; esac
  [ "${#1}" -eq 64 ]
}

safe_value() { # letters, digits and . _ / : @ + - only: nothing Compose or the shell could read as something else
  case "$1" in
    ''|*[!A-Za-z0-9._/:@+-]*) return 1 ;;
  esac
  return 0
}

valid_hosts() { # comma-separated names, each a host name (letters, digits, . and -) with an optional :PORT from 1 to 65535
  case "$1" in ''|,*|*,|*,,*|*[!A-Za-z0-9.:,-]*) return 1 ;; esac
  vh_ifs=$IFS; IFS=,
  for vh in $1; do
    vh_name=${vh%%:*}
    case "$vh_name" in ''|-*|.*|*[!A-Za-z0-9.-]*) IFS=$vh_ifs; return 1 ;; esac
    if [ "$vh_name" != "$vh" ]; then
      vh_port=${vh#*:}
      case "$vh_port" in ''|*[!0-9]*) IFS=$vh_ifs; return 1 ;; esac
      if [ "${#vh_port}" -gt 5 ] || [ "$vh_port" -lt 1 ] || [ "$vh_port" -gt 65535 ]; then IFS=$vh_ifs; return 1; fi
    fi
  done
  IFS=$vh_ifs
  return 0
}

need_value() { [ "$2" -ge 2 ] || die "$1 needs a value." "nothing was run." "Add the value after $1 (settings.sh -h shows the options)."; }

if [ $# -eq 0 ]; then usage >&2; exit 2; fi
mode=$1; shift
case "$mode" in
  -h|--help|help) usage; exit 0 ;;
  plan|apply|show) ;;
  *) usage >&2; die "unknown command '$mode'." "nothing was run." "Use plan, apply or show (settings.sh -h shows the options)." ;;
esac

opts=""; confirm=""; add_overlays=""; del_overlays=""; unsets=""
n_image=""; n_listen=""; n_port=""; n_apparmor=""; n_project=""; n_agent=""; n_worker=""; n_plain=""; n_hosts=""; n_memory=""
s_image=0; s_listen=0; s_port=0; s_apparmor=0; s_project=0; s_agent=0; s_worker=0; s_plain=0; s_hosts=0; s_memory=0
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --allow-plain-http) opts="$opts --allow-plain-http"; n_plain=1; s_plain=1; shift ;;
    --overlay|--remove-overlay|--agent-program|--worker-address|--apparmor|--image|--listen|--allow-host|--memory-limit|--port|--project|--unset|--confirm)
      need_value "$1" $#
      if [ "$1" != --confirm ]; then opts="$opts $1 $2"; fi
      case "$1" in
        --overlay) add_overlays="$add_overlays $2" ;;
        --remove-overlay) del_overlays="$del_overlays $2" ;;
        --agent-program) n_agent=$2; s_agent=1 ;;
        --worker-address) n_worker=$2; s_worker=1 ;;
        --apparmor) n_apparmor=$2; s_apparmor=1 ;;
        --image) n_image=$2; s_image=1 ;;
        --listen) n_listen=$2; s_listen=1 ;;
        --allow-host) n_hosts="${n_hosts:+$n_hosts,}$2"; s_hosts=1 ;;
        --port) n_port=$2; s_port=1 ;;
        --memory-limit) n_memory=$2; s_memory=1 ;;
        --project) n_project=$2; s_project=1 ;;
        --unset) unsets="$unsets $2" ;;
        --confirm) confirm=$2 ;;
      esac
      shift 2 ;;
    *) die "unknown option '$1'." "nothing was run." "Run settings.sh -h for the options." ;;
  esac
done

[ -f "$F_BASE" ] || die "$F_BASE was not found in this folder." "the settings file must sit in the repository root, where plain 'docker compose' looks for it." "Run this from the top level of the ForgeCommand source folder."
if [ "$mode" != show ]; then command -v docker >/dev/null 2>&1 || die "the docker command was not found." "the settings are checked with 'docker compose config' before they are kept." "Install Docker, or run this on the host where the controller's containers run."; fi

# An environment value beats .env, so a value left over from an old 'export' would make these settings silently not apply.
for k in $KEYS FORGECOMMAND_STATE_VOLUME COMPOSE_ENV_FILES COMPOSE_PATH_SEPARATOR; do
  if [ -n "$(printenv "$k" 2>/dev/null || true)" ]; then
    die "$k is set in this shell's environment." "an environment value overrides the .env file, so Compose would ignore what this command writes." "Unset it (unset $k), and set it through this command instead. Nothing was changed."
  fi
done
[ ! -L "$ENV_FILE" ] || die "$ENV_FILE is a symbolic link." "this command rewrites that file, and replacing a link would change a file somewhere else or break the link." "Replace the link with a regular file (or remove it), then run the command again. Nothing was changed."
[ ! -e "$ENV_FILE" ] || [ -f "$ENV_FILE" ] || die "$ENV_FILE exists and is not a regular file." "Compose could not read settings from it." "Move it away, then run the command again. Nothing was changed."

# Read the managed keys now in .env.  Only KEY=value and export KEY=value are understood; any other form of a managed key is refused, never guessed at.
# Whitespace in a .env assignment: spaces or tabs before the key, around the =, and after an UNQUOTED value are dotenv syntax, not part of the value (Compose reads the same value
# without them), so reading them that way here is the same reading Compose makes and changes nothing.  Whitespace inside the value, or inside quotes, is part of the value in Compose, so
# safe_value refuses it below (quotes and spaces are not plain characters) and nothing is trimmed or rewritten; the controller refuses a listen address with whitespace in it as well.
for k in $KEYS FORGECOMMAND_STATE_VOLUME; do eval "cur_$k="; done
if [ -f "$ENV_FILE" ]; then
  for k in $KEYS; do
    bad=$(K=$k awk '
      /^[ \t]*#/ { next }
      $0 ~ "^[ \t]*(export[ \t]+)?" ENVIRON["K"] "[ \t]*=" { n++; if (n > 1) { print NR; exit } ; next }
      $0 ~ "^[ \t]*(export[ \t]+)?" ENVIRON["K"] "([^A-Za-z0-9_]|$)" { print NR; exit }
    ' "$ENV_FILE") || bad=""
    [ -z "$bad" ] || die "line $bad of $ENV_FILE names $k twice or in a form this command does not rewrite." "Compose reads that form too, and rewriting only part of it could leave a different value in force." "Make it one plain line $k=value (or remove the extra lines), then run the command again. Nothing was changed."
    v=$(K=$k awk '$0 ~ "^[ \t]*(export[ \t]+)?" ENVIRON["K"] "[ \t]*=" { sub(/^[^=]*=[ \t]*/, ""); sub(/[ \t]+$/, ""); print; exit }' "$ENV_FILE") || v=""
    if [ "$k" = FORGECOMMAND_API_ALLOW_HOST ] && [ -n "$v" ]; then
      valid_hosts "$v" || die "the value of $k in $ENV_FILE ('$v') is not a comma-separated list of host names (NAME or NAME:PORT)." "the listener would refuse to start with it." "Set the names again with --allow-host NAME (once per name), or remove them with --unset allow-host. Nothing was changed."
    elif [ -n "$v" ] && ! safe_value "$v"; then
      die "the value of $k in $ENV_FILE ('$v') has quotes, spaces or other characters this command does not handle (spaces around an unquoted value are dotenv syntax and are ignored; spaces inside it or inside quotes are part of the value)." "it would have to be rewritten to be kept, and a guess could change what Compose uses." "Change it to a plain value (letters, digits and . _ / : @ + -), or remove the line, then run the command again. Nothing was changed."
    fi
    eval "cur_$k=\$v"
  done
  cur_FORGECOMMAND_STATE_VOLUME=$(awk '/^[ \t]*(export[ \t]+)?FORGECOMMAND_STATE_VOLUME[ \t]*=/ { sub(/^[^=]*=[ \t]*/, ""); sub(/[ \t]+$/, ""); print; exit }' "$ENV_FILE") || cur_FORGECOMMAND_STATE_VOLUME=""
fi

# The overlays now in COMPOSE_FILE.  A file this command does not know is kept after the known ones.
has_agent=0; has_sandbox=0; has_worker=0; extras=""
oldifs=$IFS; IFS=:
for f in $cur_COMPOSE_FILE; do
  case "$f" in
    "$F_BASE"|"") ;;
    "$F_AGENT") has_agent=1 ;;
    "$F_SANDBOX") has_sandbox=1 ;;
    "$F_WORKER") has_worker=1 ;;
    *) extras="$extras:$f" ;;
  esac
done
IFS=$oldifs

if [ "$mode" = show ]; then
  if [ ! -f "$ENV_FILE" ]; then
    echo "No $ENV_FILE yet, so plain 'docker compose' uses only $F_BASE and its defaults."
    echo "Write one: sh $0 plan"
    exit 0
  fi
  echo "Settings in $ENV_FILE (read by plain 'docker compose' from this folder):"
  for k in $KEYS FORGECOMMAND_STATE_VOLUME; do eval "v=\$cur_$k"; if [ -n "$v" ]; then echo "  $k=$v"; fi; done
  echo "Change them with: sh $0 plan --help"
  exit 0
fi

# Effective settings: what .env holds now, then the options on top.
for k in image listen port apparmor project agent worker plain hosts memory; do
  eval "s=\$s_$k"
  if [ "$s" -eq 0 ]; then
    case $k in
      image) n_image=$cur_FORGECOMMAND_IMAGE ;; listen) n_listen=$cur_FORGECOMMAND_API_LISTEN ;; port) n_port=$cur_FORGECOMMAND_PUBLISH_PORT ;;
      apparmor) n_apparmor=$cur_FORGECOMMAND_APPARMOR_PROFILE ;; project) n_project=$cur_COMPOSE_PROJECT_NAME ;;
      agent) n_agent=$cur_FORGECOMMAND_AGENT_PROGRAM ;; worker) n_worker=$cur_FORGECOMMAND_WORKER_PUBLISH_ADDRESS ;; plain) n_plain=$cur_FORGECOMMAND_API_ALLOW_PLAIN_HTTP ;;
      hosts) n_hosts=$cur_FORGECOMMAND_API_ALLOW_HOST ;; memory) n_memory=$cur_FORGECOMMAND_MEMORY_LIMIT ;;
    esac
  fi
done
for u in $unsets; do
  case "$u" in
    image) n_image="" ;; listen) n_listen=""; if [ "$s_plain" -eq 0 ]; then n_plain=""; fi; if [ "$s_hosts" -eq 0 ]; then n_hosts=""; fi ;; allow-plain-http) n_plain="" ;; allow-host) n_hosts="" ;; port) n_port="" ;; memory-limit) n_memory="" ;; apparmor) n_apparmor="" ;; project) n_project="" ;;
    agent-program) n_agent="" ;; worker-address) n_worker="" ;;
    *) die "--unset $u is not a setting this command knows." "nothing was run." "Use image, listen, port, memory-limit, apparmor, project, agent-program, worker-address or allow-plain-http." ;;
  esac
done
for o in $add_overlays; do
  case "$o" in agent) has_agent=1 ;; check-sandbox) has_sandbox=1 ;; worker-listener) has_worker=1 ;;
    *) die "--overlay $o is not an overlay this command knows." "nothing was run." "Use agent, check-sandbox or worker-listener." ;; esac
done
removed_note=""
for o in $del_overlays; do
  case "$o" in
    agent) has_agent=0; n_agent=""; removed_note="$removed_note agent" ;;
    check-sandbox) has_sandbox=0; n_apparmor=""; removed_note="$removed_note check-sandbox" ;;
    worker-listener) has_worker=0; n_worker=""; removed_note="$removed_note worker-listener" ;;
    *) die "--remove-overlay $o is not an overlay this command knows." "nothing was run." "Use agent, check-sandbox or worker-listener." ;;
  esac
done

# Checks, before anything is written.
if [ -n "$n_image" ]; then safe_value "$n_image" || die "--image '$n_image' is not a plain image name." "it is written into .env, where quotes, spaces or a dollar sign would be read as something else." "Use a name or reference with letters, digits and . _ / : @ + - only."; fi
if [ -n "$n_listen" ]; then
  case "$n_listen" in *:[0-9]*) ;; *) die "--listen '$n_listen' is not an address with a port." "the controller needs host:port to listen on." "Use for example --listen 0.0.0.0:8766 (inside the container; the host publishes it on its loopback only)." ;; esac
  case "$n_listen" in *[!0-9.:]*|*:*[!0-9]) die "--listen '$n_listen' has characters an address does not use." "a wrong address would stop the controller from starting its listener." "Use digits, dots and one colon, for example 0.0.0.0:8766." ;; esac
fi
if [ -n "$n_plain" ]; then
  [ "$n_plain" = 1 ] || die "FORGECOMMAND_API_ALLOW_PLAIN_HTTP in $ENV_FILE is '$n_plain'." "only 1 (plain http, chosen on purpose) or empty (https only) is understood, and the controller image ignores anything else." "Use --allow-plain-http to choose plain http, or --unset allow-plain-http to go back to https only."
  [ -n "$n_listen" ] || die "--allow-plain-http only has an effect together with --listen, which is not set." "the setting would be written and then ignored." "Add --listen ADDR (for example 0.0.0.0:8766), or leave --allow-plain-http out."
fi
if [ -n "$n_hosts" ]; then
  valid_hosts "$n_hosts" || die "--allow-host '$n_hosts' is not a host name (NAME or NAME:PORT, no scheme, path or spaces)." "the listener compares it with the Host a browser or proxy sends, and refuses to start with anything else." "Use the name as the browser shows it, for example --allow-host dash.example.test (repeat --allow-host for several names). Nothing was changed."
  [ -n "$n_listen" ] || die "--allow-host only has an effect together with --listen, which is not set." "the setting would be written and then ignored." "Add --listen ADDR (for example 0.0.0.0:8766), or leave --allow-host out."
fi
if [ -n "$n_port" ]; then
  case "$n_port" in *[!0-9]*) die "--port '$n_port' is not a number." "it is the host port the controller is published on." "Use a whole number from 1 to 65535, for example 8766." ;; esac
  [ "$n_port" -ge 1 ] && [ "$n_port" -le 65535 ] || die "--port $n_port is outside 1 to 65535." "no such port exists." "Use a whole number from 1 to 65535."
fi
if [ -n "$n_memory" ]; then
  case "$n_memory" in *[!0-9mMgG]*) n_memory_bad=1 ;; *) n_memory_bad=0 ;; esac
  [ "$n_memory_bad" -eq 0 ] || die "--memory-limit '$n_memory' is not a size Compose reads." "it is the most memory the controller container may use, and a wrong value stops Compose from starting it." "Use a whole number and a unit, for example 4g or 6g. Nothing was changed."
  case "$n_memory" in
    [1-9]*[0-9][mMgG]|[1-9][mMgG]) ;;
    *) die "--memory-limit '$n_memory' is not a size Compose reads." "it is the most memory the controller container may use, and a wrong value stops Compose from starting it." "Use a whole number and a unit, for example 4g or 6g. Nothing was changed." ;;
  esac
fi
if [ -n "$n_project" ]; then
  case "$n_project" in
    [a-z0-9]*) ;; *) die "--project '$n_project' is not a valid project name." "Compose accepts lowercase letters, digits, _ and - only, starting with a letter or digit." "Use for example forgecommand. Nothing was changed." ;;
  esac
  case "$n_project" in *[!a-z0-9_-]*) die "--project '$n_project' is not a valid project name." "Compose accepts lowercase letters, digits, _ and - only, starting with a letter or digit." "Use for example forgecommand. Nothing was changed." ;; esac
fi
if [ -n "$n_apparmor" ]; then
  safe_value "$n_apparmor" || die "--apparmor '$n_apparmor' is not a plain profile name." "it is written into .env." "Use unconfined (a host without AppArmor) or the name of a loaded profile."
  [ "$has_sandbox" -eq 1 ] || die "--apparmor only has an effect with the check-sandbox overlay, which is not in use." "the setting would be written and then ignored." "Add --overlay check-sandbox, or leave --apparmor out."
fi
if [ "$has_agent" -eq 1 ]; then
  [ -n "$n_agent" ] || die "the agent overlay needs --agent-program PATH." "without it Compose cannot mount the agent program and refuses to start." "Add --agent-program with the absolute path of your agent program, or leave out --overlay agent."
  safe_value "$n_agent" || die "--agent-program '$n_agent' has characters this command does not handle." "the path is written into .env, where spaces, quotes or a dollar sign would be read as something else." "Put the program at a path made of letters, digits and . _ / : @ + - only."
  case "$n_agent" in /*) ;; *) die "--agent-program '$n_agent' is not an absolute path." "Compose would read a relative path as a different place." "Use the full path, starting with /." ;; esac
  [ -f "$n_agent" ] || die "$n_agent is not a regular file." "the agent overlay mounts exactly that file, and Compose refuses to start without it." "Check the path, or leave out --overlay agent."
elif [ -n "$n_agent" ]; then
  die "--agent-program only has an effect with the agent overlay, which is not in use." "the setting would be written and then ignored." "Add --overlay agent, or leave --agent-program out."
fi
if [ "$has_worker" -eq 1 ]; then
  [ -n "$n_worker" ] || die "the worker-listener overlay needs --worker-address ADDR." "it names the host address that workers connect to, and has no default." "Add --worker-address with this host's address on your private network (for example 10.0.0.20), or leave out --overlay worker-listener."
  safe_value "$n_worker" || die "--worker-address '$n_worker' is not a plain address." "it is written into .env." "Use an address or host name with letters, digits and . _ - only."
elif [ -n "$n_worker" ]; then
  die "--worker-address only has an effect with the worker-listener overlay, which is not in use." "the setting would be written and then ignored." "Add --overlay worker-listener, or leave --worker-address out."
fi

n_file=$F_BASE
if [ "$has_agent" -eq 1 ]; then n_file="$n_file:$F_AGENT"; fi
if [ "$has_sandbox" -eq 1 ]; then n_file="$n_file:$F_SANDBOX"; fi
if [ "$has_worker" -eq 1 ]; then n_file="$n_file:$F_WORKER"; fi
n_file="$n_file$extras"

# FORGECOMMAND_STATE_VOLUME from a restore made the old way lives in deploy/compose/.env, which plain Compose does not read.  Carry it over, so the restored volume stays in use.
carry=""
if [ -z "$cur_FORGECOMMAND_STATE_VOLUME" ] && [ -f deploy/compose/.env ] && [ ! -L deploy/compose/.env ]; then
  carry=$(awk '/^[ \t]*(export[ \t]+)?FORGECOMMAND_STATE_VOLUME[ \t]*=/ { sub(/^[^=]*=[ \t]*/, ""); sub(/[ \t]+$/, ""); print; exit }' deploy/compose/.env) || carry=""
  if [ -n "$carry" ] && ! safe_value "$carry"; then
    die "deploy/compose/.env holds a FORGECOMMAND_STATE_VOLUME value this command cannot copy safely." "plain 'docker compose' does not read that file, so the controller could start on a different state volume." "Copy the line into $ENV_FILE yourself as FORGECOMMAND_STATE_VOLUME=name (letters, digits and . _ - only), then run the command again. Nothing was changed."
  fi
fi

# The lines to write (spec: KEY=value to set, -KEY to remove) and a readable list.
spec="COMPOSE_FILE=$n_file"
shown="COMPOSE_FILE=$n_file"
for pair in "COMPOSE_PROJECT_NAME:$n_project" "FORGECOMMAND_IMAGE:$n_image" "FORGECOMMAND_API_LISTEN:$n_listen" "FORGECOMMAND_API_ALLOW_PLAIN_HTTP:$n_plain" "FORGECOMMAND_API_ALLOW_HOST:$n_hosts" "FORGECOMMAND_PUBLISH_PORT:$n_port" "FORGECOMMAND_APPARMOR_PROFILE:$n_apparmor" "FORGECOMMAND_AGENT_PROGRAM:$n_agent" "FORGECOMMAND_WORKER_PUBLISH_ADDRESS:$n_worker" "FORGECOMMAND_MEMORY_LIMIT:$n_memory"; do
  k=${pair%%:*}; v=${pair#*:}
  if [ -n "$v" ]; then
    spec="$spec
$k=$v"; shown="$shown
$k=$v"
  else
    spec="$spec
-$k"
  fi
done
if [ -n "$carry" ]; then spec="$spec
FORGECOMMAND_STATE_VOLUME=$carry"; shown="$shown
FORGECOMMAND_STATE_VOLUME=$carry   (carried over from deploy/compose/.env, which plain 'docker compose' does not read)"; fi

describe_transport() { # what the listener will serve, in words, for plan and apply
  [ -n "$n_listen" ] || return 0
  if [ "$n_plain" = 1 ]; then
    echo "Listener transport: PLAIN HTTP (FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1, your choice)."
    echo "  Why it matters: sign-in credentials and bearer tokens are not encrypted. Reach it only through the host-loopback port Compose publishes; never publish that port on another address."
    echo "  To go back to https only: sh $0 plan --unset allow-plain-http"
    if [ -z "$n_hosts" ]; then
      echo "  It answers only address literals and localhost. If a reverse proxy forwards a public name to it, add that name: sh $0 plan --allow-host NAME"
    fi
  else
    echo "Listener transport: https only (the default). FORGECOMMAND_API_ALLOW_PLAIN_HTTP is not set."
    echo "  The listener binds nothing until the controller serves https itself (web_tls own); until then it stays closed and the controller says so in its log."
    echo "  For a first install reached through the host-loopback port you can choose plain http instead: sh $0 plan --listen $n_listen --allow-plain-http"
  fi
  if [ -n "$n_hosts" ]; then echo "Public host name(s) the listener also answers for (FORGECOMMAND_API_ALLOW_HOST): $n_hosts"; fi
}

if [ -f "$ENV_FILE" ]; then cur_sha=$(sha256sum "$ENV_FILE" | cut -d' ' -f1); else cur_sha=absent; fi
digest=$(printf 'settings\n%s\n%s\n%s\n' "$ENV_FILE" "$cur_sha" "$spec" | sha256sum | cut -d' ' -f1)

rewrite() { # $1 input file or empty, prints the new content
  if [ -n "$1" ]; then in=$1; else in=/dev/null; fi
  ENV_SPEC=$spec awk '
    BEGIN {
      n = split(ENVIRON["ENV_SPEC"], L, "\n")
      for (i = 1; i <= n; i++) {
        if (L[i] == "") continue
        if (substr(L[i], 1, 1) == "-") { del[substr(L[i], 2)] = 1 }
        else { p = index(L[i], "="); k = substr(L[i], 1, p - 1); val[k] = substr(L[i], p + 1); order[++m] = k }
      }
    }
    /^[ \t]*#/ { print; next }
    {
      if (match($0, /^[ \t]*(export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=/)) {
        key = $0; sub(/^[ \t]*(export[ \t]+)?/, "", key); sub(/[ \t]*=.*/, "", key)
        if (key in del) next
        if (key in val) { if (!(key in done)) { print key "=" val[key]; done[key] = 1 } ; next }
      }
      print
    }
    END { for (i = 1; i <= m; i++) { k = order[i]; if (!(k in done)) print k "=" val[k] } }
  ' "$in"
}

if [ -f "$ENV_FILE" ]; then new_content=$(rewrite "$ENV_FILE"; echo x); else new_content=$( { printf '# Written by deploy/compose/settings.sh. Plain docker compose in this folder reads it. No secrets belong here.\n'; rewrite ""; } ; echo x); fi
if [ -f "$ENV_FILE" ]; then old_content=$(cat "$ENV_FILE"; echo x); else old_content=absent; fi
if [ "$new_content" = "$old_content" ]; then changed=0; else changed=1; fi
other_lines=0
if [ -f "$ENV_FILE" ]; then other_lines=$(rewrite "$ENV_FILE" | grep -vc -e '^[[:space:]]*#' -e '^[[:space:]]*$' -e '^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}\(COMPOSE_FILE\|COMPOSE_PROJECT_NAME\|FORGECOMMAND_IMAGE\|FORGECOMMAND_API_LISTEN\|FORGECOMMAND_API_ALLOW_PLAIN_HTTP\|FORGECOMMAND_API_ALLOW_HOST\|FORGECOMMAND_PUBLISH_PORT\|FORGECOMMAND_APPARMOR_PROFILE\|FORGECOMMAND_AGENT_PROGRAM\|FORGECOMMAND_WORKER_PUBLISH_ADDRESS\|FORGECOMMAND_MEMORY_LIMIT\)[[:space:]]*=' || true); fi

if [ "$mode" = plan ]; then
  echo "Settings file: $PWD/$ENV_FILE$([ -f "$ENV_FILE" ] || echo ' (does not exist yet; it would be created)')"
  echo "Lines this would write (the file is rewritten only for these keys):"
  printf '%s\n' "$shown" | sed 's/^/  /'
  for k in $KEYS; do
    case "$spec" in *"-$k"*) if [ -n "$(eval "echo \$cur_$k")" ]; then echo "  (removes the line $k=$(eval "echo \$cur_$k"))"; fi ;; esac
  done
  echo "Kept as they are: $other_lines other setting line(s), comments and blank lines (for example FORGECOMMAND_STATE_VOLUME)."
  if [ -f "$ENV_FILE" ]; then echo "A copy of the current file is kept as $ENV_FILE.before-settings-<time>."; fi
  if [ -z "$n_memory" ]; then echo "Memory limit: the Compose default, 4g, for the controller container (checks of large repositories run in it). To raise it: sh $0 plan --memory-limit 6g"; fi
  if [ -n "$n_listen" ]; then echo "The listener also needs a token issued inside the controller; no token is stored in this file."; fi
  describe_transport
  if [ -n "$removed_note" ]; then echo "Removed overlay(s):$removed_note, with the setting only they use."; fi
  if [ "$changed" -eq 0 ]; then echo "These lines are already what the file holds; applying changes nothing."; fi
  echo
  echo "After applying, run plain 'docker compose up -d' from this folder; no -f and no export."
  echo "Plan digest: $digest"
  echo "Nothing was changed. To apply, run: sh $0 apply --confirm $digest$opts"
  exit 4
fi

# ---- apply ----
valid_hex "$confirm" || die "--confirm DIGEST is missing or is not a 64-character plan digest." "the settings are only written from the plan you reviewed." "Run 'sh $0 plan ...' and pass the digest it prints. Nothing was changed."
[ "$confirm" = "$digest" ] || die "the confirmation digest does not match this plan (the options changed, or $ENV_FILE changed since the plan)." "apply only writes the plan you reviewed." "Run plan again with the same options and confirm the digest it prints. Nothing was changed."
if [ "$changed" -eq 0 ]; then echo "$ENV_FILE already holds these settings. Nothing was changed."; exit 0; fi

stamp=$(date -u +%Y%m%d%H%M%S)
keep_copy="$ENV_FILE.before-settings-$stamp"
tmp="$ENV_FILE.settings-tmp-$$"
if [ -f "$ENV_FILE" ]; then
  [ ! -e "$keep_copy" ] || die "$keep_copy already exists." "a copy of the current file is kept first and an older copy must not be overwritten." "Wait a second and run the command again. Nothing was changed."
  cp -p "$ENV_FILE" "$keep_copy" || die "could not keep a copy of $ENV_FILE." "the previous settings would be lost if the new file were wrong." "Check that this folder is writable. Nothing was changed."
fi
( umask 077; if [ -f "$ENV_FILE" ]; then rewrite "$ENV_FILE" > "$tmp"; else { printf '# Written by deploy/compose/settings.sh. Plain docker compose in this folder reads it. No secrets belong here.\n'; rewrite ""; } > "$tmp"; fi ) || { rm -f "$tmp"; die "could not write the new $ENV_FILE." "Compose would keep using the old settings." "Check that this folder is writable. The previous file is untouched."; }
mv -f "$tmp" "$ENV_FILE" || { rm -f "$tmp"; die "could not move the new $ENV_FILE into place." "Compose would keep using the old settings." "Check that this folder is writable. The previous file is untouched."; }

put_back() {
  if [ -f "$keep_copy" ]; then mv -f "$keep_copy" "$ENV_FILE"; else rm -f "$ENV_FILE"; fi
}
if ! resolved=$(docker compose config 2>&1); then
  put_back
  printf '%s\n' "$resolved" | tail -n 5 >&2
  die "Compose could not read the new settings (its message is above); the previous $ENV_FILE was put back." "starting with settings Compose rejects would fail or run without what you chose." "Fix what the message names, then run plan again."
fi
resolved=$(printf '%s\n' "$resolved" | sed 's/"//g; s/^[[:space:]]*//')
miss=""
expect() { printf '%s\n' "$resolved" | grep -Fqx -e "$1" || miss="$miss
  - $1"; }
absent() { if printf '%s\n' "$resolved" | grep -Fqx -e "$1"; then miss="$miss
  - $1 is present but should not be"; fi; }
if [ -n "$n_project" ]; then expect "name: $n_project"; fi
if [ -n "$n_image" ]; then expect "image: $n_image"; fi
if [ -n "$n_port" ]; then expect "published: $n_port"; fi
if [ -n "$n_listen" ]; then expect "FORGECOMMAND_API_LISTEN: $n_listen"; fi
if [ "$n_plain" = 1 ]; then expect "FORGECOMMAND_API_ALLOW_PLAIN_HTTP: 1"; else absent "FORGECOMMAND_API_ALLOW_PLAIN_HTTP: 1"; fi
if [ -n "$n_hosts" ]; then expect "FORGECOMMAND_API_ALLOW_HOST: $n_hosts"; fi
if [ "$has_sandbox" -eq 1 ]; then expect "- systempaths=unconfined"; if [ -n "$n_apparmor" ]; then expect "- apparmor=$n_apparmor"; fi; else absent "- systempaths=unconfined"; fi
if [ "$has_agent" -eq 1 ]; then expect "target: /usr/local/bin/omp"; expect "FORGECOMMAND_AGENT_PROGRAM: $n_agent"; else absent "target: /usr/local/bin/omp"; fi
if [ "$has_worker" -eq 1 ]; then expect "FORGECOMMAND_WORKER_LISTEN: 0.0.0.0:9443"; else absent "FORGECOMMAND_WORKER_LISTEN: 0.0.0.0:9443"; fi
if [ -n "$carry" ]; then expect "name: $carry"; fi
if [ -n "$miss" ]; then
  put_back
  die "Compose does not resolve these after the $ENV_FILE change:$miss
  The previous $ENV_FILE was put back." "starting now would run without the settings you chose." "Look at $ENV_FILE and the Compose files for something that overrides them, then run plan again. Nothing was started."
fi

echo "Wrote $PWD/$ENV_FILE. Compose resolves the files and values you chose."
if [ -f "$keep_copy" ]; then echo "The previous file is kept as $keep_copy."; fi
describe_transport
echo "From now on, run plain 'docker compose ...' from this folder (no -f, no export). Start or restart with: docker compose up -d"
