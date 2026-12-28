#!/bin/sh
# ForgeCommand container upgrade: one guided command that moves a Compose install to a new controller image, including a schema migration.
# Needs only the docker CLI.  Run from the repository root, like every guide command.  See `upgrade.sh -h`.
#
# Why a script: the container's start-up never migrates (the image's schema_upgrade is "explicit"), and a new release refuses a database that is
# behind, so starting the new image on an old database only restart-loops.  This script runs the product's own `upgrade plan` and `upgrade apply`
# with the NEW image in a one-off container on the controller's state volume, while the controller is stopped.
#
# It never removes a volume or an image, never runs `down -v`, never touches the old image, and never starts the new image after a failed migration.
set -eu

IMAGE_STATE_DIR=/var/lib/forgecommand
HARDEN="--user 10001:10001 --network none --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m,mode=1777 -e HOME=/tmp"
HEALTH_WAIT=${UPGRADE_HEALTH_WAIT:-180}

usage() {
  cat <<'USAGE'
Usage:
  upgrade.sh plan  --image NEW [options] [-- COMPOSE-ARGS]
  upgrade.sh apply --image NEW --confirm DIGEST [--force-quiesce] [options] [-- COMPOSE-ARGS]

plan   Read-only. Finds the running controller's image and state volume, runs the new image's `upgrade plan` against that volume (mounted
       read-only; nothing is written), and prints the current and target schema, the steps apply will take and the exact apply command.
apply  Re-plans and refuses if the digest differs. With a running controller it pauses and drains it, writes a backup on it (and stops
       if that fails), stops it, runs `upgrade apply` with the new image, records the new image in .env (through settings.sh), starts the
       controller, waits for it to be healthy and prints the resume commands for the switches this run set. If the migration fails, the new
       image is not started; the old image and the backup are untouched. With a controller that is not running (for example one that
       restart-loops on a database that is behind) it needs --force-quiesce and relies on apply's own verified pre-migration backup.

Options:
  --image IMAGE            the new controller image (required); it must already be loaded or built on this host
  --source-volume VOLUME   the controller's state volume (default: read from the controller's mount)
  --confirm DIGEST         (apply) the digest plan printed; it covers the plan, the image and the volume
  --force-quiesce          (apply) go on although the controller could not be paused and drained first (a stopped controller needs it)
  -h, --help               this text

COMPOSE-ARGS follow `--` and are passed to docker compose, so overlays and -p are kept. Default: plain `docker compose` when .env sets
COMPOSE_FILE (see settings.sh), otherwise -f deploy/compose/compose.yaml.
USAGE
}

die() { # what failed, why it matters, what to do next
  printf 'upgrade.sh: %s\n  Why it matters: %s\n  What to do: %s\n' "$1" "$2" "$3" >&2
  exit 1
}

valid_name() { # letters, digits, _ . - only, starting with a letter or digit
  case "$1" in
    ''|*[!A-Za-z0-9_.-]*|[_.-]*) return 1 ;;
  esac
  return 0
}

valid_hex() {
  case "$1" in *[!0-9a-f]*) return 1 ;; esac
  [ "${#1}" -eq 64 ]
}

safe_value() { # the characters settings.sh accepts in .env values
  case "$1" in
    ''|*[!A-Za-z0-9._/:@+-]*) return 1 ;;
  esac
  return 0
}

if [ $# -eq 0 ]; then usage >&2; exit 2; fi
mode=$1; shift
case "$mode" in
  -h|--help|help) usage; exit 0 ;;
  plan|apply) ;;
  *) usage >&2; die "unknown command '$mode'." "nothing was run." "Use plan or apply (upgrade.sh -h shows the options)." ;;
esac

image=""; source_volume=""; confirm=""; force=0
while [ $# -gt 0 ]; do
  case "$1" in
    --) shift; break ;;
    -h|--help) usage; exit 0 ;;
    --force-quiesce) force=1; shift ;;
    --image|--source-volume|--confirm)
      [ $# -ge 2 ] || die "$1 needs a value." "nothing was run." "Add the value after $1 (upgrade.sh -h shows the options)."
      case "$1" in --image) image=$2 ;; --source-volume) source_volume=$2 ;; --confirm) confirm=$2 ;; esac
      shift 2 ;;
    *) die "unknown option '$1'." "nothing was run." "Run upgrade.sh -h for the options; Compose arguments go after --." ;;
  esac
done
[ -n "$image" ] || die "--image NEW is missing." "the upgrade needs to know which controller image to move to." "Add --image with the new image's name, for example --image example.test/forgecommand:2."
safe_value "$image" || die "--image '$image' is not a plain image name." "it is written into .env and passed to docker, where quotes, spaces or a dollar sign would be read as something else." "Use a name or reference with letters, digits and . _ / : @ + - only."
if [ -n "$source_volume" ]; then valid_name "$source_volume" || die "--source-volume is not a valid volume name." "nothing was run." "Pass the name shown by 'docker volume ls'."; fi
if [ "$mode" = plan ] && { [ "$force" -eq 1 ] || [ -n "$confirm" ]; }; then die "--force-quiesce and --confirm belong to apply." "plan changes nothing and takes neither." "Run plan with --image only, then apply with the command plan prints."; fi

plain_compose=0
if [ $# -eq 0 ]; then
  if [ -n "${COMPOSE_FILE:-}" ] || { [ -f .env ] && grep -Eq '^[[:space:]]*(export[[:space:]]+)?COMPOSE_FILE[[:space:]]*=' .env; }; then plain_compose=1
  else set -- -f deploy/compose/compose.yaml; fi
fi
first_file=""; project_arg=""; prev=""
for arg in "$@"; do
  case "$prev" in
    f) if [ -z "$first_file" ]; then first_file=$arg; fi ;;
    p) project_arg=$arg ;;
  esac
  prev=""
  case "$arg" in
    -f|--file) prev=f ;;
    --file=*) if [ -z "$first_file" ]; then first_file=${arg#--file=}; fi ;;
    -f?*) if [ -z "$first_file" ]; then first_file=${arg#-f}; fi ;;
    -p|--project-name) prev=p ;;
    --project-name=*) project_arg=${arg#--project-name=} ;;
    -p?*) project_arg=${arg#-p} ;;
  esac
done
if [ -z "$first_file" ]; then first_file=deploy/compose/compose.yaml; fi
env_dir=$(dirname "$first_file")
if [ "$plain_compose" -eq 1 ]; then env_dir=.; fi

command -v docker >/dev/null 2>&1 || die "the docker command was not found." "the upgrade is run with the docker command-line tool only." "Install Docker, or run this on the host where the controller's containers run."
if [ "$mode" = apply ]; then
  if [ -n "${FORGECOMMAND_IMAGE:-}" ]; then die "FORGECOMMAND_IMAGE is set in this shell's environment." "an environment value overrides the .env file, so Compose would keep starting the old image." "Unset it (unset FORGECOMMAND_IMAGE) and run the command again. Nothing was changed."; fi
  if [ -L "$env_dir/.env" ]; then die "$env_dir/.env is a symbolic link." "the new image is recorded in that file, and replacing a link would change a file somewhere else." "Replace the link with a regular file, then run the command again. Nothing was changed."; fi
  if [ "$plain_compose" -eq 1 ] && [ ! -f deploy/compose/settings.sh ]; then die "deploy/compose/settings.sh was not found in this folder." "the new image is recorded through it." "Run this from the top level of the ForgeCommand source folder. Nothing was changed."; fi
fi

# ---- find the controller, its state volume and the image it runs ----
cid=$(docker compose "$@" ps -aq forgecommand 2>/dev/null | head -n 1 || true)
if [ -z "$source_volume" ] && [ -z "$cid" ]; then
  die "no forgecommand container was found for these Compose arguments." "the state volume is read from it, and without it the upgrade cannot tell which data to protect." "Start the stack once, or pass --source-volume VOLUME (see 'docker volume ls'). Nothing was changed."
fi
if [ -z "$source_volume" ]; then
  source_volume=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/forgecommand"}}{{.Name}}{{end}}{{end}}' "$cid" 2>/dev/null || true)
  [ -n "$source_volume" ] || die "the controller's state is not a named volume." "the upgrade only works on a named volume it can mount by name." "Pass --source-volume VOLUME. Nothing was changed."
fi
docker volume inspect "$source_volume" >/dev/null 2>&1 || die "the state volume $source_volume is not known to Docker." "upgrading an unknown volume could read or change the wrong data." "Check 'docker volume ls' and pass --source-volume VOLUME. Nothing was changed."
old_image=""; serving=0
if [ -n "$cid" ]; then
  old_image=$(docker inspect --format '{{.Config.Image}}' "$cid" 2>/dev/null || true)
  if [ "$(docker inspect --format '{{.State.Status}}' "$cid" 2>/dev/null || true)" = running ]; then serving=1; fi
fi
docker image inspect "$image" >/dev/null 2>&1 || die "the image $image is not on this host." "the upgrade runs the new release from it, and Docker would not be asked to fetch it from a network here." "Load or build the image first (the container guide's build step), then run the command again. Nothing was changed."
image_id=$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null || true)
project=$project_arg
if [ -z "$project" ]; then project=${COMPOSE_PROJECT_NAME:-}; fi
if [ -z "$project" ] && [ -n "$cid" ]; then project=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$cid" 2>/dev/null || true); fi
if [ -z "$project" ]; then project=forgecommand; fi

# One-off container with the NEW image on the state volume.  $1 = ro or rw, rest = the forgecommand arguments after --root.
# shellcheck disable=SC2086  # HARDEN is a list of fixed words
run_new() {
  access=$1; shift
  docker run --rm $HARDEN --volume "$source_volume:$IMAGE_STATE_DIR:$access" --entrypoint forgecommand "$image" --root "$IMAGE_STATE_DIR" "$@"
}

# The plan, as JSON, from the new image.  A read-only mount cannot take the product's usual log line, which is dropped.
plan_json=$(run_new ro --json upgrade plan 2>/dev/null) || {
  run_new ro upgrade plan >&2 2>&1 || true
  die "the upgrade plan failed (the product's message is above, if it printed one)." "no upgrade can be applied until the plan succeeds." "Fix what the message names, for example a database newer than this release needs the release that made it. Nothing was changed."
}
jfield() { printf '%s\n' "$plan_json" | sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\\{0,1\\}\\([^\",}]*\\)\"\\{0,1\\}.*/\\1/p" | head -n 1; }
plan_digest=$(jfield plan_digest)
valid_hex "$plan_digest" || die "the plan's digest was not found in its JSON form." "apply only runs the plan you reviewed, and it needs that digest." "Run plan again. Nothing was changed."
status=$(jfield status); cur=$(jfield current_schema); tgt=$(jfield target_schema)
was_paused=$(jfield paused); was_drain=$(jfield workers_drain)
case "$status" in UPGRADE_REQUIRED|UP_TO_DATE|FRESH_INSTALL) ;; *) die "the plan reported an unexpected status '$status'." "an unknown plan is never applied." "Run plan again; if it repeats, the image may not be a ForgeCommand release. Nothing was changed." ;; esac
digest=$(printf 'upgrade\n%s\n%s\n%s\n%s\n' "$plan_digest" "$image" "$image_id" "$source_volume" | sha256sum | cut -d' ' -f1)
pending=$(printf '%s\n' "$plan_json" | grep -c '"script"' || true)
non_atomic=$(printf '%s\n' "$plan_json" | tr -d '\n ' | sed -n 's/.*"non_atomic_steps":\[\([^]]*\)\].*/\1/p')

if [ "$mode" = plan ]; then
  echo "Controller image now:   ${old_image:-unknown}"
  echo "New image:              $image"
  echo "State volume:           $source_volume (mounted read-only for this plan; nothing was written)"
  if [ "$serving" -eq 1 ]; then echo "Controller:             running"; else echo "Controller:             NOT running (stopped, or restarting): apply will need --force-quiesce"; fi
  echo "Schema:                 current ${cur:-none} -> target $tgt ($status)"
  case "$status" in
    UPGRADE_REQUIRED)
      echo "Migration steps:        $pending pending${non_atomic:+; not atomic (cannot roll back by themselves): $non_atomic}"
      echo "What apply will do:"
      if [ "$serving" -eq 1 ]; then
        echo "  1. pause and drain the running controller (old image), then write a backup on it; it stops here if the backup fails (nothing is stopped)"
        echo "  2. stop the controller"
      else
        echo "  1. skip pause and backup on a controller that is not running"
        echo "  2. make sure the controller is stopped"
      fi
      echo "  3. run 'upgrade apply' with $image: it writes its own verified pre-migration backup, migrates and checks the result"
      echo "  4. record $image in .env, start the controller, wait for it to be healthy"
      echo "  5. print the resume commands for the switches this run set (nothing is resumed for you)"
      echo "If step 3 fails the new image is not started; the old image is untouched and the backup is named." ;;
    UP_TO_DATE) echo "No migration is pending: apply only records $image in .env and restarts the controller." ;;
    FRESH_INSTALL) echo "The volume holds no database yet: apply only records $image in .env and starts the controller." ;;
  esac
  echo
  echo "Nothing was stopped, started or changed. To apply, run:"
  hint="sh $0 apply --image $image --source-volume $source_volume --confirm $digest"
  if [ "$serving" -eq 0 ] && [ "$status" = UPGRADE_REQUIRED ]; then hint="$hint --force-quiesce"; fi
  if [ $# -gt 0 ]; then hint="$hint -- $*"; fi
  printf '%s\n' "$hint"
  exit 0
fi

# ---- apply ----
valid_hex "$confirm" || die "--confirm DIGEST is missing or is not a 64-character digest." "the upgrade only runs the plan you reviewed." "Run 'upgrade.sh plan --image $image' and pass the digest it prints. Nothing was changed."
[ "$confirm" = "$digest" ] || die "the confirmation digest does not match this plan (the database, the image or the volume changed since the plan)." "apply only runs the plan you reviewed." "Run plan again with the same options and confirm the digest it prints. Nothing was changed."

cargs=""; if [ $# -gt 0 ]; then cargs=" $*"; fi
cexec() { docker compose "$@" ; }
# The running (old) controller may be any release: releases before the `workers drain` form only know `workers-drain`.  Try the current form, then the old one.
workers_switch() { # $1 drain or resume, rest: compose arguments
  verb=$1; shift
  cexec "$@" exec -T forgecommand forgecommand-entrypoint workers "$verb" 2>/dev/null || cexec "$@" exec -T forgecommand forgecommand-entrypoint "workers-$verb"
}
set_pause=0; set_drain=0; backup_name=""
if [ "$status" = UPGRADE_REQUIRED ]; then
  if [ "$serving" -eq 1 ]; then
    if [ "$was_paused" != true ]; then
      if cexec "$@" exec -T forgecommand forgecommand-entrypoint pause; then set_pause=1
      elif [ "$force" -eq 0 ]; then die "the running controller could not be paused." "the upgrade must not start while work is in flight." "Check 'docker compose${cargs} ps' and 'docker compose${cargs} logs forgecommand', or pass --force-quiesce if you know no work is in flight. Nothing was stopped or changed."; fi
    fi
    if [ "$was_drain" != true ]; then
      if workers_switch drain "$@"; then set_drain=1
      elif [ "$force" -eq 0 ]; then
        if [ "$set_pause" -eq 1 ]; then cexec "$@" exec -T forgecommand forgecommand-entrypoint resume >/dev/null 2>&1 || true; fi
        die "the running controller's workers could not be drained." "the upgrade must not start while workers hold work." "Check 'docker compose${cargs} logs forgecommand', or pass --force-quiesce if you know no work is in flight. The pause this run set was lifted; nothing was stopped."
      fi
    fi
    undo_switches() {
      if [ "$set_pause" -eq 1 ]; then cexec "$@" exec -T forgecommand forgecommand-entrypoint resume >/dev/null 2>&1 || true; fi
      if [ "$set_drain" -eq 1 ]; then workers_switch resume "$@" >/dev/null 2>&1 || true; fi
    }
    if ! backup_out=$(cexec "$@" exec -T forgecommand forgecommand-entrypoint backup create --include-config 2>&1); then
      printf '%s\n' "$backup_out" >&2
      undo_switches "$@"
      die "the backup on the running controller failed (its message is above)." "an upgrade without a backup could not be undone, so it was refused." "Fix what the message names (often free space on the state volume), then run plan and apply again. Nothing was stopped; the pause and drain this run set were lifted."
    fi
    printf '%s\n' "$backup_out"
    backup_name=$(printf '%s\n' "$backup_out" | sed -n 's/.*\(forgecommand-backup[-_][0-9A-Za-z_.-]*\).*/\1/p' | head -n 1)
  else
    echo "The controller is not running (stopped or restarting), so there is nothing to pause or back up on it."
    [ "$force" -eq 1 ] || die "the controller is not running and was not paused and drained." "the upgrade refuses a controller that was not quiesced, and a stopped one cannot be paused." "If no work is in flight (the usual case for a controller that cannot start), run it again with --force-quiesce. Nothing was changed."
    echo "--force-quiesce given: 'upgrade apply' writes its own verified pre-migration backup before it migrates."
  fi
fi

cexec "$@" stop forgecommand || die "could not stop the controller." "the state volume must not be in use while it is migrated." "Check 'docker compose${cargs} ps' and run the command again. Nothing was migrated."
if [ "$status" = UPGRADE_REQUIRED ]; then
  apply_args="--confirm $plan_digest"
  if [ "$force" -eq 1 ]; then apply_args="$apply_args --force-quiesce"; fi
  # shellcheck disable=SC2086
  if ! run_new rw upgrade apply $apply_args; then
    die "'upgrade apply' with $image failed (its message is above); the new image was NOT started." "the database may or may not have changed; the product's message says which, and the old image and the backups are untouched. The controller is stopped." "If the message says nothing was changed, start the old image again: docker compose${cargs} up -d (and resume with: docker compose${cargs} exec forgecommand forgecommand-entrypoint resume). Otherwise restore the backup${backup_name:+ $backup_name} (or the PRE_UPGRADE one named above) with sh deploy/compose/restore.sh plan --backup NAME."
  fi
fi

# ---- record the new image and start ----
if [ "$plain_compose" -eq 1 ]; then
  sp=$(sh deploy/compose/settings.sh plan --image "$image" 2>&1 || true)
  sd=$(printf '%s\n' "$sp" | sed -n 's/^Plan digest: \([0-9a-f]\{64\}\)$/\1/p' | head -n 1)
  valid_hex "$sd" || die "settings.sh did not give a plan for the new image (its output: $(printf '%s' "$sp" | tail -n 2 | tr '\n' ' '))." "the migration is done but the image was not recorded, so Compose would start the old image." "Run: sh deploy/compose/settings.sh plan --image $image, then apply with its digest, then docker compose up -d. The controller is stopped."
  sh deploy/compose/settings.sh apply --confirm "$sd" --image "$image" || die "settings.sh could not record the new image." "the migration is done but Compose would start the old image." "Fix the error above, then run: sh deploy/compose/settings.sh plan --image $image and apply it, then docker compose up -d. The controller is stopped."
else
  # An explicit compose file: record the image in the .env beside the first compose file, keeping a copy.
  envf="$env_dir/.env"; stamp=$(date -u +%Y%m%d%H%M%S)
  if [ -f "$envf" ]; then cp -p "$envf" "$envf.before-upgrade-$stamp" || die "could not keep a copy of $envf." "the previous settings would be lost." "Check that $env_dir is writable. The controller is stopped; the migration is done."; fi
  { if [ -f "$envf" ]; then grep -v '^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}FORGECOMMAND_IMAGE[[:space:]]*=' "$envf" || true; fi; printf 'FORGECOMMAND_IMAGE=%s\n' "$image"; } > "$envf.upgrade-tmp-$$" && mv -f "$envf.upgrade-tmp-$$" "$envf" \
    || die "could not write $envf." "Compose would start the old image." "Set FORGECOMMAND_IMAGE=$image in $envf yourself, then run docker compose${cargs} up -d."
fi
cexec "$@" up -d || die "Compose could not start the controller on $image." "the migration is done and the new image is recorded, but the controller is not running." "Fix the error above and run: docker compose${cargs} up -d. The backup${backup_name:+ $backup_name} is untouched."

# ---- wait for health ----
waited=0; health=""
cid=$(cexec "$@" ps -aq forgecommand 2>/dev/null | head -n 1 || true)
while [ "$waited" -lt "$HEALTH_WAIT" ]; do
  health=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid" 2>/dev/null || true)
  case "$health" in healthy) break ;; esac
  sleep 3; waited=$((waited + 3))
done
[ "$health" = healthy ] || die "the controller did not report healthy within ${HEALTH_WAIT}s (health: ${health:-unknown})." "the upgrade is done, but the new controller is not yet confirmed to serve." "Check: docker compose${cargs} logs forgecommand. The backup${backup_name:+ $backup_name} is untouched; nothing was resumed."

echo
echo "Upgraded: schema ${cur:-none} -> $tgt, image $image, state volume $source_volume. The controller is healthy."
if [ -n "$backup_name" ]; then echo "Backup written before the upgrade: $backup_name (on the state volume; copy it off the machine as the guide shows)."; fi
if [ -n "$old_image" ] && [ "$old_image" != "$image" ]; then echo "The old image $old_image was left on this host untouched."; fi
if [ "$set_pause" -eq 1 ] || [ "$set_drain" -eq 1 ]; then
  echo "This run paused/drained the controller; review it ('docker compose${cargs} exec forgecommand forgecommand-entrypoint doctor'), then resume only what this run set:"
  if [ "$set_pause" -eq 1 ]; then echo "  docker compose${cargs} exec forgecommand forgecommand-entrypoint resume"; fi
  if [ "$set_drain" -eq 1 ]; then echo "  docker compose${cargs} exec forgecommand forgecommand-entrypoint workers resume"; fi
  if [ "$was_paused" = true ] || [ "$was_drain" = true ]; then echo "(A switch that was already on before this run was left on.)"; fi
else
  echo "This run set no pause or drain, so there is nothing to resume from it."
fi
