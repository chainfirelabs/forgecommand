#!/bin/sh
# ForgeCommand container restore: one guided command that restores a backup into a NEW state volume and points Compose at it.
# Needs only the docker CLI.  Run from the repository root, like every guide command.  See `restore.sh -h`.
#
# It never writes to the current state volume (it is always mounted read-only), never removes a volume it did not create in
# the same run, never runs `down -v`, never clears the emergency stop and never edits compose.yaml.
set -eu

IMAGE_STATE_DIR=/var/lib/forgecommand
# Items the backup does not hold (paths relative to the state root): the list in src/forgecommand/backups.py (KEEP_BESIDE), which tests pin equal to this one.
CARRY_ITEMS=".runtime/state/machine-ca .runtime/state/web-tls .runtime/state/credential-key .runtime/state/oidc .runtime/state/keys .runtime/state/backup-hmac.key .runtime/documents .runtime/skills .runtime/requests .runtime/folder-copies .runtime/backups .runtime/setting-change .runtime/endpoint-add .runtime/endpoint-telemetry .runtime/endpoint-upgrade .runtime/endpoint-remove .runtime/model-change .runtime/repo-add agent-program"
HARDEN="--user 10001:10001 --network none --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m,mode=1777 -e HOME=/tmp"

usage() {
  cat <<'USAGE'
Usage:
  restore.sh plan  --backup NAME [options] [-- COMPOSE-ARGS]
  restore.sh apply --backup NAME --confirm DIGEST [options] [-- COMPOSE-ARGS]
  restore.sh use-volume NAME [-- COMPOSE-ARGS]

plan        Read-only. Shows the restore plan, the new volume it would create, the items it would carry over
            and the exact apply command. Nothing is stopped, created or changed.
apply       Stops the controller, creates a new state volume, restores the backup into it, carries over the items a
            backup does not hold, switches Compose to the new volume (FORGECOMMAND_STATE_VOLUME in .env: the one in the
            repository root when COMPOSE_FILE is set up there, otherwise the one beside the first compose file) and starts it. The restored controller starts emergency-stopped.
use-volume  Switches Compose to an existing state volume (also the way back to the previous one). It never
            creates or removes a volume.

Options (plan and apply):
  --backup NAME            backup folder name, or the full path `backup create` printed (required). A full path
                           must be inside the backups location: the folder given with --backup-dir, or the
                           backups inside the current state volume
  --backup-dir HOSTPATH    absolute host folder that holds the backup; mounted read-only. Default: the backups
                           inside the current state volume
  --expected-sha256 HEX    the manifest SHA-256 you recorded when the backup was made (proves every file), or
                           its database SHA-256 (proves the database only); needed when the backup cannot be
                           authenticated
  --accept-unverified-config  (apply) with a database SHA-256: also restore the configuration and documents
                           the plan lists as unverified, after you have read them
  --source-volume VOLUME   the current state volume (default: read from the running controller's mount)
  --image IMAGE            the controller image to run the restore with (default: the running controller's image)
  --confirm DIGEST         (apply) the plan digest the plan printed
  --no-carry               (apply) do not copy the keep-beside items; they are listed instead
  -h, --help               this text

COMPOSE-ARGS follow `--` and are passed to docker compose, so overlays and -p are kept for the stop and the start. Default:
plain `docker compose` when .env sets COMPOSE_FILE (see settings.sh); otherwise the Compose files the running forgecommand container was started with (read from its labels), or -f deploy/compose/compose.yaml when there is none.
USAGE
}

die() { # what failed, why it matters, what to do next
  printf 'restore.sh: %s\n  Why it matters: %s\n  What to do: %s\n' "$1" "$2" "$3" >&2
  exit 1
}

valid_name() { # $1 value; letters, digits, _ . - only, starting with a letter or digit
  case "$1" in
    ''|*[!A-Za-z0-9_.-]*|[_.-]*) return 1 ;;
  esac
  return 0
}

valid_hex() {
  case "$1" in
    *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#1}" -eq 64 ]
}

# The .env rewrite understands exactly two forms of the key: KEY=value and export KEY=value (spaces around the = are fine).  Compose also
# reads "KEY: value" and a bare "KEY"; a line in any such form is refused, never guessed at.  Comment lines are kept untouched.
# env_check DIR refuses before anything is stopped or created; write_env then rewrites, and env_effective proves Compose really uses the new name.
env_check() {
  env_file="$1/.env"
  [ -f "$env_file" ] || return 0
  env_bad=$(awk '
    /^[ \t]*#/ { next }
    /^[ \t]*(export[ \t]+)?FORGECOMMAND_STATE_VOLUME[ \t]*=/ { next }
    /^[ \t]*(export[ \t]+)?FORGECOMMAND_STATE_VOLUME([^A-Za-z0-9_]|$)/ { print NR; exit }
  ' "$env_file") || env_bad=""
  if [ -n "$env_bad" ]; then
    die "line $env_bad of $env_file names FORGECOMMAND_STATE_VOLUME in a form this script does not rewrite." "Compose reads that form too, and rewriting only part of it could leave Compose on the old volume." "Change that line to the plain form FORGECOMMAND_STATE_VOLUME=value (or remove it), then run the command again. Nothing was changed."
  fi
}

# Writes FORGECOMMAND_STATE_VOLUME=$2 into the .env file in directory $1: only that key's line is replaced (or added), every other
# line is kept, the previous file is kept as .env.before-restore-$3, and the new file is renamed into place.
write_env() {
  env_dir=$1; env_value=$2; env_stamp=$3
  env_file="$env_dir/.env"
  env_tmp="$env_dir/.env.restore-tmp-$$"
  if [ -f "$env_file" ]; then
    cp -p "$env_file" "$env_dir/.env.before-restore-$env_stamp" || die "could not keep a copy of $env_file." "the previous settings would be lost if the new file were wrong." "Check that $env_dir is writable and run the command again."
    ( umask 077; : > "$env_tmp" ) && cp -p "$env_file" "$env_tmp"
    ENV_VALUE=$env_value awk '
      BEGIN { done = 0; line = "FORGECOMMAND_STATE_VOLUME=" ENVIRON["ENV_VALUE"] }
      /^[ \t]*#/ { print; next }
      /^[ \t]*(export[ \t]+)?FORGECOMMAND_STATE_VOLUME[ \t]*=/ { if (!done) { print line; done = 1 } ; next }
      { print }
      END { if (!done) print line }
    ' "$env_file" > "$env_tmp" || { rm -f "$env_tmp"; die "could not write the new $env_file." "Compose would keep using the old state volume." "Check that $env_dir is writable; the previous file is untouched."; }
  else
    ( umask 077; printf 'FORGECOMMAND_STATE_VOLUME=%s\n' "$env_value" > "$env_tmp" ) || die "could not write $env_file." "Compose would keep using the old state volume." "Check that $env_dir is writable."
  fi
  mv -f "$env_tmp" "$env_file" || { rm -f "$env_tmp"; die "could not move the new $env_file into place." "Compose would keep using the old state volume." "Check that $env_dir is writable; the previous file is untouched."; }
}

# After write_env: Compose itself must now resolve the state volume to $1 (it reads .env its own way).  If it does not, the previous .env
# ($3 = its stamp; no copy means there was none) is put back and the command stops before anything is started.
env_effective() {
  eff_value=$1; eff_dir=$2; eff_stamp=$3; shift 3
  if docker compose "$@" config 2>/dev/null | sed 's/^[[:space:]]*//' | grep -Fqx "name: $eff_value"; then return 0; fi
  if [ -f "$eff_dir/.env.before-restore-$eff_stamp" ]; then mv -f "$eff_dir/.env.before-restore-$eff_stamp" "$eff_dir/.env"; else rm -f "$eff_dir/.env"; fi
  die "Compose does not resolve the state volume to $eff_value after the $eff_dir/.env change." "starting now would use a different volume than the one you chose; the previous .env was put back." "Look at $eff_dir/.env (a quoted value spanning lines, or an unusual layout, can hide the key), fix it, then run: sh $0 use-volume $eff_value -- $*. Nothing was started."
}

if [ $# -eq 0 ]; then usage >&2; exit 2; fi
mode=$1; shift
case "$mode" in
  -h|--help|help) usage; exit 0 ;;
  plan|apply|use-volume) ;;
  *) usage >&2; die "unknown command '$mode'." "nothing was run." "Use plan, apply or use-volume (restore.sh -h shows the options)." ;;
esac

backup=""; backup_dir=""; expected=""; source_volume=""; image=""; confirm=""; no_carry=0; target_volume=""; accept_unverified=0
if [ "$mode" = use-volume ]; then
  if [ $# -gt 0 ] && [ "$1" != "--" ] && [ "$1" != "-h" ] && [ "$1" != "--help" ]; then target_volume=$1; shift; fi
fi
while [ $# -gt 0 ]; do
  case "$1" in
    --) shift; break ;;
    -h|--help) usage; exit 0 ;;
    --no-carry) no_carry=1; shift ;;
    --accept-unverified-config) accept_unverified=1; shift ;;
    --backup|--backup-dir|--expected-sha256|--source-volume|--image|--confirm)
      [ $# -ge 2 ] || die "$1 needs a value." "nothing was run." "Add the value after $1 (restore.sh -h shows the options)."
      case "$1" in
        --backup) backup=$2 ;; --backup-dir) backup_dir=$2 ;; --expected-sha256) expected=$2 ;;
        --source-volume) source_volume=$2 ;; --image) image=$2 ;; --confirm) confirm=$2 ;;
      esac
      shift 2 ;;
    *) die "unknown option '$1'." "nothing was run." "Run restore.sh -h for the options; Compose arguments go after --." ;;
  esac
done
# With no Compose arguments and a COMPOSE_FILE set up (by deploy/compose/settings.sh in ./.env, or in the environment), plain `docker compose` is used,
# so the overlays that setting names are kept; Compose then reads ./.env (the folder it runs in), and that is the file this script rewrites.
plain_compose=0; files_note=""
if [ $# -eq 0 ]; then
  if [ -n "${COMPOSE_FILE:-}" ] || { [ -f .env ] && grep -Eq '^[[:space:]]*(export[[:space:]]+)?COMPOSE_FILE[[:space:]]*=' .env; }; then plain_compose=1
  else
    set -- -f deploy/compose/compose.yaml
    files_note="Compose files: deploy/compose/compose.yaml"
    # A stack started with overlays (`-f base -f overlay up -d`) has its file list in the running container's Compose labels; reuse it so a
    # stop and start does not drop the overlays.  No container found: keep the base file (later steps refuse as before).
    base_cid=$(docker compose -f deploy/compose/compose.yaml ps -aq forgecommand 2>/dev/null | head -n 1 || true)
    if [ -n "$base_cid" ]; then
      label_files=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$base_cid" 2>/dev/null || true)
      files_form="restore.sh $mode ... -- -f FILE1 -f FILE2 (the files in order), or set COMPOSE_FILE=FILE1:FILE2 with 'sh deploy/compose/settings.sh plan --overlay NAME' and apply"
      [ -n "$label_files" ] || die "the running forgecommand container does not say which Compose files started it." "without the list, a stop and start could drop overlay files (for example the agent overlay) the stack was started with." "Rerun with the files named: $files_form. Nothing was changed."
      base_abs=$(cd deploy/compose 2>/dev/null && printf '%s/compose.yaml' "$(pwd -P)") || base_abs=""
      only_base=0
      case "$label_files" in
        *,*) ;;
        *) if [ -n "$base_abs" ] && [ -f "$label_files" ] && [ "$(cd "$(dirname "$label_files")" && printf '%s/%s' "$(pwd -P)" "$(basename "$label_files")")" = "$base_abs" ]; then only_base=1; fi ;;
      esac
      if [ "$only_base" -eq 0 ]; then
        old_ifs=$IFS; IFS=,; set -f
        # shellcheck disable=SC2086  # split on commas on purpose
        set -- $label_files
        IFS=$old_ifs; set +f
        for lf in "$@"; do
          case "$lf" in
            ''|*[[:space:]:,]*) die "the running container's Compose file list ($label_files) holds a path with a space, a colon or a comma, or an empty entry." "such a path cannot be passed safely on to Compose." "Rerun with the files named: $files_form. Nothing was changed." ;;
          esac
          [ -f "$lf" ] || die "the running container was started with the Compose file $lf, which is not on this host." "restoring without it would stop and start the stack without that overlay." "Put the file back, or rerun with the files that exist: $files_form. Nothing was changed."
        done
        new_args=""
        for lf in "$@"; do new_args="$new_args
$lf"; done
        files_joined=$(printf '%s' "$label_files" | sed 's/,/, /g')
        files_note="Compose files (from the running container): $files_joined"
        set --
        old_ifs=$IFS; IFS='
'; set -f
        # shellcheck disable=SC2086
        for lf in $new_args; do [ -n "$lf" ] && set -- "$@" -f "$lf"; done
        IFS=$old_ifs; set +f
      fi
    fi
  fi
fi

# What the compose arguments name: the first compose file's folder (where Compose reads .env) and an explicit project name.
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

command -v docker >/dev/null 2>&1 || die "the docker command was not found." "the restore is run with the docker command-line tool only." "Install Docker, or run this on the host where the controller's containers run."
[ -z "$files_note" ] || echo "$files_note"

case "$mode" in
use-volume)
  valid_name "$target_volume" || die "use-volume needs a volume name (letters, digits, _ . -)." "nothing was run." "Run: sh $0 use-volume VOLUME_NAME"
  ;;
*)
  case "$backup" in
    */*)
      backup_given=$backup; backup_parent=$(dirname "$backup_given"); backup=$(basename "$backup_given")
      if [ -n "$backup_dir" ]; then backup_home=${backup_dir%/}; [ -n "$backup_home" ] || backup_home=/
        [ "$backup_parent" = "$backup_home" ] || die "--backup $backup_given is not inside the backups folder $backup_dir." "the restore only reads backups from the one backups location, so a path elsewhere could read the wrong files." "Pass just the folder name (--backup $backup), or give the folder that holds it with --backup-dir. Nothing was changed."
      else
        case "$backup_parent" in
          */.runtime/backups) ;;
          *) die "--backup $backup_given is not inside the backups location." "without --backup-dir the restore reads backups from the current state volume only, so a path elsewhere could read the wrong files." "Pass just the folder name (--backup $backup), or add --backup-dir with the folder that holds it. Nothing was changed." ;;
        esac
      fi ;;
  esac
  valid_name "$backup" || die "--backup NAME is missing or not a plain backup folder name." "the restore needs to know exactly which backup to use." "Pass --backup NAME (the folder name under the backups folder, for example forgecommand-backup_2026-10-07_03-17-00)."
  if [ -n "$expected" ]; then valid_hex "$expected" || die "--expected-sha256 must be 64 lowercase hexadecimal characters." "a wrong checksum cannot prove the backup is the one you meant." "Copy the manifest_sha256 (or the database_sha256) that 'backup create' printed when the backup was made."; fi
  if [ -n "$backup_dir" ]; then
    case "$backup_dir" in /*) ;; *) die "--backup-dir must be an absolute host path." "Docker would treat a relative name as a volume, not a folder." "Pass the full path, for example /srv/backups." ;; esac
    case "$backup_dir" in
      *[[:space:]:*?[]*) die "--backup-dir $backup_dir contains a space, a colon or one of * ? [." "the path is handed to Docker as one --volume word, and those characters would split or change it, so a different folder could be mounted." "Use a folder whose path has none of them (for example move or link the backups to /srv/backups). Nothing was changed." ;;
    esac
    [ -d "$backup_dir" ] || die "--backup-dir $backup_dir is not a folder." "the backup cannot be read from it." "Check the path."
  fi
  if [ -n "$source_volume" ]; then valid_name "$source_volume" || die "--source-volume is not a valid volume name." "nothing was run." "Pass the name shown by 'docker volume ls'."; fi
  ;;
esac

if [ "$mode" != plan ]; then
  # Step 1 (apply, use-volume): refusals before anything is stopped or created.
  if [ -n "${FORGECOMMAND_STATE_VOLUME:-}" ]; then
    die "FORGECOMMAND_STATE_VOLUME is set in this shell's environment." "an environment value overrides the .env file, so Compose would keep using that volume and the switch would silently not happen." "Unset it (unset FORGECOMMAND_STATE_VOLUME) and run the command again. Nothing was changed."
  fi
  if [ -L "$env_dir/.env" ]; then
    die "$env_dir/.env is a symbolic link." "the switch rewrites that file, and replacing a link would change a file somewhere else or break the link." "Replace the link with a regular file (or remove it), then run the command again. Nothing was changed."
  fi
  env_check "$env_dir"
fi

if [ "$mode" = use-volume ]; then
  docker volume inspect "$target_volume" >/dev/null 2>&1 || die "the volume $target_volume does not exist." "use-volume only switches to a volume that is already there; it never creates one." "Check the name with 'docker volume ls'. Nothing was changed."
  stamp=$(date -u +%Y%m%d%H%M%S)
  docker compose "$@" stop forgecommand || die "could not stop the controller." "the state volume must not be in use while Compose is switched." "Check 'docker compose $* ps' and run the command again. Nothing else was changed."
  write_env "$env_dir" "$target_volume" "$stamp"
  env_effective "$target_volume" "$env_dir" "$stamp" "$@"
  docker compose "$@" up -d || die "Compose could not start the controller on $target_volume." "the controller is stopped; $env_dir/.env now names $target_volume." "Fix the error above and run 'docker compose $* up -d'. To go back, restore the .env.before-restore-$stamp copy if it exists."
  printf 'Compose now uses the state volume %s (set in %s/.env). Nothing was created or removed.\n' "$target_volume" "$env_dir"
  exit 0
fi

# ---- plan and apply: find the current controller, its state volume and its image ----
cid=$(docker compose "$@" ps -aq forgecommand 2>/dev/null | head -n 1 || true)
if { [ -z "$source_volume" ] || [ -z "$image" ]; } && [ -z "$cid" ]; then
  die "no forgecommand container was found for these Compose arguments." "the current state volume and image are read from it, and without them the restore cannot tell which data to protect." "Start the stack once, or pass --source-volume VOLUME and --image IMAGE (see 'docker volume ls'). Nothing was changed."
fi
if [ -z "$source_volume" ]; then
  source_volume=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/forgecommand"}}{{.Name}}{{end}}{{end}}' "$cid" 2>/dev/null || true)
  [ -n "$source_volume" ] || die "the controller's state is not a named volume." "the restore only reads a named volume so it can be mounted read-only." "Pass --source-volume VOLUME. Nothing was changed."
fi
docker volume inspect "$source_volume" >/dev/null 2>&1 || die "the source volume $source_volume is not known to Docker." "restoring from an unknown volume could read the wrong data." "Check 'docker volume ls' and pass --source-volume VOLUME. Nothing was changed."
if [ -z "$image" ]; then
  image=$(docker inspect --format '{{.Config.Image}}' "$cid" 2>/dev/null || true)
  [ -n "$image" ] || die "could not read the controller's image." "the restore runs with the same image." "Pass --image IMAGE. Nothing was changed."
fi
project=$project_arg
if [ -z "$project" ]; then project=${COMPOSE_PROJECT_NAME:-}; fi
if [ -z "$project" ] && [ -n "$cid" ]; then project=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$cid" 2>/dev/null || true); fi
if [ -z "$project" ]; then project=forgecommand; fi

if [ -n "$backup_dir" ]; then
  backup_mount="--volume $backup_dir:/backups:ro"; backup_path="/backups/$backup"
else
  backup_mount=""; backup_path="/source/.runtime/backups/$backup"
fi
expected_arg=""
if [ -n "$expected" ]; then expected_arg="--expected-sha256 $expected"; fi
accept_arg=""
if [ "$accept_unverified" = 1 ]; then accept_arg="--accept-unverified-config"; fi
# shellcheck disable=SC2086  # HARDEN, backup_mount and expected_arg are fixed words
run_restore() { # $1 plan|apply, rest: extra docker run options before the image are in $RUN_EXTRA
  docker run --rm $HARDEN $RUN_EXTRA --volume "$source_volume":/source:ro $backup_mount --entrypoint forgecommand "$image" \
    $GLOBAL_EXTRA --root /source restore "$1" --from "$backup_path" --into "$IMAGE_STATE_DIR" $expected_arg $RESTORE_EXTRA
}

apply_hint="sh $0 apply --backup $backup"
if [ -n "$backup_dir" ]; then apply_hint="$apply_hint --backup-dir $backup_dir"; fi
if [ -n "$expected" ]; then apply_hint="$apply_hint --expected-sha256 $expected"; fi
if [ "$accept_unverified" = 1 ]; then apply_hint="$apply_hint --accept-unverified-config"; fi
apply_hint="$apply_hint --source-volume $source_volume --image $image --confirm DIGEST -- $*"

if [ "$mode" = plan ]; then
  RUN_EXTRA="--tmpfs $IMAGE_STATE_DIR:rw,nosuid,nodev,uid=10001,gid=10001,mode=0700,size=2g"; RESTORE_EXTRA=""; GLOBAL_EXTRA=""
  plan_out=$(run_restore plan) || die "the restore plan failed (the product's message is above)." "no restore can be applied until the plan succeeds." "Fix what the message names, for example check the backup name and the checksum, then run plan again. Nothing was changed."
  # The readable plan shows the digest shortened.  The full digest comes from the same plan in the product's JSON form (--json), and must be 64 hex characters.
  GLOBAL_EXTRA="--json"
  plan_json=$(run_restore plan) || die "the restore plan could not be read in JSON form." "the full plan digest that apply needs comes from it." "Run plan again; if it keeps failing, copy the digest from the readable plan's 'restore apply ... --confirm' line. Nothing was changed."
  digest=$(printf '%s\n' "$plan_json" | sed -n 's/.*"plan_digest"[[:space:]]*:[[:space:]]*"\([0-9a-f]\{64\}\)".*/\1/p' | head -n 1)
  [ -n "$digest" ] || die "the plan's digest was not found in its JSON form." "apply only runs the plan you reviewed, and it needs that digest." "Run plan again. Nothing was changed."
  # The source is read-only on purpose, so the product cannot write its usual log line there; that note is replaced by one that says why.
  printf '%s\n' "$plan_out" | grep -v '^(Result not logged: '
  echo "(The plan is not logged: the source volume is mounted read-only, so the restore plan cannot change it.)"
  # shellcheck disable=SC2086
  present=$(docker run --rm $HARDEN --volume "$source_volume":/source:ro --entrypoint sh "$image" -c 'for i in '"$CARRY_ITEMS"'; do [ -e "/source/$i" ] && echo "$i"; done; true' 2>/dev/null || true)
  config_note=$(printf '%s\n' "$plan_json" | grep -q '"config_included"[[:space:]]*:[[:space:]]*true' && echo "restored from the backup" || echo "the backup holds none: config/ is carried from the source volume (files the restore wrote are never overwritten)")
  echo
  echo "Source volume (read-only):  $source_volume"
  echo "Image:                      $image"
  echo "New volume it will create:  ${project}_forgecommand-state-restored-<UTC time of the apply>"
  echo "Configuration (config/):    $config_note"
  echo "Items it will carry over from the source volume (the backup does not hold them):"
  if [ -n "$present" ]; then printf '%s\n' "$present" | sed 's/^/  - /'; else echo "  (none of them are present in the source volume)"; fi
  echo
  echo "Nothing was stopped, created or changed. To apply, run:"
  printf '%s\n' "$apply_hint" | sed "s/--confirm DIGEST/--confirm $digest/"
  exit 0
fi

# ---- apply ----
valid_hex "$confirm" || die "--confirm DIGEST is missing or is not a 64-character plan digest." "the restore only runs the plan you reviewed." "Run 'restore.sh plan ...' and pass the digest it prints. Nothing was changed."
stamp=$(date -u +%Y%m%d%H%M%S)
new_volume="${project}_forgecommand-state-restored-$stamp"
if docker volume inspect "$new_volume" >/dev/null 2>&1; then
  die "the volume $new_volume already exists." "the restore only ever writes into a volume it creates itself." "Wait a second and run the command again. Nothing was changed."
fi

docker compose "$@" stop forgecommand || die "could not stop the controller." "the current state must not change while the restore reads it." "Check 'docker compose $* ps' and run the command again. Nothing else was changed."
docker volume create --label "com.docker.compose.project=$project" --label "com.docker.compose.volume=forgecommand-state" "$new_volume" >/dev/null || die "could not create the volume $new_volume." "there is nowhere to restore into." "Check that Docker is running. The controller is stopped; start it again with: docker compose $* up -d"
RUN_EXTRA="--volume $new_volume:$IMAGE_STATE_DIR"; RESTORE_EXTRA="--confirm $confirm $accept_arg"; GLOBAL_EXTRA=""
# The product's output is shown in full except its "could not write the log" note: the source volume is read-only on purpose.
if apply_out=$(run_restore apply 2>&1); then apply_ok=1; else apply_ok=0; fi
printf '%s\n' "$apply_out" | grep -v '^(Result not logged: '
if [ "$apply_ok" -eq 0 ]; then
  # Only the volume this run created is removed; the source volume and every other volume stay.
  docker volume rm "$new_volume" >/dev/null 2>&1 || true
  die "the restore did not complete (the product's message is above); the new volume $new_volume was removed." "nothing was kept from this attempt; the current state volume $source_volume is untouched." "Fix what the message names (run plan again if the digest or the backup changed). The controller is stopped; to start it on the current volume run: docker compose $* up -d"
fi

# The configuration comes first and is never skipped: a backup made without --include-config holds no config/, and a controller started on a volume with no
# controller.json would be given the image's default configuration (no model servers, no repositories).  Entries the restore wrote are never overwritten.
# shellcheck disable=SC2086
config_out=$(docker run --rm $HARDEN --volume "$source_volume":/source:ro --volume "$new_volume":/target --entrypoint sh "$image" -c '
    set -eu
    if [ -f /target/config/controller.json ]; then echo "config: restored from the backup"; exit 0; fi
    if [ ! -f /source/config/controller.json ]; then echo "config: none"; exit 3; fi
    mkdir -p /target/config
    for entry in /source/config/* /source/config/.[!.]*; do
      [ -e "$entry" ] || continue
      [ -e "/target/config/$(basename "$entry")" ] && continue
      cp -a "$entry" /target/config/
    done
    echo "config: carried from the old volume"') && config_rc=0 || config_rc=$?
printf '%s\n' "$config_out"
if [ "$config_rc" -ne 0 ]; then
  die "neither the backup nor the source volume $source_volume holds config/controller.json; the new volume $new_volume was kept and the controller is stopped." "a controller started now would be given the image's default configuration, with no model servers and no repositories." "Put the old install's config/ folder into $new_volume (it must contain controller.json), then run: sh $0 use-volume $new_volume -- $*. Or make a backup of an install that has it with: backup create --include-config. The current volume $source_volume is untouched."
fi

if [ "$no_carry" -eq 1 ]; then
  echo "Not carried over (--no-carry). Copy these by hand from the source volume into the restored one, keeping their modes:"
  for item in $CARRY_ITEMS; do echo "  - $item"; done
else
  # One throwaway container, uid 10001, cp -a (modes kept), never over an existing path, never through the host filesystem.
  # chmod 0700 /target/.runtime: images before this fix created that parent folder with the default mode (0755); everything inside it is private.
  # shellcheck disable=SC2086
  if ! docker run --rm $HARDEN --volume "$source_volume":/source:ro --volume "$new_volume":/target --entrypoint sh "$image" -c '
      set -eu
      for item in '"$CARRY_ITEMS"'; do
        [ -e "/source/$item" ] || continue
        mkdir -p /target/.runtime
        chmod 0700 /target/.runtime
        if [ -e "/target/$item" ]; then echo "kept as restored: $item"; continue; fi
        mkdir -p "$(dirname "/target/$item")"
        cp -a "/source/$item" "/target/$item"
        echo "carried: $item"
      done'; then
    die "carrying the keep-beside items into $new_volume failed." "without them the restored controller may not decrypt stored keys or know its machines; the restored volume is kept as it is, and the controller is stopped." "Fix the error above and copy the items by hand (see docs/guides/install-container.md, Restore by hand), then run: sh $0 use-volume $new_volume -- $*. The current volume $source_volume is untouched."
  fi
fi

write_env "$env_dir" "$new_volume" "$stamp"
env_effective "$new_volume" "$env_dir" "$stamp" "$@"
docker compose "$@" up -d || die "Compose could not start the controller on $new_volume." "the restore is complete and $env_dir/.env names $new_volume, but the controller is not running." "Fix the error above and run: docker compose $* up -d. To go back to the old volume: sh $0 use-volume $source_volume -- $*"

echo
echo "Restored volume:        $new_volume (now used by Compose through $env_dir/.env)"
echo "Old volume:             $source_volume (kept, untouched)"
echo "Emergency stop:         ON. The restored controller does nothing until you review it and clear it yourself:"
echo "  docker compose $* exec forgecommand forgecommand --root $IMAGE_STATE_DIR clear-emergency-stop --reason \"Restore reviewed\""
echo "To go back to the old volume:"
echo "  sh $0 use-volume $source_volume -- $*"
