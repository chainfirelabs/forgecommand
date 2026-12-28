#!/bin/sh
# ForgeCommand container backup schedule: one guided command that schedules `backup create --scheduled` for a Compose install
# with a systemd USER timer (your own account's service manager; never root, never sudo).  Run from the repository root.  See `backup-schedule.sh -h`.
#
# It only writes two unit files (a .service and a .timer) in your own systemd user folder, and only starts that one timer.  It never
# replaces or removes a file it did not write for this compose file, never touches a backup, a volume or the Compose project.
set -eu

MARKER_PREFIX="# Written by deploy/compose/backup-schedule.sh for "

usage() {
  cat <<'USAGE'
Usage:
  backup-schedule.sh plan   [options] [-- COMPOSE-ARGS]
  backup-schedule.sh apply  --confirm DIGEST [options] [-- COMPOSE-ARGS]
  backup-schedule.sh list   [-- COMPOSE-ARGS]
  backup-schedule.sh remove [--confirm DIGEST] [-- COMPOSE-ARGS]

plan    Read-only. Shows both unit files in full, where they go, what is kept in plain words and a plan digest.
apply   Writes the two unit files and starts the timer with `systemctl --user`. Needs the digest from plan.
list    Shows what is installed for this compose file and when the timer runs next.
remove  Without --confirm: shows what would be stopped and deleted. With --confirm DIGEST: stops the timer and deletes only
        the two files this script wrote. No backup is touched.

Options (plan and apply):
  --every daily|weekly   how often (default daily; weekly runs on Monday)
  --at HH:MM             24-hour time of day (default 03:00)
  --keep N               keep the newest N scheduled backups, 1 to 365 (default 7)
  --include-config       also put the controller settings file in each backup
  --confirm DIGEST       (apply, remove) the plan digest that plan (or remove without --confirm) printed
  -h, --help             this text

COMPOSE-ARGS follow `--` and are passed to docker compose (default: plain `docker compose` when .env sets COMPOSE_FILE, else -f deploy/compose/compose.yaml). Only -f FILE and
-p NAME are understood; the files are written into the unit as absolute paths.
USAGE
}

die() { # what failed, why it matters, what to do next
  printf 'backup-schedule.sh: %s\n  Why it matters: %s\n  What to do: %s\n' "$1" "$2" "$3" >&2
  exit 1
}

valid_hex() {
  case "$1" in
    *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#1}" -eq 64 ]
}

safe_path() { # $1 label, $2 value: only letters, digits and . _ / - ; absolute
  case "$2" in
    /*) ;;
    *) die "$1 is at $2, which is not an absolute path." "a unit file needs absolute paths." "Use a path that starts with /. Nothing was changed." ;;
  esac
  case "$2" in
    ''|*[!A-Za-z0-9._/-]*) die "$1 is at $2, which has characters a unit file cannot hold safely without special quoting." "only letters, digits and . _ / - are used, so nothing in the path can be misread by the service manager." "Choose a folder made of those characters (move or link the compose file there). Nothing was changed." ;;
  esac
}

sha_of_file() { sha256sum "$1" | cut -d' ' -f1; }

if [ $# -eq 0 ]; then usage >&2; exit 2; fi
mode=$1; shift
case "$mode" in
  -h|--help|help) usage; exit 0 ;;
  plan|apply|list|remove) ;;
  *) usage >&2; die "unknown command '$mode'." "nothing was run." "Use plan, apply, list or remove (backup-schedule.sh -h shows the options)." ;;
esac

every=daily; at=03:00; keep=7; include_config=0; confirm=""
while [ $# -gt 0 ]; do
  case "$1" in
    --) shift; break ;;
    -h|--help) usage; exit 0 ;;
    --include-config) include_config=1; shift ;;
    --every|--at|--keep|--confirm)
      [ $# -ge 2 ] || die "$1 needs a value." "nothing was run." "Add the value after $1 (backup-schedule.sh -h shows the options)."
      case "$1" in --every) every=$2 ;; --at) at=$2 ;; --keep) keep=$2 ;; --confirm) confirm=$2 ;; esac
      shift 2 ;;
    *) die "unknown option '$1'." "nothing was run." "Run backup-schedule.sh -h for the options; Compose arguments go after --." ;;
  esac
done
# With no Compose arguments and COMPOSE_FILE set up in ./.env (by deploy/compose/settings.sh), the unit runs plain `docker compose` in this folder
# (WorkingDirectory), so it reads the same .env, overlays and values as the commands you type.  Otherwise the default is -f deploy/compose/compose.yaml.
plain_compose=0
if [ $# -eq 0 ]; then
  if [ -f .env ] && grep -Eq '^[[:space:]]*(export[[:space:]]+)?COMPOSE_FILE[[:space:]]*=' .env; then
    if [ -n "${COMPOSE_FILE:-}" ]; then
      die "COMPOSE_FILE is set in this shell's environment as well as in .env." "a timer cannot see your shell's environment, so it could run with different files than you have here." "Unset it (unset COMPOSE_FILE) and run the command again. Nothing was changed."
    fi
    plain_compose=1
  elif [ -n "${COMPOSE_FILE:-}" ]; then
    die "COMPOSE_FILE is set only in this shell's environment." "a timer cannot see your shell's environment, so it would run without those files." "Write the settings to .env with 'sh deploy/compose/settings.sh plan' (then no Compose arguments are needed), or give the files after -- (for example -- -f deploy/compose/compose.yaml). Nothing was changed."
  else
    set -- -f deploy/compose/compose.yaml
  fi
fi

# Options are checked first, so a typo never gets as far as touching anything.
case "$every" in daily|weekly) ;; *) die "--every must be daily or weekly; got '$every'." "the timer needs one of the two schedules this script knows." "Use --every daily or --every weekly. Nothing was changed." ;; esac
case "$at" in
  [01][0-9]:[0-5][0-9]|2[0-3]:[0-5][0-9]) ;;
  *) die "--at must be a 24-hour time written HH:MM, such as 03:00; got '$at'." "the timer needs a time of day it can read." "Use for example --at 03:00. Nothing was changed." ;;
esac
case "$keep" in
  ''|*[!0-9]*) die "--keep must be a whole number from 1 to 365; got '$keep'." "it sets how many scheduled backups are kept." "Use for example --keep 7. Nothing was changed." ;;
esac
while :; do case "$keep" in 0?*) keep=${keep#0} ;; *) break ;; esac; done  # 08 is eight, not a bad octal number
if [ "${#keep}" -gt 3 ] || [ "$keep" -lt 1 ] || [ "$keep" -gt 365 ]; then
  die "--keep must be a whole number from 1 to 365; got '$keep'." "it sets how many scheduled backups are kept." "Use for example --keep 7. Nothing was changed."
fi
keep=$((keep + 0))

if [ "$(id -u)" = 0 ]; then
  die "This command schedules backups for your own account and will not run as root." "a timer started as root would run Docker with more authority than a backup needs." "Run it as the ordinary user that runs Docker for this install, without sudo."
fi

# Read the compose arguments: every -f file (made absolute now) and an optional project name.
files=""; project=""; first_file=""; prev=""
add_file() {
  f=$1
  [ -f "$f" ] || die "the compose file $f was not found." "the schedule must name the exact file it backs up, and it is resolved to an absolute path now." "Run this from the repository root, or give the file after -- (for example -- -f deploy/compose/compose.yaml). Nothing was changed."
  d=$(cd "$(dirname "$f")" && pwd -P) || die "could not resolve the folder of $f." "the schedule needs an absolute path." "Check the path. Nothing was changed."
  abs="$d/$(basename "$f")"
  safe_path "The compose file" "$abs"
  files="$files $abs"
  if [ -z "$first_file" ]; then first_file=$abs; fi
}
for arg in "$@"; do
  case "$prev" in
    f) add_file "$arg"; prev=""; continue ;;
    p) project=$arg; prev=""; continue ;;
  esac
  case "$arg" in
    -f|--file) prev=f ;;
    --file=*) add_file "${arg#--file=}" ;;
    -f?*) add_file "${arg#-f}" ;;
    -p|--project-name) prev=p ;;
    --project-name=*) project=${arg#--project-name=} ;;
    -p?*) project=${arg#-p} ;;
    *) die "the Compose argument '$arg' is not one this script understands." "it would be written into a unit that runs unattended, so only -f FILE and -p NAME are accepted." "Use only -f and -p after --. Nothing was changed." ;;
  esac
done
[ -z "$prev" ] || die "the Compose argument -$prev... needs a value." "nothing was run." "Add the value (for example -f deploy/compose/compose.yaml)."
if [ "$plain_compose" -eq 1 ]; then
  # The unit names no -f: it runs in this folder and reads COMPOSE_FILE from .env.  The first file only names the schedule.
  plain_root=$(pwd -P)
  safe_path "The repository folder" "$plain_root"
  add_file deploy/compose/compose.yaml
  files=""
fi
[ -n "$first_file" ] || die "no compose file was given." "the schedule must name the exact file it backs up." "Add -f FILE after --."
case "$project" in
  ''|[A-Za-z0-9]*) ;;
  *) die "the project name '$project' is not valid." "it is written into the unit." "Use letters, digits, _ and - only, starting with a letter or digit. Nothing was changed." ;;
esac
case "$project" in *[!A-Za-z0-9_-]*) die "the project name '$project' is not valid." "it is written into the unit." "Use letters, digits, _ and - only, starting with a letter or digit. Nothing was changed." ;; esac

name="forgecommand-backup-container-$(printf '%s' "$first_file" | sha256sum | cut -c1-10)"
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
service_path="$unit_dir/$name.service"
timer_path="$unit_dir/$name.timer"
marker="$MARKER_PREFIX$first_file"

# ours FILE -> 0 when absent or a plain file with our marker as its first line; refuses (exit) for anything else.
ours() {
  [ -e "$1" ] || [ -L "$1" ] || return 1
  if [ -L "$1" ] || [ ! -f "$1" ]; then
    die "$1 is not a plain file." "this script only reads and writes plain files it wrote itself." "Look at it and move it away yourself if it is not needed. Nothing was changed."
  fi
  if [ "$(head -n 1 "$1")" != "$marker" ]; then
    die "$1 was not written by backup-schedule.sh for $first_file, so it will not be touched." "replacing or deleting a file of yours or of another schedule could break something else." "Look at it; remove it yourself if you are sure, or use a different compose file. Nothing was changed."
  fi
  return 0
}
SERVICE_THERE=0; TIMER_THERE=0
if ours "$service_path"; then SERVICE_THERE=1; fi
if ours "$timer_path"; then TIMER_THERE=1; fi

systemctl_user() { systemctl --user "$@"; }

case "$mode" in
list)
  if [ "$SERVICE_THERE" -eq 0 ] && [ "$TIMER_THERE" -eq 0 ]; then
    echo "Not scheduled: nothing is installed for $first_file."
    echo "Schedule one: sh $0 plan -- -f $first_file"
    exit 0
  fi
  if [ "$SERVICE_THERE" -eq 1 ] && [ "$TIMER_THERE" -eq 1 ]; then state=SCHEDULED; else state=INCOMPLETE; fi
  echo "Status:   $state"
  echo "Name:     $name"
  echo "Service:  $service_path$([ "$SERVICE_THERE" -eq 1 ] || echo ' (missing)')"
  echo "Timer:    $timer_path$([ "$TIMER_THERE" -eq 1 ] || echo ' (missing)')"
  if [ "$TIMER_THERE" -eq 1 ]; then echo "Schedule: $(sed -n 's/^OnCalendar=//p' "$timer_path" | head -n 1)"; fi
  if [ "$SERVICE_THERE" -eq 1 ]; then echo "Command:  $(sed -n 's/^ExecStart=//p' "$service_path" | head -n 1)"; fi
  if listed=$(systemctl_user list-timers --no-pager 2>/dev/null); then
    printf '%s\n' "$listed" | grep -F "$name" || echo "Next run: unknown (your service manager does not list this timer)"
  else
    echo "Next run: unknown (systemctl --user is not available)"
  fi
  if [ "$state" = INCOMPLETE ]; then echo "One of the two unit files is missing. Remove the schedule with: sh $0 remove -- -f $first_file"; fi
  exit 0
  ;;
remove)
  if [ "$SERVICE_THERE" -eq 0 ] && [ "$TIMER_THERE" -eq 0 ]; then
    echo "Nothing is scheduled for $first_file, so there is nothing to remove."
    exit 0
  fi
  present=""; sums=""
  for p in "$service_path" "$timer_path"; do
    if [ -f "$p" ]; then present="$present$p
"; sums="$sums$(sha_of_file "$p")
"; fi
  done
  digest=$(printf 'remove\n%s\n%s%s' "$name" "$present" "$sums" | sha256sum | cut -d' ' -f1)
  if [ -z "$confirm" ]; then
    echo "Plan (nothing was changed). Removing the schedule would stop the timer and delete:"
    printf '%s' "$present" | sed 's/^/  - /'
    echo "Your backups are not touched: removing the schedule only stops the timer and deletes these unit files."
    echo "Plan digest: $digest"
    echo "To remove it, run: sh $0 remove --confirm $digest -- $*"
    exit 0
  fi
  [ "$confirm" = "$digest" ] || die "the confirmation digest does not match this removal plan." "the files changed, or the digest is for something else." "Run 'sh $0 remove -- $*' again and confirm the digest it prints. Nothing was changed."
  if [ "$TIMER_THERE" -eq 1 ]; then
    systemctl_user disable --now "$name.timer" >/dev/null 2>&1 || die "'systemctl --user disable --now $name.timer' failed, so the files were left in place." "removing the files while the timer is active would leave it running without a unit." "Check that your service manager is running ('systemctl --user status'), then try again."
  fi
  rm -f "$service_path" "$timer_path"
  systemctl_user daemon-reload >/dev/null 2>&1 || true
  echo "Removed the schedule $name. Your backups were not touched."
  exit 0
  ;;
esac

# ---- plan and apply ----
docker_path=$(command -v docker 2>/dev/null || true)
[ -n "$docker_path" ] || die "the docker command was not found." "the scheduled backup runs docker compose, so the unit needs its absolute path." "Install Docker, or run this on the host where the controller's containers run. Nothing was changed."
case "$docker_path" in /*) ;; *) die "docker was found as '$docker_path', not as an absolute path." "a unit file needs the full path of the program it runs." "Put docker on PATH as a program file (not an alias or function). Nothing was changed." ;; esac
safe_path "The docker program" "$docker_path"
safe_path "The systemd user folder" "$unit_dir"

file_args=""
for f in $files; do file_args="$file_args -f $f"; done
project_arg=""
if [ -n "$project" ]; then project_arg=" -p $project"; fi
if [ "$plain_compose" -eq 1 ]; then file_args=""; fi
cmd="$docker_path compose$project_arg$file_args exec -T forgecommand forgecommand-entrypoint backup create --scheduled --keep $keep"
if [ "$include_config" -eq 1 ]; then cmd="$cmd --include-config"; fi

if [ "$every" = daily ]; then when="every day at $at"; calendar="*-*-* $at:00"; else when="every Monday at $at"; calendar="Mon *-*-* $at:00"; fi
work_line=""
if [ "$plain_compose" -eq 1 ]; then work_line="WorkingDirectory=$plain_root
"; fi
# The marker is the whole first line; line 2 is the removal hint.
service_text="$marker
# Remove it with: sh deploy/compose/backup-schedule.sh remove -- -f $first_file
[Unit]
Description=ForgeCommand scheduled container backup ($first_file)

[Service]
Type=oneshot
${work_line}ExecStart=$cmd
NoNewPrivileges=yes
UMask=0077
"
timer_text="$marker
# Remove it with: sh deploy/compose/backup-schedule.sh remove -- -f $first_file
[Unit]
Description=ForgeCommand scheduled container backup timer ($first_file)

[Timer]
OnCalendar=$calendar
Persistent=true
Unit=$name.service

[Install]
WantedBy=timers.target
"
digest=$(printf '%s\n%s\n%s\n%s\n%s\n' "$name" "$service_path" "$timer_path" "$service_text" "$timer_text" | sha256sum | cut -d' ' -f1)

options="--every $every --at $at --keep $keep"
if [ "$include_config" -eq 1 ]; then options="$options --include-config"; fi

if [ "$mode" = plan ]; then
  echo "Unit name:     $name"
  echo "Service file:  $service_path"
  echo "Timer file:    $timer_path"
  echo "Command:       $cmd"
  echo
  echo "--- $name.service ---"
  printf '%s' "$service_text"
  echo "--- $name.timer ---"
  printf '%s' "$timer_text"
  echo "---"
  echo
  echo "What is kept: Runs $when. After each backup it keeps the newest $keep scheduled backups in the state volume; backups you make yourself and pre-upgrade backups are never removed by the schedule. If the computer was off at the scheduled time, the backup runs when it is next on. Backups stay in the state volume; copying them off this machine is still yours to do (see #backup-copy in the container install guide)."
  echo
  echo "Plan digest: $digest"
  echo "Nothing was changed. To schedule it, run: sh $0 apply --confirm $digest $options -- $*"
  exit 0
fi

# ---- apply ----
valid_hex "$confirm" || die "--confirm DIGEST is missing or is not a 64-character plan digest." "the schedule only applies the plan you reviewed." "Run 'sh $0 plan $options -- $*' and pass the digest it prints. Nothing was changed."
[ "$confirm" = "$digest" ] || die "the confirmation digest does not match this schedule plan (the options or the compose file changed)." "apply only writes the plan you reviewed." "Run plan again with the same options and confirm the digest it prints. Nothing was changed."
# A file already there must be exactly what would be written; anything else (even one of ours, from other options) is never replaced.
for pair in "$service_path:$service_text" "$timer_path:$timer_text"; do
  p=${pair%%:*}
  if [ -f "$p" ]; then
    if [ "$(cat "$p"; echo x)" != "$(printf '%s' "${pair#"$p":}"; echo x)" ]; then
      die "a different file is already at $p, so nothing was written." "replacing it could lose an earlier schedule's settings." "If it is an earlier schedule for this compose file, run 'sh $0 remove -- $*' first, then apply again with the new options."
    fi
  fi
done
systemctl_user show-environment >/dev/null 2>&1 || die "Your account's service manager (systemctl --user) is not available, so the timer cannot be set up and nothing was written." "a timer needs a systemd user session." "On a server, log in normally (not with su) or ask an administrator to enable lingering for your account, then run this again. Otherwise run the backup command from your own scheduler."
mkdir -p "$unit_dir"
if [ ! -f "$service_path" ]; then ( umask 077; printf '%s' "$service_text" > "$service_path" ); fi
if [ ! -f "$timer_path" ]; then ( umask 077; printf '%s' "$timer_text" > "$timer_path" ); fi
systemctl_user daemon-reload || die "'systemctl --user daemon-reload' failed. The unit files are in place at $unit_dir, but the timer is not running." "the service manager has not read them." "Fix the problem it names, then run 'systemctl --user daemon-reload' by hand, or remove the schedule with 'sh $0 remove -- $*'."
systemctl_user enable --now "$name.timer" || die "'systemctl --user enable --now $name.timer' failed. The unit files are in place at $unit_dir, but the timer is not running." "no backup will be made." "Fix the problem it names, then run that command by hand, or remove the schedule with 'sh $0 remove -- $*'."
echo "Scheduled: $name ($when, keeping the newest $keep)."
echo "See when it runs next: sh $0 list -- $*"
echo "Check the first backup it makes with 'backup verify', and copy backups off this machine yourself."
