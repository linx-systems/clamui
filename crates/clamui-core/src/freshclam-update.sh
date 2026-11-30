set -eu
d=$1
freshclam=$2
config=$3
export LC_ALL=C
private=
staging=
backup=
staged_manifest=
original_manifest=
promoting=0
rollback() {
  [ "$promoting" -eq 1 ] || return 0
  while IFS= read -r name; do [ -z "$name" ] || rm -f -- "$d/$name"; done < "$staged_manifest"
  if [ -f "$original_manifest" ]; then while IFS= read -r name; do [ -z "$name" ] || { mv -f -- "$backup/$name" "$d/$name" || cp -p -- "$backup/$name" "$d/$name"; }; done < "$original_manifest"; fi
}
cleanup() {
  rc=$?
  trap '' HUP INT QUIT TERM
  trap - 0
  [ "$promoting" -eq 0 ] || rollback || rc=1
  [ -z "$private" ] || rm -rf -- "$private" || rc=1
  [ -z "$staging" ] || rm -rf -- "$staging" || rc=1
  exit "$rc"
}
trap cleanup 0
trap 'exit 130' INT TERM HUP QUIT
if [ ! -f "$config" ]; then
  printf '%s\n' 'Cannot locate the FreshClam configuration file.' >&2
  exit 1
fi
# Keep FreshClam's permission check on the original proxy password file.
config_mode=$(stat -Lc '%a' -- "$config")
case "$config_mode" in
  0|*00) private_source=1 ;;
  *) private_source=0 ;;
esac
private=$(mktemp -d /tmp/clamui-freshclam.XXXXXX)
# FreshClam stats the config after dropping privileges when it contains a
# proxy password. Allow traversal, while keeping the config readable only
# by the account that initially opens it.
chmod 0711 "$private"
# FreshClam reads a 1024-byte buffer with fgets. Reject lines that cannot
# fit in one read, and remove the file logger's command-line alias too.
if ! (umask 077; awk -v private_source="$private_source" '
  !private_source && /^[ \t]*HTTPProxyPassword[ \t]/ { exit 1 }
  length($0) > 1023 || index($0, sprintf("%c", 0)) { exit 1 }
  /^[ \t]*(UpdateLogFile|log|LogSyslog|quiet|no-warnings|daemon)([ \t]|$)/ { next }
  { print }
  END { print "LogSyslog no" }
' < "$config" > "$private/freshclam.conf"); then
  printf '%s\n' 'Cannot prepare the FreshClam configuration file.' >&2
  exit 1
fi
if [ -z "$d" ]; then
  "$freshclam" --config-file="$private/freshclam.conf" --verbose &
  wait "$!"
  exit 0
fi

# Copy each pipe straight through for progress. Inspect a second copy for
# terminal rate-limit diagnostics without storing FreshClam output on disk.
forward() {
  awk '
    /(^| -> )(WARNING: |ERROR: )?FreshClam received error code (403|429) / ||
    /(^| -> )(WARNING: |ERROR: )?You are (still )?on cool-?down until after:/ {
      limited = 1
    }
    END { if (limited) print "limited" }
  ' < "$private/$1.inspect" > "$private/$1.status" &
  inspector=$!
  tee "$private/$1.inspect"
  wait "$inspector"
}

[ -d "$d" ] || exit 1
mode=$(stat -c '%a' "$d")
owner=$(stat -c '%u' "$d")
group=$(stat -c '%g' "$d")
staging=$(mktemp -d "$d/.clamui-force-update.XXXXXX")
chmod "$mode" "$staging"
chown "$owner:$group" "$staging"
mkfifo -m 600 "$private/stdout" "$private/stderr" "$private/stdout.inspect" "$private/stderr.inspect"
forward stdout < "$private/stdout" &
stdout_pid=$!
forward stderr < "$private/stderr" >&2 &
stderr_pid=$!
"$freshclam" --config-file="$private/freshclam.conf" --datadir="$staging" --verbose > "$private/stdout" 2> "$private/stderr" &
freshclam_status=0
wait "$!" || freshclam_status=$?
wait "$stdout_pid"
wait "$stderr_pid"
[ "$freshclam_status" -eq 0 ] || exit "$freshclam_status"
# A rate-limited FreshClam can exit successfully with only a partial staging
# directory. Leave the live set intact and let ClamUI report the cooldown.
if [ -s "$private/stdout.status" ] || [ -s "$private/stderr.status" ]; then
  printf 'ClamUI: promoted database files: 0\n'
  exit 0
fi
for f in "$staging"/*.cvd "$staging"/*.cld "$staging"/*.cud; do [ -f "$f" ] && break; done
[ -f "$f" ] || exit 1
backup="$staging/.original"
original_manifest="$staging/.originals"
staged_manifest="$staging/.staged"
mkdir "$backup"
for f in "$d"/*.cvd "$d"/*.cld "$d"/*.cud; do [ -f "$f" ] || continue; name=${f##*/}; cp -p -- "$f" "$backup/$name"; printf '%s\n' "$name" >> "$original_manifest"; done
for f in "$staging"/*.cvd "$staging"/*.cld "$staging"/*.cud; do [ -f "$f" ] || continue; printf '%s\n' "${f##*/}" >> "$staged_manifest"; done
promoting=1
promoted=0
for f in "$staging"/*.cvd "$staging"/*.cld "$staging"/*.cud; do
  [ -f "$f" ] || continue
  mv -f -- "$f" "$d/${f##*/}"
  promoted=$((promoted + 1))
done
for f in "$d"/*.cvd "$d"/*.cld "$d"/*.cud; do [ -f "$f" ] || continue; grep -Fxq "${f##*/}" "$staged_manifest" || rm -f -- "$f"; done
promoting=0
command -v clamdscan >/dev/null 2>&1 && clamdscan --reload >/dev/null 2>&1 || :
printf 'ClamUI: promoted database files: %s\n' "$promoted"
