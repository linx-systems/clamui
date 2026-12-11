set -eu
force=$1
freshclam=$2
config=$3
reported_config=$4
prefix=$5
database_default=$6
shift 6
trusted_configs=0
if [ "${1:-}" = --trusted-configs ]; then
  trusted_configs=1
  shift
fi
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
# Elevated calls supply a list that also covers prefix-derived paths.
config_allowed() {
  path=$1
  shift
  [ "$trusted_configs" -eq 1 ] || return 0
  for allowed do
    [ "$path" != "$allowed" ] || return 0
  done
  return 1
}
distro_config=0
distro_candidate() {
  for candidate do
    [ "$config" = "$candidate" ] || continue
    # A non-system prefix can also occur in the distribution candidate list.
    case "$prefix" in
      ''|/) ;;
      *)
        case "$config" in
          "${prefix%/}/etc/freshclam.conf"|"${prefix%/}/etc/clamav/freshclam.conf") return 1 ;;
        esac
        ;;
    esac
    return 0
  done
  return 1
}
if [ -n "$config" ]; then
  # A saved distro config path can be readable only to the updater, too.
  if distro_candidate "$@"; then distro_config=1; fi
else
  if [ -f "$reported_config" ]; then
    config=$reported_config
    if distro_candidate "$@"; then distro_config=1; fi
  elif [ -n "$prefix" ]; then
    for candidate in "${prefix%/}/etc/freshclam.conf" "${prefix%/}/etc/clamav/freshclam.conf"; do
      [ -f "$candidate" ] && config_allowed "$candidate" "$@" || continue
      if [ -n "$config" ]; then
        printf '%s\n' 'Multiple FreshClam configuration files were found. Select the FreshClam configuration file explicitly.' >&2
        case "$force" in status|select) exit 4 ;; esac
        exit 1
      fi
      config=$candidate
    done
  fi
  if [ -z "$config" ]; then
    for candidate do
      if [ -f "$candidate" ]; then
        config=$candidate
        distro_config=1
        break
      fi
    done
  fi
fi
if [ ! -f "$config" ]; then
  printf '%s\n' 'Cannot locate the FreshClam configuration file. Select the FreshClam configuration file explicitly.' >&2
  exit 1
fi
if [ "$force" = select ]; then
  printf '%s\n' "$config"
  exit 0
fi
# FreshClam takes the first value, strips outer quotes and inline comments,
# and accepts datadir as an alias. An invalid value must never select the default.
database_directory() {
  DATABASE_DEFAULT="$database_default" awk '
  /^[ \t]*(DatabaseDirectory|datadir)([ \t]|$)/ {
    matched = 1
    sub(/^[ \t]*(DatabaseDirectory|datadir)[ \t]*/, "")
    sub(/[ \t]+$/, "")
    if (substr($0, 1, 1) == "\"") {
      sub(/^"/, "")
      if (!sub(/"[^"]*$/, "")) exit 2
    }
    sub(/[ \t]*#.*/, "")
    print
    exit
  }
  END { if (!matched) print ENVIRON["DATABASE_DEFAULT"] }
'
}
if [ "$force" = status ]; then
  case "$config" in /*) ;; *) exit 1 ;; esac
  # A failed open is distinct from a parser error after opening the file.
  if d=$( { database_directory || exit 1; } 2>/dev/null < "$config" || exit 2 ); then
    case "$d" in /*) printf '%s\n' "$d" ;; *) exit 1 ;; esac
    exit 0
  elif [ "$?" -eq 2 ]; then
    # A distro config can be readable only to the privileged updater.
    if [ "$distro_config" -eq 1 ] && [ "$trusted_configs" -eq 0 ]; then
      printf '%s\n' "$database_default"
      exit 3
    fi
    exit 2
  fi
  exit 1
fi

private=$(mktemp -d /tmp/clamui-freshclam.XXXXXX)
# FreshClam stats the config after dropping privileges when it contains a
# proxy password. Allow traversal, while keeping the config readable only
# by the account that initially opens it.
chmod 0711 "$private"
# FreshClam reads a 1024-byte buffer with fgets. Reject lines that cannot
# fit in one read, and remove the file logger's command-line alias too.
# Suppress shell diagnostics that can expose the original config path.
if ! (
  # Keep FreshClam's permission check on the original proxy password file.
  config_mode=$(stat -Lc '%a' -- "$config") || exit 1
  case "$config_mode" in
    0|*00) private_source=1 ;;
    *) private_source=0 ;;
  esac
  umask 077
  awk -v private_source="$private_source" '
  !private_source && /^[ \t]*HTTPProxyPassword[ \t]/ { exit 1 }
  length($0) > 1023 || index($0, sprintf("%c", 0)) { exit 1 }
  /^[ \t]*(UpdateLogFile|log|LogSyslog|quiet|no-warnings|daemon)([ \t]|$)/ { next }
  { print }
  END { print "LogSyslog no" }
' < "$config" > "$private/freshclam.conf"
) 2>/dev/null; then
  printf '%s\n' 'Cannot prepare the FreshClam configuration file.' >&2
  exit 1
fi
if [ "$force" = 0 ]; then
  "$freshclam" --config-file="$private/freshclam.conf" --verbose &
  wait "$!"
  exit 0
fi

# Read the same private snapshot FreshClam will use.
d=$(database_directory < "$private/freshclam.conf") || d=
case "$d" in
  /*) ;;
  *) printf '%s\n' 'Cannot locate the FreshClam database directory. Set DatabaseDirectory in the FreshClam configuration.' >&2; exit 1 ;;
esac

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
