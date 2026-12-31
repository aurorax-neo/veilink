#!/bin/sh
set -eu

# Read the role and flags of PID 1, not the health probe itself.
args=$(tr '\000' '\n' < /proc/1/cmdline)
role=$(printf '%s\n' "$args" | sed -n '2p')
case "$role" in
  node|server|client) kill -0 1; exit $? ;;
  master) ;;
  *) exit 1 ;;
esac
flag() {
  printf '%s\n' "$args" | awk -v k="$1" '
    BEGIN { s1 = "-" k; s2 = "--" k }
    $0 == s1 || $0 == s2 { if (getline > 0) value = $0; next }
    index($0, s1 "=") == 1 { value = substr($0, length(s1) + 2) }
    index($0, s2 "=") == 1 { value = substr($0, length(s2) + 2) }
    END { print value }
  '
}
listen=$(flag listen-addr)
scheme=$(flag scheme)
database=$(flag database)
database=${database:-/data/veilink.db}

if [ -z "$listen" ] || [ -z "$scheme" ]; then
  if [ -e "$database" ]; then
    # Read-only: never create a DB, and fail closed on corrupt stored settings.
    stored=$(sqlite3 -readonly -separator '|' "$database" \
      "SELECT json_extract(data, '$.ListenAddr'), json_extract(data, '$.Scheme') FROM master_config WHERE id=1") || exit 1
    if [ -n "$stored" ]; then
      persisted_listen=${stored%%|*}
      persisted_scheme=${stored#*|}
      listen=${listen:-$persisted_listen}
      scheme=${scheme:-$persisted_scheme}
    fi
  fi
fi
listen=${listen:-127.0.0.1:2545}
scheme=${scheme:-http}
port=${listen##*:}
host=${listen%:*}
case "$host" in
  ''|'0.0.0.0') host=127.0.0.1 ;;
  '::'|'[::]') host='[::1]' ;;
  *:*) case "$host" in \[*\]) ;; *) host="[$host]" ;; esac ;;
esac

case "$port" in
  ''|*[!0-9]*) exit 1 ;;
esac
case "$host" in
  *[!0-9A-Za-z.:\[\]-]*|'') exit 1 ;;
esac

case "$scheme" in
  https)
    url="https://${host}:${port}/healthz"
    exec curl --noproxy '*' --insecure --fail --silent --show-error --max-time 4 -- "$url" >/dev/null
    ;;
  http)
    url="http://${host}:${port}/healthz"
    exec curl --noproxy '*' --fail --silent --show-error --max-time 4 -- "$url" >/dev/null
    ;;
  *) exit 1 ;;
esac
