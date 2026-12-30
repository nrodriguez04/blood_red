#!/bin/sh
# Runs the store tests against a throwaway PostgreSQL that only accepts verified TLS.
# Usage: tests/test-db.sh   (needs PostgreSQL 14+ and openssl; as root it runs the server as postgres)
set -eu
cd "$(dirname "$0")/.."
bin=${PG_BIN:-$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)}
dir=$(mktemp -d)
port=${PG_PORT:-54329}
as() { if [ "$(id -u)" = 0 ]; then su postgres -s /bin/sh -c "$1"; else sh -c "$1"; fi; }
trap 'as "\"$bin/pg_ctl\" -D \"$dir/data\" -m immediate stop >/dev/null 2>&1" || true; rm -rf "$dir"' EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=blood_red test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
  -keyout "$dir/ca.key" -out "$dir/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" \
  -keyout "$dir/server.key" -out "$dir/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$dir/ext"
openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial -days 2 \
  -extfile "$dir/ext" -out "$dir/server.pem" 2>/dev/null
# The same authority, but for another name.
sed 's/DNS:localhost/DNS:impostor.test/' "$dir/ext" > "$dir/ext2"
openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial -days 2 \
  -extfile "$dir/ext2" -out "$dir/impostor.pem" 2>/dev/null
rm "$dir/ca.key"
# An authority that signed nothing here.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=stranger CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
  -keyout "$dir/stranger.key" -out "$dir/stranger.pem" 2>/dev/null
BLOOD_RED_DB_PASSWORD=$(openssl rand -hex 24)
printf '%s' "$BLOOD_RED_DB_PASSWORD" > "$dir/pw"
if [ "$(id -u)" = 0 ]; then chown -R postgres "$dir"; chmod 755 "$dir"; fi
as "cp '$dir/server.pem' '$dir/live.pem'"
as "chmod 600 '$dir/server.key'"
as "'$bin/initdb' -D '$dir/data' -U app --auth=scram-sha-256 --pwfile='$dir/pw' >/dev/null"
as "printf 'hostssl all all 127.0.0.1/32 scram-sha-256\nhostssl all all ::1/128 scram-sha-256\nlocal all all scram-sha-256\n' > '$dir/data/pg_hba.conf'"
as "'$bin/pg_ctl' -D '$dir/data' -w -l '$dir/log' -o \"-p $port -c listen_addresses=localhost -c unix_socket_directories='$dir' -c ssl=on -c ssl_min_protocol_version=TLSv1.3 -c ssl_cert_file='$dir/live.pem' -c ssl_key_file='$dir/server.key'\" start >/dev/null" || { cat "$dir/log"; exit 1; }
PGPASSWORD=$BLOOD_RED_DB_PASSWORD "$bin/psql" -q -v ON_ERROR_STOP=1 -h "$dir" -p "$port" -U app -d postgres -f store/schema.sql

export BLOOD_RED_DB_PASSWORD BLOOD_RED_DB_PORT="$port" BLOOD_RED_DB_CA="$dir/ca.pem"
blood test --release --tag db "$@"

# Sixteen processes at once, as sixteen servers would. Exactly one may win a refresh or a recovery
# code, and exactly six guesses may get through.
race="$dir/race"
blood build --release blood_red.race.main -o "$race"

# The client must hang up on a server with an unknown issuer or the wrong name.
reach() { "$race" revoked nobody >/dev/null 2>&1; }
serve() { as "cp '$dir/$1' '$dir/live.pem'"; as "'$bin/pg_ctl' -D '$dir/data' reload >/dev/null"; sleep 1; }
reach || { echo "TLS check failed: the real server was refused"; exit 1; }
if BLOOD_RED_DB_CA="$dir/stranger.pem" reach; then echo "TLS check failed: an unknown issuer was accepted"; exit 1; fi
serve impostor.pem
if reach; then echo "TLS check failed: the wrong name was accepted"; exit 1; fi
serve server.pem
reach || { echo "TLS check failed: the real server was refused after the swap"; exit 1; }
echo "ok: wrong issuer and wrong name refused"

go() { # expected-max exact(0/1) command args...
  most=$1; exact=$2; shift 2; cmd=$1; shift
  at=$(($(date +%s%N) + 700000000))
  out=$(for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do "$race" "$cmd" "$at" "$@" & done; wait)
  yes=$(printf '%s\n' "$out" | grep -c '^yes$' || true)
  all=$(printf '%s\n' "$out" | grep -c '^\(yes\|no\)$' || true)
  if [ "$all" != 16 ] || [ "$yes" -gt "$most" ] || { [ "$exact" = 1 ] && [ "$yes" != "$most" ]; }; then
    echo "race failed: $cmd let $yes of $all through, expected $most"; exit 1
  fi
}
i=0
while [ $i -lt "${RACE_ROUNDS:-20}" ]; do
  set -- $("$race" setup)
  go 1 1 recover "$1" "$3"
  go 6 1 charge "guess $1"
  # The winner may still be refused if a loser revoked the session first, so zero is fine too.
  go 1 0 refresh "$2"
  [ "$("$race" revoked "$4")" = yes ] || { echo "race failed: a replayed session survived"; exit 1; }
  i=$((i + 1))
done
echo "ok: $i rounds of races"
