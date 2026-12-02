#!/bin/sh
set -eu

probe=$1
sshd=$2
keygen=$3
work=$4
case_kind=$5
case "$case_kind" in
    unencrypted|encrypted|all) ;;
    *) printf 'unknown fixture mode: %s\n' "$case_kind" >&2; exit 2 ;;
esac
port=22223
sshd_pid=
cleanup() {
    if [ -n "$sshd_pid" ]; then
        kill "$sshd_pid" 2>/dev/null || :
        wait "$sshd_pid" 2>/dev/null || :
    fi
}
interrupt() {
    trap - EXIT INT TERM
    cleanup
    kill -s "$1" "$$"
}
trap cleanup EXIT
trap 'interrupt INT' INT
trap 'interrupt TERM' TERM

unset SSH_AUTH_SOCK SSH_AGENT_PID
mkdir -p "$work/keys" /var/empty
for key in host client wrongclient; do
    "$keygen" -q -t ed25519 -N '' -f "$work/keys/$key"
done
"$keygen" -q -t ed25519 -a 16 -N synthetic-passphrase -f "$work/keys/encrypted"
python3 "$(dirname "$0")/graviola_key_fixture.py" "$work/keys/encrypted"
python3 "$(dirname "$0")/graviola_ed25519_fixture.py" "$work/keys/pkcs8" > "$work/keys/pkcs8.pub"
cat "$work/keys/client.pub" "$work/keys/encrypted.pub" "$work/keys/pkcs8.pub" > "$work/authorized_keys"
cat > "$work/sshd_config" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey $work/keys/host
PidFile $work/sshd.pid
AuthorizedKeysFile $work/authorized_keys
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
LogLevel DEBUG2
EOF
"$sshd" -D -e -f "$work/sshd_config" > "$work/sshd.log" 2>&1 &
sshd_pid=$!
sleep 1
kill -0 "$sshd_pid"
host_key=$(cat "$work/keys/host.pub")
printf '[127.0.0.1]:%s %s\n' "$port" "$host_key" > "$work/known_hosts"
"$keygen" -q -H -f "$work/known_hosts"

for mode in file memory; do
    if [ "$case_kind" = unencrypted ] || [ "$case_kind" = all ]; then
        "$probe" "$port" "$work/known_hosts" "$work/keys/client" "$mode" -
        "$probe" "$port" "$work/known_hosts" "$work/keys/client" "$mode" arbitrary
        "$probe" "$port" "$work/known_hosts" "$work/keys/pkcs8" "$mode" -
        rc=0
        "$probe" "$port" "$work/known_hosts" "$work/keys/wrongclient" "$mode" - || rc=$?
        test "$rc" = 4
    fi
    if [ "$case_kind" = encrypted ] || [ "$case_kind" = all ]; then
        "$probe" "$port" "$work/known_hosts" "$work/keys/encrypted" "$mode" synthetic-passphrase
        rc=0
        "$probe" "$port" "$work/known_hosts" "$work/keys/encrypted" "$mode" wrong-passphrase || rc=$?
        test "$rc" = 4
        rc=0
        "$probe" "$port" "$work/known_hosts" "$work/keys/encrypted" "$mode" - || rc=$?
        test "$rc" = 4
    fi
done
printf '%s\n' "Ed25519 $case_kind file and memory authentication passed without an agent"
