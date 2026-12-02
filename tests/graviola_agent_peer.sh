#!/bin/sh
set -eu

probe=$1
sshd=$2
keygen=$3
work=$4
port=22222
sshd_pid=
agent_pid=

cleanup() {
    if [ -n "$sshd_pid" ]; then
        kill "$sshd_pid" 2>/dev/null || :
        wait "$sshd_pid" 2>/dev/null || :
    fi
    if [ -n "$agent_pid" ]; then
        kill "$agent_pid" 2>/dev/null || :
        wait "$agent_pid" 2>/dev/null || :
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

mkdir -p "$work/keys" /var/empty
for key in host wronghost client wrongclient; do
    "$keygen" -q -t ed25519 -N '' -f "$work/keys/$key"
done
cp "$work/keys/client.pub" "$work/authorized_keys"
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
SSH_AUTH_SOCK="$work/agent"
export SSH_AUTH_SOCK
ssh-agent -D -a "$SSH_AUTH_SOCK" > "$work/agent.log" 2>&1 &
agent_pid=$!
sleep 1
ssh-add "$work/keys/client"
host_key=$(cat "$work/keys/host.pub")
printf '[127.0.0.1]:%s %s\n' "$port" "$host_key" > "$work/known_hosts"
"$keygen" -q -H -f "$work/known_hosts"
"$probe" "$port" "$work/known_hosts"
wrong_host_key=$(cat "$work/keys/wronghost.pub")
printf '[127.0.0.1]:%s %s\n' "$port" "$wrong_host_key" > "$work/wrong_hosts"
"$keygen" -q -H -f "$work/wrong_hosts"
rc=0
"$probe" "$port" "$work/wrong_hosts" || rc=$?
test "$rc" = 3
ssh-add -D
ssh-add "$work/keys/wrongclient"
rc=0
"$probe" "$port" "$work/known_hosts" || rc=$?
test "$rc" = 4
printf '%s\n' 'hashed host and agent accepted; wrong host and agent rejected'
