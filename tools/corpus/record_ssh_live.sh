#!/usr/bin/env bash
# Records real OpenSSH sessions on the loopback interface for the oxiwatch ssh.log tests.
#
# Usage: tools/corpus/record_ssh_live.sh [OUT.pcap.gz]
#   default: crates/oxiwatch/tests/data/zeek_ssh_live.pcap.gz
#
# Run it only in a throwaway container or VM, as root: it creates the local users `alice`
# (password `correct-horse`) and `bob` (public keys only), and starts its own sshd on
# 127.0.0.1 ports 22 and 2222 with old algorithms enabled. Needs openssh-server, openssh-client,
# sshpass, dumpcap and mergecap (Wireshark's tools are used only to record and merge pcap files).
#
# Every scenario is recorded into its own capture (one or a few connections), then all of them are
# merged and gzip-compressed. Zeek's logs for the result are made with
#   zeek -C -r zeek_ssh_live.pcap
# (Zeek 9.0.2 from the zeek/zeek Docker image) and kept beside it as
# zeek_ssh_live.pcap.zeek-<log>.log.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-$ROOT/crates/oxiwatch/tests/data/zeek_ssh_live.pcap.gz}
WORK=$(mktemp -d)
trap 'kill "$(cat "$WORK/sshd.pid" 2>/dev/null)" 2>/dev/null || true' EXIT
CAPS=$WORK/captures
mkdir -p "$CAPS" /run/sshd

# Users, keys and the server.
id alice >/dev/null 2>&1 || useradd -m -s /bin/bash alice
echo 'alice:correct-horse' | chpasswd
id bob >/dev/null 2>&1 || useradd -m -s /bin/bash bob
ssh-keygen -q -t ed25519 -N '' -f "$WORK/id_ed25519"
ssh-keygen -q -t rsa -b 3072 -N '' -f "$WORK/id_rsa"
install -d -o bob -g bob -m 700 /home/bob/.ssh
cat "$WORK/id_ed25519.pub" "$WORK/id_rsa.pub" >/home/bob/.ssh/authorized_keys
chown bob:bob /home/bob/.ssh/authorized_keys
chmod 600 /home/bob/.ssh/authorized_keys
for t in ed25519 ecdsa rsa; do
  [ -f "/etc/ssh/ssh_host_${t}_key" ] || ssh-keygen -q -t "$t" -N '' -f "/etc/ssh/ssh_host_${t}_key"
done
cat >"$WORK/sshd_config" <<EOF
Port 22
Port 2222
ListenAddress 127.0.0.1
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_rsa_key
PidFile $WORK/sshd.pid
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
UsePAM yes
MaxAuthTries 6
Compression yes
KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1
Ciphers +aes128-cbc,3des-cbc
MACs +hmac-sha1,hmac-md5
HostKeyAlgorithms +ssh-rsa
Subsystem sftp internal-sftp
LogLevel ERROR
EOF
/usr/sbin/sshd -f "$WORK/sshd_config" -E "$WORK/sshd.log"
sleep 1

dd if=/dev/urandom of="$WORK/blob" bs=64K count=1 status=none
cp "$WORK/blob" /home/alice/down.bin
chown alice /home/alice/down.bin
printf '#!/bin/sh\necho wrong-pass\n' >"$WORK/askpass_wrong"
chmod +x "$WORK/askpass_wrong"

C=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
A=(sshpass -p correct-horse ssh "${C[@]}")
# Wrong passwords from SSH_ASKPASS, so that ssh itself retries (sshpass stops after one).
W=(env SSH_ASKPASS="$WORK/askpass_wrong" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid -w
  ssh "${C[@]}" -o PreferredAuthentications=password)

rec() { # name, command...
  local name=$1
  shift
  dumpcap -q -i lo -f 'tcp port 22 or tcp port 2222' -P -w "$CAPS/$name.pcap" 2>/dev/null &
  local pid=$!
  sleep 1.5
  "$@" >/dev/null 2>&1 || true
  sleep 1.5
  kill -INT "$pid"
  wait "$pid" 2>/dev/null || true
  echo "$name: $(capinfos -c -M "$CAPS/$name.pcap" | awk '/Number of packets/ {print $4}') packets"
}

rec pw_ok "${A[@]}" alice@127.0.0.1 'uname -a'
rec pw_fail "${W[@]}" -o NumberOfPasswordPrompts=3 alice@127.0.0.1 true
rec pw_max_tries "${W[@]}" -o NumberOfPasswordPrompts=8 alice@127.0.0.1 true
rec pw_fail_once "${W[@]}" -o NumberOfPasswordPrompts=1 alice@127.0.0.1 true
rec key_ed25519 ssh "${C[@]}" -i "$WORK/id_ed25519" -o PreferredAuthentications=publickey bob@127.0.0.1 id
rec key_rsa ssh "${C[@]}" -i "$WORK/id_rsa" -o PreferredAuthentications=publickey \
  -o PubkeyAcceptedAlgorithms=rsa-sha2-512 bob@127.0.0.1 id
rec key_denied ssh "${C[@]}" -i "$WORK/id_ed25519" -o PreferredAuthentications=publickey \
  -o BatchMode=yes alice@127.0.0.1 true
rec key_then_pw sshpass -p correct-horse ssh "${C[@]}" -i "$WORK/id_ed25519" \
  -o PreferredAuthentications=publickey,password alice@127.0.0.1 true
for kex in sntrup761x25519-sha512@openssh.com curve25519-sha256 ecdh-sha2-nistp256 ecdh-sha2-nistp384 \
  ecdh-sha2-nistp521 diffie-hellman-group-exchange-sha256 diffie-hellman-group-exchange-sha1 \
  diffie-hellman-group14-sha256 diffie-hellman-group16-sha512 diffie-hellman-group18-sha512 \
  diffie-hellman-group14-sha1 diffie-hellman-group1-sha1; do
  rec "kex_${kex%%@*}" "${A[@]}" -o KexAlgorithms="$kex" alice@127.0.0.1 true
done
for c in aes128-ctr aes256-ctr aes128-gcm@openssh.com aes256-gcm@openssh.com \
  chacha20-poly1305@openssh.com aes128-cbc 3des-cbc; do
  rec "cipher_${c%%@*}" "${A[@]}" -o Ciphers="$c" alice@127.0.0.1 true
done
for m in hmac-sha2-256 hmac-sha2-512 hmac-sha1 hmac-md5 umac-64@openssh.com \
  hmac-sha2-256-etm@openssh.com umac-128-etm@openssh.com; do
  rec "mac_${m%%@*}" "${A[@]}" -o Ciphers=aes128-ctr -o MACs="$m" alice@127.0.0.1 true
done
for h in ssh-ed25519 ecdsa-sha2-nistp256 rsa-sha2-256 rsa-sha2-512 ssh-rsa; do
  rec "hostkey_$h" "${A[@]}" -o HostKeyAlgorithms="$h" alice@127.0.0.1 true
done
rec compression "${A[@]}" -C alice@127.0.0.1 'seq 1 20000'
rec no_cipher "${A[@]}" -o Ciphers=aes192-cbc alice@127.0.0.1 true
rec no_hostkey "${A[@]}" -o KexAlgorithms=diffie-hellman-group-exchange-sha1,curve25519-sha256 \
  -o HostKeyAlgorithms=ssh-dss alice@127.0.0.1 true
rec keyscan ssh-keyscan -t ed25519,ecdsa,rsa 127.0.0.1
rec banner_only bash -c 'exec 3<>/dev/tcp/127.0.0.1/22; head -c 40 <&3
  printf "SSH-2.0-probe_1.0\r\n" >&3; sleep 1; exec 3>&-'
rec not_ssh bash -c 'exec 3<>/dev/tcp/127.0.0.1/22
  printf "GET / HTTP/1.1\r\nHost: x\r\n\r\n" >&3; sleep 2; exec 3>&-'
rec scp_upload sshpass -p correct-horse scp "${C[@]}" "$WORK/blob" alice@127.0.0.1:up.bin
rec sftp_download bash -c "echo 'get down.bin $WORK/down.bin' |
  sshpass -p correct-horse sftp ${C[*]} -o BatchMode=no -b - alice@127.0.0.1"
rec interactive bash -c "(sleep 2; echo ls; sleep 1; echo 'echo typed'; sleep 1; echo exit) |
  sshpass -p correct-horse ssh ${C[*]} -tt alice@127.0.0.1"
rec multiplex bash -c "
  sshpass -p correct-horse ssh ${C[*]} -o ControlMaster=yes -o ControlPath=$WORK/cm -o ControlPersist=4 alice@127.0.0.1 true
  ssh ${C[*]} -o ControlPath=$WORK/cm alice@127.0.0.1 hostname
  ssh ${C[*]} -o ControlPath=$WORK/cm -O exit alice@127.0.0.1"
rec port_2222 "${A[@]}" -p 2222 alice@127.0.0.1 true
rec other_source "${A[@]}" -b 127.0.0.2 alice@127.0.0.1 true

mergecap -F pcap -w "$WORK/merged.pcap" "$CAPS"/*.pcap
gzip -9 -n -c "$WORK/merged.pcap" >"$OUT"
echo "wrote $OUT ($(capinfos -c -M "$WORK/merged.pcap" | awk '/Number of packets/ {print $4}') packets)"
