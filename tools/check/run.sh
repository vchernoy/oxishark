set -u
export REPO=$PWD OX=$PWD/target/release/oxishark
for v in 4.6.10 4.4.19 4.0.17; do
  mkdir -p /tmp/w/$v
  python3 - $v > /tmp/w/$v/tshark <<'P'
import os, sys
sys.path.insert(0, "tools/oracle")
import fetch_tshark
t, lib = fetch_tshark.fetch(sys.argv[1], os.path.abspath("target/tshark-versions"))
print(f'#!/bin/sh\nLD_LIBRARY_PATH={lib} exec {t} "$@"')
P
  chmod +x /tmp/w/$v/tshark
  echo "=== $v $(PATH=/tmp/w/$v:$PATH tshark -v 2>/dev/null | head -1)"
  PATH=/tmp/w/$v:$PATH python3 tools/oracle/packet_list.py 2>&1 | cut -c1-300 | head -60
done
cd tools/check
job() { v=$1; n=$2; shift 2; PATH=/tmp/w/$v:$PATH CV=$v timeout 900 python3 "$@" > /tmp/w/$v/$n.out 2>&1; echo "== $v $n rc $? : $(grep -c '^  T' /tmp/w/$v/$n.out)"; grep -A2 '^##' /tmp/w/$v/$n.out | cut -c1-260 | head -24; }
export -f job
for v in 4.6.10 4.4.19 4.0.17; do
  for s in "t1 t1.py" "t2 t2.py 3 150" "t2b t2.py 77 150" "tls tls.py 5 300" "tls6 tls.py 6 300" "tls13 tls.py 13 300" "tcpf9 tcpf.py 9 3000" "t2c t2.py 41 150" "tls2 tls2.py" "tls3 tls3.py" "tcpf tcpf.py 1 3000" "retr retr.py" "opt opt.py" "html html.py" "js js.py" "gz gz.py" "misc1 misc1.py" "misc2 misc2.py" "icmp icmp.py" "arp arp.py" "udp udp.py" "voip8 voip8.py" "dns dns.py" "yall yall.py"; do echo "$v $s"; done
done | xargs -P 4 -L 1 bash -c 'job "$@"' _
