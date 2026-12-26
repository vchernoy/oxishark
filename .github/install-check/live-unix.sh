# $1: tcpdump or dumpcap: what is installed
. "$(dirname "$0")/lib.sh"
export PATH="$HOME/.local/bin:$PATH"
W=$(mktemp -d); cd "$W" || exit 1
mkdir www; echo hello > www/index.html
(cd www && exec python3 -m http.server 8099 --bind 127.0.0.1 >/dev/null 2>&1) & srv=$!
(while kill -0 $srv 2>/dev/null; do curl -s -o /dev/null http://127.0.0.1:8099/index.html; curl -s -o /dev/null http://127.0.0.1:8099/nope; curl -s -o /dev/null http://example.com/; sleep 0.3; done) & gen=$!
sleep 1
h "live with $1: $(command -v dumpcap tcpdump | tr '\n' ' ') lo=$LO nic=$NIC"
r oxishark -D
h "as an ordinary user"; id
r lim 15 oxishark -i "$LO" -c 3 -T fields -e frame.number -e ip.src
r lim 15 oxiwatch -i "$LO" -c 3 -d u1
OX=$(command -v oxishark); OW=$(command -v oxiwatch); S="sudo"
h "with sudo and the full path"
r lim 15 $S "$OX" -i "$LO" -c 5 -T fields -e frame.number -e ip.src -e tcp.dstport
r lim 20 $S "$OX" -i "$NIC" -f "tcp port 80" -c 12 -T fields -e ip.src -e http.host -e http.response.code
r lim 20 $S "$OX" -i "$NIC" -c 8 -T fields -e frame.number -e frame.protocols
r lim 20 $S "$OX" -i "$LO" -a duration:4 -q -z conv,tcp
r lim 20 $S "$OX" -i "$LO" -a packets:40 -q -z conv,tcp
r lim 30 $S "$OX" -i "$LO" -b filesize:10 -b files:2 -a duration:4 -w ring.pcapng; r ls
r lim 20 $S "$OX" -i "$LO" -c 20 -w one.pcapng; r $S "$OX" -r one.pcapng -q -z io,phs
r lim 15 $S "$OX" -i nosuch0 -c 1 -T fields -e frame.number
r lim 15 $S "$OX" -i "$LO" -f 'tcp prot 80' -c 1 -T fields -e frame.number
h "closed output: | head -2 must end"
s=$(date +%s); $S "$OX" -i "$LO" -T fields -e frame.number | head -2; echo "ended after $(( $(date +%s) - s )) s; left: $(pgrep -lf 'dumpcap|tcpdump' | head -3)"
sig() { # signal, command...: send it after 5 s and show how it ended
  local g=$1; shift; echo "\$ $*   # then $g"
  sudo python3 - "$g" "$@" <<'P'
import signal,subprocess,sys,time,os
g=getattr(signal,sys.argv[1]); p=subprocess.Popen(sys.argv[2:],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
time.sleep(5)
t=time.time(); os.killpg(p.pid,g) if g==signal.SIGINT else p.send_signal(g)
try: o,_=p.communicate(timeout=20)
except subprocess.TimeoutExpired: p.kill(); o,_=p.communicate(); print("HUNG 20 s")
o=o.decode(errors="replace"); print(o[-1500:]); print(f"[rc={p.returncode} after {time.time()-t:.1f} s]")
P
}
h "stop with Ctrl+C and SIGTERM"
sig SIGINT "$OX" -i "$LO" -q -z conv,tcp
sig SIGTERM "$OX" -i "$LO" -w "$W/term.pcapng"; r $S "$OX" -r term.pcapng -q -z io,phs
sig SIGINT "$OW" -i "$LO" -d "$W/w1" --json; r $S ls -l w1; $S head -c 900 w1/conn.log; $S head -c 500 w1/http.log; $S tail -n 1 w1/conn.log
h "rows and alerts while it runs"
cat > my.rules <<'R'
rule Many::NotFound { log http; where status_code == 404; group id.orig_h; above 5; window 60s }
rule Many::Conn { where proto == tcp; group id.orig_h; above 5; window 60s }
R
sig SIGINT "$OW" -i "$LO" --rules "$W/my.rules" --stdout --log notice
(sleep 14; sudo pkill -INT -f 'oxiwatch -i' ) & 
echo '$ oxiwatch -i lo --stdout --log conn --json, rows before the end'; $S "$OW" -i "$LO" -f 'tcp port 8099' --stdout --log conn --json 2>&1 | perl -MTime::HiRes=time -ne 'BEGIN{$|=1;$t=time} printf "%5.1f s  %s", time-$t, substr($_,0,160)."\n" if $n++<4 || eof'; wait %3 2>/dev/null
h "pipe: tcpdump -U -w - | oxiwatch -l -r -"
$S lim 15 tcpdump -U -c 40 -w - -i "$LO" 2>/dev/null | lim 20 "$OW" -l -r - -d p1; echo "[rc=$?]"; wc -l p1/*.log
if [ "$1" = dumpcap ] && command -v tshark >/dev/null; then
  h "same file as tshark: rows equal"
  $S lim 20 "$OX" -i "$LO" -c 200 -w cmp.pcapng 2>/dev/null; $S chmod 644 cmp.pcapng; F="-T fields -e frame.number -e ip.src -e tcp.seq -e tcp.len -e http.request.uri -e http.response.code"
  tshark --version | head -1; tshark -r cmp.pcapng $F > t.tsv 2>/dev/null; "$OX" -r cmp.pcapng $F > o.tsv; wc -l t.tsv o.tsv; diff t.tsv o.tsv | head -8 && echo "diff lines: $(diff t.tsv o.tsv | grep -c '^[<>]')"
fi
kill $gen $srv 2>/dev/null; pgrep -lf 'dumpcap|tcpdump'; true
