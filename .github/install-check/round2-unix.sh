. "$(dirname "$0")/lib.sh"; curl -fsSL https://github.com/vchernoy/oxishark/releases/latest/download/install.sh | sh; export PATH="$HOME/.local/bin:$PATH"
OX=$HOME/.local/bin/oxishark; OW=$HOME/.local/bin/oxiwatch; W=$(mktemp -d); chmod 777 "$W"; cd "$W"; mkdir www; head -c 60000 /dev/urandom > www/big
(cd www && exec python3 -m http.server 8099 --bind 127.0.0.1 >/dev/null 2>&1) & 
(for i in $(seq 260); do curl -s -o /dev/null http://127.0.0.1:8099/big; curl -s -o /dev/null http://127.0.0.1:8099/nope; sleep 0.3; done) &
sleep 1
if [ "$(uname -s)" = Linux ]; then
  sudo apt-get update -q >/dev/null; command -v tcpdump
  h "wireshark-common with its default answer (no)"; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q wireshark-common 2>&1 | tail -1; r ls -l /usr/bin/dumpcap; r getcap /usr/bin/dumpcap
  r lim 10 oxishark -D; r lim 10 oxishark -i lo -c 2 -T fields -e frame.number -e ip.src
  h "only what the message says: join the group"; r sudo usermod -aG wireshark "$USER"
  r lim 10 sudo -u "$USER" "$OX" -i lo -c 2 -T fields -e frame.number -e ip.src
  h "answer yes"; echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections; sudo DEBIAN_FRONTEND=noninteractive dpkg-reconfigure wireshark-common; r ls -l /usr/bin/dumpcap; r getcap /usr/bin/dumpcap
  r lim 10 sudo -u "$USER" "$OX" -i lo -c 2 -T fields -e frame.number -e ip.src
  r lim 20 sudo -u "$USER" "$OX" -i lo -b filesize:100 -b files:2 -a duration:3 -w ring.pcapng; r ls
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q tshark 2>&1 | tail -1
else brew install --quiet wireshark 2>&1 | tail -1; fi
h "messages about dropped packets: tshark and oxishark"
for n in 5 40; do r lim 20 sudo "$(command -v tshark)" -i "$LO" -c $n -q; r lim 20 sudo "$OX" -i "$LO" -c $n -q; done
r lim 20 sudo "$(command -v dumpcap)" -i "$LO" -c 5 -w "$W/d.pcapng"
h "pipe: tcpdump -U -w - | oxiwatch -l -r -"
sudo tcpdump -U -c 60 -w - -i "$LO" 2>/dev/null | "$OW" -l -r - -d p1; echo "[rc=$?]"; wc -l p1/*.log
h "same file in tshark: rows"
lim 25 sudo "$OX" -i "$LO" -c 600 -w "$W/cmp.pcapng"; sudo chmod 644 cmp.pcapng; F="-T fields -e frame.number -e ip.src -e tcp.seq -e tcp.len -e http.request.method -e http.response.code"
tshark --version | head -1; tshark -r cmp.pcapng $F > t.tsv 2>/dev/null; "$OX" -r cmp.pcapng $F > o.tsv; wc -l t.tsv o.tsv; echo "different lines: $(diff t.tsv o.tsv | grep -c '^[<>]')"; diff t.tsv o.tsv | head -6
kill $(jobs -p) 2>/dev/null; true
