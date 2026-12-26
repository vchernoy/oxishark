# The ways the message and the packages offer for capturing without sudo.
. "$(dirname "$0")/lib.sh"; export PATH="$HOME/.local/bin:$PATH"
(for i in $(seq 40); do curl -s -o /dev/null http://127.0.0.1:1; sleep 0.2; done) &
h "setcap on tcpdump as the message says"; r sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v tcpdump)"
r lim 10 oxishark -i lo -c 2 -T fields -e frame.number -e ip.src
h "apt install wireshark-common, as the message says"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q wireshark-common >/tmp/apt.log 2>&1; tail -1 /tmp/apt.log; r ls -l /usr/bin/dumpcap; id -nG
r lim 10 oxishark -D
r lim 10 oxishark -i lo -c 2 -T fields -e frame.number -e ip.src
echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections; r sudo DEBIAN_FRONTEND=noninteractive dpkg-reconfigure wireshark-common; r ls -l /usr/bin/dumpcap
r lim 10 oxishark -i lo -c 2 -T fields -e frame.number -e ip.src
sudo usermod -aG wireshark "$USER"
echo '$ after joining the group'; (for i in $(seq 20); do curl -s -o /dev/null http://127.0.0.1:1; sleep 0.2; done) & sudo -u "$USER" "$(command -v oxishark)" -i lo -c 2 -T fields -e frame.number -e ip.src; echo "[rc=$?]"
