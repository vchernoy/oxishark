. "$(dirname "$0")/lib.sh"
h "system"; uname -a; sw_vers 2>/dev/null; bash --version | head -1
W=$(mktemp -d); cd "$W" || exit 1
h "README quick start: install.sh"
curl -fsSL https://github.com/vchernoy/oxishark/releases/latest/download/install.sh | sh; echo "[rc=$?]"
echo "PATH has .local/bin before export: $(echo ":$PATH:" | grep -c "$HOME/.local/bin:")"
export PATH="$HOME/.local/bin:$PATH"
curl -fsSLO https://raw.githubusercontent.com/vchernoy/oxishark/main/docs/samples/dns_basic.pcap
r oxishark -r dns_basic.pcap -Y dns -T fields -e frame.number -e dns.qry.name
curl -fsSLO https://raw.githubusercontent.com/vchernoy/oxishark/main/web/examples/reassembly.pcap
r oxishark -r reassembly.pcap -Y http.request.method -T fields -e frame.number -e tcp.segment -e http.request.method -e http.request.uri
r oxishark --version; r oxiwatch --version
r oxiwatch -r reassembly.pcap -d logs --json; r ls logs
h "sudo finds the installed program (the advice of the permission message)"
r sudo oxishark --version
r sudo env "PATH=$PATH" oxishark --version
h "Homebrew"
[ -x /home/linuxbrew/.linuxbrew/bin/brew ] && eval "$(/home/linuxbrew/.linuxbrew/bin/brew shellenv)"
if command -v brew >/dev/null; then
  brew update >/dev/null 2>&1; brew --version
  echo '$ brew install vchernoy/oxishark/oxishark'; brew install vchernoy/oxishark/oxishark </dev/null 2>&1 | tail -30; echo "[rc=${PIPESTATUS[0]}]"
  B=$(brew --prefix)/bin; r "$B/oxishark" --version; r "$B/oxiwatch" --version
  r "$B/oxishark" -r dns_basic.pcap -Y dns -T fields -e frame.number -e dns.qry.name
  r brew test vchernoy/oxishark/oxishark
  r sudo oxishark --version
fi
h "direct archive"
case $(uname -s)-$(uname -m) in Linux-x86_64) t=x86_64-unknown-linux-musl;; Linux-*) t=aarch64-unknown-linux-musl;; Darwin-x86_64) t=x86_64-apple-darwin;; *) t=aarch64-apple-darwin;; esac
mkdir a && cd a && curl -fsSLO "https://github.com/vchernoy/oxishark/releases/latest/download/oxishark-$t.tar.gz" && tar xzf ./*.gz && ls -l && r ./oxishark --version
if [ "$(uname -s)" = Darwin ]; then
  h "browser download (quarantined)"
  xattr -w com.apple.quarantine "0083;$(printf %x "$(date +%s)");Safari;$(uuidgen)" oxishark
  r spctl --assess --type execute -vv ./oxishark; r codesign -dv ./oxishark; r lim 10 ./oxishark --version
fi
