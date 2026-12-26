. "$(dirname "$0")/lib.sh"; REPO=$PWD; W=$(mktemp -d); cd "$W" || exit 1
rustc --version; cargo --version
h "crates.io"; echo '$ cargo install oxishark oxiwatch'; (time cargo install --root "$W/rel" oxishark oxiwatch) 2>&1 | tail -7; r rel/bin/oxishark --version; r rel/bin/oxiwatch --version
h "main"; echo '$ cargo install --locked --git ... oxishark oxiwatch oxishark-mcp'; (time cargo install --root "$W/main" --locked --git https://github.com/vchernoy/oxishark oxishark oxiwatch oxishark-mcp) 2>&1 | tail -7
r main/bin/oxishark --version; r main/bin/oxishark-mcp --version
h "guide for agents, with main"; r env OXISHARK_BIN_DIR="$W/main/bin" python3 "$REPO/tools/agents/check.py"
h "guide for agents, with 0.1.0 (server from main)"; cp main/bin/oxishark-mcp rel/bin/; r env OXISHARK_BIN_DIR="$W/rel/bin" python3 "$REPO/tools/agents/check.py"
h "MCP server"; mkdir "$HOME/captures"; export PATH="$W/main/bin:$PATH"
npm install -g --silent @anthropic-ai/claude-code >/dev/null 2>&1; claude --version
echo "missing folder:"; claude mcp add nofolder -- oxishark-mcp --root ~/nofolder; claude mcp add captures -- oxishark-mcp --root ~/captures; r claude mcp list
r oxishark-mcp --root ~/nofolder call list_captures '{}'
r oxishark-mcp --root ~/captures call list_captures '{}'
cp "$REPO"/web/examples/portscan.pcap ~/captures/
r oxishark-mcp --root ~/captures call list_captures '{}'
r oxishark-mcp --root ~/captures call summary '{"capture": "portscan.pcap"}'
r python3 -I "$REPO/.github/install-check/mcp_client.py" oxishark-mcp --root "$HOME/captures"
