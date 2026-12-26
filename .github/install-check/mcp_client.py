"""Speak to the server over stdin and stdout as a client does: initialize, list, call, bad call."""
import json, subprocess, sys
p = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
def ask(i, method, params):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}).encode() + b"\n"); p.stdin.flush()
    line = p.stdout.readline(); print(method, params.get("name", ""), len(line), line[:260].decode(errors="replace")); return json.loads(line)
ask(1, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "check", "version": "1"}})
p.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'); p.stdin.flush()
print([t["name"] for t in ask(2, "tools/list", {})["result"]["tools"]])
ask(3, "tools/call", {"name": "list_captures", "arguments": {}})
ask(4, "tools/call", {"name": "packets", "arguments": {"capture": "portscan.pcap", "filter": "tcp.flags.syn == 1", "fields": ["frame.number", "tcp.dstport"], "limit": 3}})
ask(5, "tools/call", {"name": "summary", "arguments": {"capture": "../x.pcap"}})
p.stdin.close(); print("exit", p.wait(10))
