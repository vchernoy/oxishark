// Independent synthetic records. Neither sample describes a bundled capture.
export const dnsLog = [
  "#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-",
  "#path\tdns", "#open\t2026-01-01-00-00-00",
  "#fields\tts\tquery\tqtype_name\trcode_name\tid.orig_h\tid.resp_h",
  "#types\ttime\tstring\tstring\tstring\taddr\taddr",
  "1767225600.100000\twww.example.org\tA\tNOERROR\t192.0.2.10\t192.0.2.53",
  "1767225601.200000\tmissing.example.org\tAAAA\tNXDOMAIN\t192.0.2.11\t192.0.2.53",
  "1767225602.300000\tapi.example.org\tAAAA\tNOERROR\t192.0.2.10\t192.0.2.53",
  "1767225603.400000\tmissing.example.org\tA\tNXDOMAIN\t192.0.2.11\t192.0.2.53",
  "#close\t2026-01-01-00-00-04", "",
].join("\n");

export const eveLog = [
  JSON.stringify({ timestamp: "2026-02-01T12:00:00Z", event_type: "alert",
    src_ip: "198.51.100.5", dest_ip: "198.51.100.53", dest_port: 53, proto: "UDP",
    alert: { signature_id: 1000001, signature: "Example DNS query", severity: 3, action: "allowed" } }),
  JSON.stringify({ timestamp: "2026-02-01T12:00:01Z", event_type: "dns",
    src_ip: "198.51.100.53", dest_ip: "198.51.100.5", src_port: 53, proto: "UDP",
    dns: { version: 3, type: "response", rcode: "NXDOMAIN", queries: [{ rrname: "missing.example.org", rrtype: "AAAA" }] } }),
  '{"event_type":', // Deliberately incomplete. The next alert must still appear.
  JSON.stringify({ timestamp: "2026-02-01T12:00:03Z", event_type: "alert",
    src_ip: "198.51.100.7", dest_ip: "203.0.113.8", dest_port: 443, proto: "TCP",
    alert: { signature_id: 1000002, signature: "Example TLS connection", severity: 1, action: "blocked" } }),
  "",
].join("\n");

// Each link lives as long as the page. Open and download use the same bytes.
export function bindLogExample($, id, name, text, open) {
  const file = new File([text], name, { type: "application/octet-stream" });
  const link = $(id + "-original");
  link.download = name;
  link.href = URL.createObjectURL(file);
  const button = $(id + "-example");
  button.addEventListener("click", () => open(file, button));
}
