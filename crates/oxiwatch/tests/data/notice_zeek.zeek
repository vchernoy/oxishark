module Test;
export { redef enum Notice::Type += { Port_Scan, Plain }; }
event connection_state_remove(c: connection) {
  NOTICE([$note=Port_Scan, $msg="many ports", $sub="sub text", $conn=c, $n=42, $identifier=cat(c$id$orig_h)]);
  NOTICE([$note=Plain, $msg=fmt("plain %s", c$id$orig_h), $src=c$id$orig_h, $dst=c$id$resp_h, $p=c$id$resp_p, $n=7, $suppress_for=0secs]);
}
