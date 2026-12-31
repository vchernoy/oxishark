#![allow(clippy::panic, clippy::indexing_slicing)] // test code: a panic is the failure report
//! Language behaviour: what parses, what is refused, and what the reference evaluator answers on
//! hand-made frames. The expected answers are the ones tshark 4.2.2 gives (`make oracle` checks
//! them against the real thing on the corpus).

use oxishark_filter::{ErrorKind, Filter};

use oxishark_core::Fields;

fn fields(pairs: &[(&'static str, &str)]) -> Fields {
    let mut f = Fields::default();
    f.0 = pairs.iter().map(|&(n, v)| (n, v.to_string())).collect();
    f
}

/// An IPv4/TCP SYN to port 80, TTL 64.
fn tcp_syn() -> Fields {
    fields(&[
        ("frame.len", "60"),
        ("frame.time_epoch", "1700000000.500000000"),
        ("eth.src", "00:11:22:33:44:55"),
        ("eth.dst", "ff:ff:ff:ff:ff:ff"),
        ("eth.type", "0x0800"),
        ("ip.version", "4"),
        ("ip.ttl", "64"),
        ("ip.flags", "0x02"),
        ("ip.src", "10.1.2.3"),
        ("ip.dst", "192.168.0.9"),
        ("tcp.srcport", "40000"),
        ("tcp.dstport", "80"),
        ("tcp.flags", "0x0002"),
        ("tcp.len", "0"),
    ])
}

fn arp() -> Fields {
    fields(&[("eth.type", "0x0806"), ("arp.opcode", "1")])
}

fn dns_response() -> Fields {
    fields(&[
        ("ip.version", "4"),
        ("ip.src", "8.8.8.8"),
        ("udp.srcport", "53"),
        ("udp.dstport", "5000"),
        ("dns.flags", "0x8183"),
        ("dns.qry.name", "Example.COM"),
        ("dns.a", "1.2.3.4"),
        ("dns.a", "5.6.7.8"),
    ])
}

fn passes(expr: &str, number: u64, f: &Fields) -> bool {
    Filter::parse(expr)
        .unwrap_or_else(|e| panic!("{expr:?}: {e}"))
        .matches_reference(number, f)
}

fn kind(expr: &str) -> ErrorKind {
    match Filter::parse(expr) {
        Ok(_) => panic!("{expr:?} should not parse"),
        Err(e) => e.kind,
    }
}

#[test]
fn empty_filter_passes_everything() {
    assert!(passes("", 1, &arp()));
    assert!(passes("  ", 1, &arp()));
}

#[test]
fn protocols_and_boolean_operators() {
    let (t, a) = (tcp_syn(), arp());
    assert!(passes("tcp", 1, &t) && !passes("tcp", 1, &a));
    assert!(passes("ip and tcp", 1, &t));
    assert!(passes("ip && !udp", 1, &t));
    assert!(passes("arp or tcp", 1, &a));
    assert!(passes("not arp", 1, &t));
    assert!(passes("!(arp || udp)", 1, &t));
    assert!(passes("tcp xor udp", 1, &t));
    assert!(!passes("tcp ^^ ip", 1, &t));
    // `and` binds tighter than `or`.
    assert!(passes("arp and tcp or ip", 1, &t));
    assert!(!passes("arp and (tcp or ip)", 1, &t));
    assert!(passes("frame", 1, &a));
}

#[test]
fn integer_comparisons() {
    let t = tcp_syn();
    for (e, want) in [
        ("ip.ttl == 64", true),
        ("ip.ttl eq 0x40", true),
        ("ip.ttl == 0100", true),
        ("ip.ttl != 64", false),
        ("ip.ttl ne 63", true),
        ("ip.ttl > 63 and ip.ttl < 65", true),
        ("ip.ttl >= 65", false),
        ("ip.ttl le 64", true),
        ("ip.ttl in {1, 64}", true),
        ("ip.ttl in {1, 2}", false),
        ("ip.ttl in {60..70}", true),
        ("tcp.port == 80", true),
        ("tcp.port in {443, 8080}", false),
        ("tcp.srcport > tcp.dstport", true),
        ("ip.flags == 0x2", true),
        ("tcp.flags & 0x02", true),
        ("tcp.flags & 0x10", false),
        ("tcp.flags & 0x02 == 0x02", true),
        ("tcp.flags.syn == 1", true),
        ("tcp.flags.ack == 1", false),
        ("tcp.flags.ack == 0", true),
        ("ip.flags.df", true),
        ("frame.number == 7", true),
        ("frame.number in {1, 7}", true),
        ("eth.type == 0x800", true),
        ("tcp.flags.syn in {1}", true),
        ("tcp.flags.syn in {0}", false),
        ("tcp.flags.ack in {0, 1}", true),
        ("tcp.flags.syn == 2", true),
        ("tcp.flags.syn == 100", true),
        ("tcp.flags.syn == \"True\"", true),
        ("tcp.flags.syn == \"t\"", true),
        ("tcp.flags.syn == \"\"", true),
        ("tcp.flags.syn == \"FALSE\"", false),
        ("tcp.flags.ack == \"f\"", true),
        ("tcp.flags.syn == tRuE", true),
        ("tcp.flags.syn == 0x10", true),
        ("tcp.flags.syn == 'a'", true),
        ("tcp.flags.ack == '\\0'", true),
        ("tcp.flags.syn != 2", false),
        ("tcp.flags.syn in {\"True\"}", true),
        ("any tcp.flags.syn == 1", true),
        ("all tcp.flags.syn == 1", true),
        ("any ip.addr != 10.1.2.3", true),
        ("all ip.addr != 10.1.2.3", false),
        ("all ip.addr == 10.1.2.3", false),
        ("all ip.addr > 10.0.0.1", true),
        ("all ip.addr > 11.0.0.1", false),
        ("any ip.addr > 11.0.0.1", true),
        ("all tcp.port > 79", true),
        ("all tcp.port > 80", false),
        ("ip.ttl == 'a'", false),
        ("ip.ttl == '@'", true),
    ] {
        assert_eq!(passes(e, 7, &t), want, "{e}");
    }
}

#[test]
fn absent_fields_make_every_comparison_false() {
    // tshark 4.2.2: even `!=` is false when the field is missing.
    let a = arp();
    for e in [
        "ip.ttl == 1",
        "ip.ttl != 1",
        "ip.ttl > 0",
        "ip.ttl",
        "tcp.port == 80",
    ] {
        assert!(!passes(e, 1, &a), "{e}");
    }
    assert!(passes("not ip.ttl == 1", 1, &a));
    assert!(passes("!(ip.ttl != 1)", 1, &a));
}

#[test]
fn multiple_values_use_any_for_eq_and_all_for_ne() {
    let d = dns_response();
    assert!(passes("dns.a == 5.6.7.8", 1, &d));
    assert!(passes("dns.a == 1.2.3.4", 1, &d));
    assert!(!passes("dns.a != 1.2.3.4", 1, &d), "all values must differ");
    assert!(passes("dns.a != 9.9.9.9", 1, &d));
    assert!(passes("dns.a any_ne 1.2.3.4", 1, &d));
    assert!(!passes("dns.a === 1.2.3.4", 1, &d));
    assert!(passes("dns.a in {5.6.7.0/24}", 1, &d));
}

#[test]
fn addresses_and_subnets() {
    let t = tcp_syn();
    for (e, want) in [
        ("ip.src == 10.1.2.3", true),
        ("ip.src == 10.0.0.0/8", true),
        ("ip.src == 10.1.2.0/24", true),
        ("ip.src == 10.1.3.0/24", false),
        ("ip.src == 0.0.0.0/0", true),
        ("ip.addr == 192.168.0.0/16", true),
        ("ip.addr == 172.16.0.1", false),
        ("ip.addr != 10.1.2.3", false),
        ("ip.src in {1.1.1.1, 10.0.0.0/8}", true),
        ("ip.src < ip.dst", true),
        ("ip.src == \"10.1.2.3\"", true),
        ("eth.src == 00:11:22:33:44:55", true),
        ("eth.src == 00-11-22-33-44-55", true),
        ("eth.addr == ff:ff:ff:ff:ff:ff", true),
        ("eth.dst contains ff:ff", true),
        ("eth.src contains 22:33", true),
        ("eth.src contains 33:22", false),
    ] {
        assert_eq!(passes(e, 1, &t), want, "{e}");
    }
    let v6 = fields(&[("ipv6.src", "2001:db8::1"), ("ipv6.dst", "fe80::1")]);
    assert!(passes("ipv6.src == 2001:db8::/32", 1, &v6));
    assert!(passes("ipv6.addr == fe80::/10", 1, &v6));
    assert!(!passes("ipv6.src == fe80::/10", 1, &v6));
    assert!(passes("ipv6.dst == fe80:0:0:0:0:0:0:1", 1, &v6));
}

#[test]
fn strings() {
    let d = dns_response();
    for (e, want) in [
        ("dns.qry.name == \"Example.COM\"", true),
        ("dns.qry.name == \"example.com\"", false),
        ("dns.qry.name == Example.COM", true),
        ("dns.qry.name contains \"ample\"", true),
        ("dns.qry.name contains \"AMPLE\"", false),
        ("dns.qry.name matches \"^example\\\\.com$\"", true),
        ("dns.qry.name ~ \"EXAMPLE\"", true),
        ("dns.qry.name matches \"(?-i)^example\"", false),
        ("dns.qry.name matches \"^[a-z]+\\\\.(com|org)$\"", true),
        ("dns.qry.name in {\"a\", \"Example.COM\"}", true),
        ("dns.qry.name > \"A\"", true),
    ] {
        assert_eq!(passes(e, 1, &d), want, "{e}");
    }
    // An empty string is a value (a PUT request has an empty URI), not an absent field.
    let put = fields(&[("http.request.method", "PUT"), ("http.request.uri", "")]);
    assert!(passes("http.request.uri", 1, &put));
    assert!(passes("http.request.uri == \"\"", 1, &put));
    assert!(passes("http.request.method == \"PUT\" and http", 1, &put));
}

#[test]
fn escapes_in_strings() {
    let f = fields(&[("http.request.uri", "/a\"b\\c")]);
    assert!(passes("http.request.uri == \"/a\\\"b\\\\c\"", 1, &f));
    assert!(passes("http.request.uri contains \"\\x62\"", 1, &f));
    assert!(passes("http.request.uri contains \"\\142\"", 1, &f));
}

#[test]
fn time_field() {
    let t = tcp_syn();
    assert!(passes("frame.time_epoch > 1700000000", 1, &t));
    assert!(passes("frame.time_epoch == 1700000000.5", 1, &t));
    assert!(passes("frame.time_epoch < 1700000000.500000001", 1, &t));
    assert!(!passes("frame.time_epoch >= 1700000001", 1, &t));
}

#[test]
fn dns_protocol_names_follow_ports() {
    let mut mdns = dns_response();
    mdns.0
        .retain(|(n, _)| *n != "udp.srcport" && *n != "udp.dstport");
    mdns.0.push(("udp.srcport", "5353".to_string()));
    mdns.0.push(("udp.dstport", "5353".to_string()));
    assert!(passes("mdns", 1, &mdns) && !passes("dns", 1, &mdns));
    assert!(passes("dns", 1, &dns_response()));
    // LLMNR has no recursion-desired flag of its own.
    let mut llmnr = mdns.clone();
    llmnr
        .0
        .retain(|(n, _)| *n != "udp.dstport" && *n != "udp.srcport");
    llmnr.0.push(("udp.srcport", "5355".to_string()));
    llmnr.0.push(("udp.dstport", "5355".to_string()));
    assert!(passes("llmnr", 1, &llmnr));
    assert!(!passes("dns.flags.recdesired", 1, &llmnr));
    assert!(passes("dns.flags.response == 1", 1, &llmnr));
}

#[test]
fn dns_flag_bits() {
    let d = dns_response(); // 0x8183: response, rcode 3, recursion desired clear
    assert!(passes(
        "dns.flags.response == 1 and dns.flags.rcode == 3",
        1,
        &d
    ));
    assert!(passes("dns.flags.opcode == 0", 1, &d));
    let query = fields(&[
        ("udp.dstport", "53"),
        ("udp.srcport", "1"),
        ("dns.flags", "0x0103"),
    ]);
    assert!(passes("dns.flags.recdesired == 1", 1, &query));
    assert!(
        !passes("dns.flags.rcode", 1, &query),
        "queries have no rcode in tshark"
    );
}

#[test]
fn rejected_expressions() {
    for e in [
        "ip.ttl ==",
        "(",
        ")",
        "ip and",
        "and ip",
        "ip.ttl == 1 1",
        "nosuchfield",
        "foo.bar == 1",
        "ip.ttl == \"a",
        "ip.ttl == 256",
        "ip.ttl == \"64\"",
        "ip.ttl == 64.0",
        "ip.src == 1.2.3",
        "ip.src contains 10",
        "ip.src matches \"a\"",
        "ip.ttl matches \"1\"",
        "dns.qry.name matches \"(\"",
        "eth.src == 00:11",
        "ip.ttl in {}",
        "ip.ttl in {64 65}",
        "ip.ttl in 64",
        "1 == 1",
        "\"a\" == \"a\"",
        "ip.ttl = 64",
        "ip.ttl & 0x100",
        "ip.src & 1",
        "ip.ttl == ip.src",
        "ip.ttl == }",
        "ip.ttl == 99999999999",
        "!",
    ] {
        assert_ne!(kind_or_ok(e), None, "{e:?} should be refused");
        assert_ne!(kind_or_ok(e), Some(ErrorKind::Unsupported), "{e:?}");
    }
}

fn kind_or_ok(e: &str) -> Option<ErrorKind> {
    Filter::parse(e).err().map(|e| e.kind)
}

#[test]
fn unsupported_syntax_is_reported_as_such() {
    for e in [
        "ip.ttl + 1 == 65",
        "ip.src[0:1] == 0a",
        "ip.ttl not in {64}",
        "ip.ttl == -1",
        "len(dns.qry.name) > 3",
        "ip.ttl * 2 == 128",
        "tcp contains \"x\"",
        "tcp matches \"x\"",
    ] {
        assert_eq!(kind(e), ErrorKind::Unsupported, "{e}");
    }
    assert_eq!(kind("nosuchfield"), ErrorKind::UnknownField);
    assert_eq!(kind("ip.ttl == 256"), ErrorKind::Type);
    assert_eq!(kind("tcp.flags.syn == -1"), ErrorKind::Type);
    assert_eq!(kind("tcp.flags.syn == \"yes\""), ErrorKind::Type);
    assert_eq!(kind("tcp.flags.syn == 1.5"), ErrorKind::Type);
    assert_eq!(
        kind("tcp.flags.syn == 9223372036854775808"),
        ErrorKind::Type
    );
    for e in [
        "tcp.analysis.retransmission == 0",
        "not tcp.analysis.flags eq true",
        "any tls.resumed != 1",
        "icmp.no_resp in {1}",
        "icmp.no_resp ~ \"a\"",
        "arp.isprobe == icmpv6.no_resp",
    ] {
        assert_eq!(kind(e), ErrorKind::Type, "{e}");
    }
    let refused = Filter::parse("udp or icmp.no_resp >= 1").expect_err("no value");
    assert_eq!(refused.offset, 7);
    let text = refused.to_string();
    assert!(text.contains("icmp.no_resp cannot participate in >= comparison: it has no value"));
    assert_eq!(kind("all tcp.port in {80}"), ErrorKind::Unsupported);
    assert_eq!(kind("any tcp.port"), ErrorKind::Syntax);
    assert_eq!(kind("ip.ttl =="), ErrorKind::Syntax);
}

#[test]
fn deep_nesting_is_refused_not_overflowed() {
    let deep = format!("{}ip{}", "(".repeat(10_000), ")".repeat(10_000));
    assert!(Filter::parse(&deep).is_err());
    let nots = format!("{}ip", "not ".repeat(10_000));
    assert!(Filter::parse(&nots).is_err());
}

#[test]
fn long_chains_are_bounded() {
    let long = "ip and ".repeat(100_000) + "ip";
    assert!(Filter::parse(&long).is_err());
    let ok = "ip and ".repeat(2_000) + "ip";
    let f = Filter::parse(&ok).unwrap();
    assert!(f.matches_reference(1, &tcp_syn()));
    let ors = "arp or ".repeat(2_000) + "tcp";
    assert!(
        Filter::parse(&ors)
            .unwrap()
            .matches_reference(1, &tcp_syn())
    );
}

#[test]
fn detail_literals_round_trip() {
    let t = fields(&[
        ("tcp.analysis.ack_rtt", "-0.000000001"),
        ("tcp.analysis.initial_rtt", "-1.25"),
        ("http.request.uri", "é\x01f\"\\u0001\n"),
    ]);
    assert!(passes("tcp.analysis.ack_rtt == -0.000000001", 1, &t));
    assert!(passes("tcp.analysis.initial_rtt < -1", 1, &t));
    assert!(passes(
        r#"http.request.uri == "é\x01f\"\\u0001\x0a""#,
        1,
        &t
    ));
}

#[test]
fn ntp_exponents_use_the_selected_release_on_both_sides() -> Result<(), oxishark_filter::FilterError>
{
    use oxishark_core::Compat;
    let unsigned = fields(&[("ntp.ppoll", "255"), ("ntp.precision", "128")]);
    let signed = fields(&[("ntp.ppoll", "-1"), ("ntp.precision", "-128")]);
    let old = Filter::parse_as("ntp.ppoll == 255 && ntp.ppoll > ntp.precision", Compat::V40)?;
    let current = Filter::parse("ntp.ppoll == -1 && ntp.precision < -127")?;
    for (filter, frame) in [(old, unsigned), (current, signed)] {
        assert!(filter.matches(1, &frame));
        assert!(filter.matches_enum(1, &frame));
        assert!(filter.matches_reference(1, &frame));
    }
    assert!(Filter::parse_as("ntp.ppoll == 255", Compat::V42).is_err());
    Ok(())
}

#[test]
fn ipv6_extension_headers_are_protocols() {
    let frag = fields(&[
        ("ip.version", "6"),
        ("ipv6.version", "6"),
        ("ipv6.fraghdr.nxt", "17"),
        ("ipv6.fraghdr.more", "0"),
    ]);
    for (e, want) in [
        ("ipv6.fraghdr", true),
        ("ipv6.hopopts", false),
        ("ipv6.routing", false),
        ("ipv6.dstopts", false),
        ("ipv6 and not ipv6.dstopts", true),
        ("ipv6.hopopts or ipv6.fraghdr", true),
    ] {
        assert_eq!(passes(e, 1, &frag), want, "{e}");
    }
}

#[test]
fn icmpv6_neighbour_discovery_and_mld_fields() {
    let ra = fields(&[
        ("icmpv6.type", "134"),
        ("icmpv6.nd.ra.flag.m", "True"),
        ("icmpv6.nd.ra.flag.o", "False"),
        ("icmpv6.nd.ra.router_lifetime", "1800"),
        ("icmpv6.opt.prefix", "2001:db8:0:1::"),
        ("icmpv6.opt.type", "1"),
        ("icmpv6.opt.type", "3"),
        ("icmpv6.mld.qqi", "125"),
    ]);
    for (e, want) in [
        ("icmpv6.nd.ra.flag.m", true),
        ("icmpv6.nd.ra.flag.m == 1", true),
        ("icmpv6.nd.ra.flag.o == 1", false),
        ("icmpv6.nd.ra.router_lifetime >= 1800", true),
        ("icmpv6.opt.prefix == 2001:db8:0:1::", true),
        ("icmpv6.opt.type == 3", true),
        ("icmpv6.opt.type in {2, 4}", false),
        ("icmpv6.mld.qqi == 125", true),
        ("icmpv6.nd.ns.target_address", false),
    ] {
        assert_eq!(passes(e, 1, &ra), want, "{e}");
    }
}

#[test]
fn certificate_protocol_names_match_nothing() {
    // tshark accepts these names and selects no frame, even with `x509ce.*` fields present.
    let f = fields(&[
        ("x509ce.dNSName", "example.com"),
        ("tls.record.version", "0x0303"),
    ]);
    for name in [
        "x509af",
        "x509ce",
        "x509if",
        "x509sat",
        "pkix1explicit",
        "pkix1implicit",
    ] {
        assert!(!passes(name, 1, &f), "{name}");
        assert!(passes(&format!("not {name}"), 1, &f), "not {name}");
        assert!(passes(&format!("{name} || tls"), 1, &f), "{name} || tls");
    }
}

#[test]
fn pkcs_1_is_a_protocol_before_4_6_4() {
    use oxishark_core::Compat;
    for compat in [Compat::V40, Compat::V42, Compat::V44] {
        assert!(Filter::parse_as("pkcs-1", compat).is_ok(), "{compat:?}");
    }
    for compat in [Compat::V46Early, Compat::V46] {
        assert!(Filter::parse_as("pkcs-1", compat).is_err(), "{compat:?}");
    }
}
