#![allow(clippy::panic, clippy::indexing_slicing)] // test code: a panic is the failure report
//! Language behaviour: what parses, what is refused, and what the reference evaluator answers on
//! hand-made frames. The expected answers are the ones tshark 4.2.2 gives (`make oracle` checks
//! them against the real thing on the corpus).

use oxishark_filter::{ErrorKind, Filter};

use oxishark_core::{Compat, Fields, Frame};

fn fields(pairs: &[(&'static str, &str)]) -> Fields {
    let mut f = Fields::default();
    f.0 = pairs.iter().map(|&(n, v)| (n, v.to_string())).collect();
    f
}

/// A frame with this number and these bytes.
fn frame(number: u64, data: &[u8]) -> Frame<'_> {
    Frame {
        number,
        ts_sec: 0,
        ts_nsec: 0,
        orig_len: 0,
        linktype: 1,
        data,
    }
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
        .matches_reference(&frame(number, &[]), f)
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
        ("ip.ttl == 0b1000000", true),
        ("0B01000000 == ip.ttl", true),
        ("ip.ttl in {0b1, 0b111100..0b1000001}", true),
        ("tcp.flags & 0b10 == 2", true),
        ("tcp.flags.syn == 0b10 and tcp.flags.ack == 0b0", true),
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
        ("tcp.flags.syn == tRuE", true),
        ("tcp.flags.syn == 0x10", true),
        ("tcp.flags.syn == 'a'", true),
        ("tcp.flags.ack == '\\0'", true),
        ("tcp.flags.syn != 2", false),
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
        "ip.src == \"10.1.2.3\"",
        "ip.addr != \"10.0.0.0/8\"",
        "ipv6.src in {\"fe80::1\"}",
        "eth.src == \"00:11:22:33:44:55\"",
        "eth.src == \"\"",
        "ip.ttl == 0b100000000",
        "ip.ttl == 0b102",
        "tcp.flags.syn == -0b1",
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
        "tcp.time_relative * 2 == 1",
        "tcp.time_relative == 3 / 2",
        "{http} contains \"x\"",
        "+http",
        "http contains \"x\"",
        "ssdp matches \"x\"",
        "http[0:2] == 47:45",
        "ip.src[0:1] == tls",
        "eth.src[0] == ff",
        "count(http) == 1",
        "max(tcp) == 1",
        "max(frame) == 1",
        "max(tcp.flags.syn, ip.ttl) == 1",
        "http.host#1 == \"a\"",
        "dns#2",
        "ipv6.dstopts#2",
        "ssdp#1",
        "@ip.src == 0a:00:00:01",
    ] {
        assert_eq!(kind(e), ErrorKind::Unsupported, "{e}");
    }
    assert_eq!(kind("nosuchfield"), ErrorKind::UnknownField);
    assert_eq!(kind("len(nosuch.field) > 1"), ErrorKind::UnknownField);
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
        "1 == icmp.no_resp",
        "1 < ip.ttl < icmp.no_resp",
        "icmp.no_resp not in {1}",
        "icmp.no_resp !in {1}",
        "len(icmp.no_resp) == 1",
        "lower(icmp.no_resp) == 1",
        "tcp.srcport in {icmp.no_resp}",
    ] {
        assert_eq!(kind(e), ErrorKind::Type, "{e}");
    }
    let refused = Filter::parse("udp or icmp.no_resp >= 1").expect_err("no value");
    assert_eq!(refused.offset, 7);
    let text = refused.to_string();
    assert!(text.contains("icmp.no_resp cannot participate in >= comparison: it has no value"));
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
    assert!(f.matches_reference(&frame(1, &[]), &tcp_syn()));
    let ors = "arp or ".repeat(2_000) + "tcp";
    assert!(
        Filter::parse(&ors)
            .unwrap()
            .matches_reference(&frame(1, &[]), &tcp_syn())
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
    let first = frame(1, &[]);
    for (filter, fields) in [(old, unsigned), (current, signed)] {
        assert!(filter.matches(&first, &fields));
        assert!(filter.matches_enum(&first, &fields));
        assert!(filter.matches_reference(&first, &fields));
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

/// A release of tshark and the answer of a filter there (`None`: refused with exit code 4).
fn answer(
    compat: oxishark_core::Compat,
    expr: &str,
    data: &[u8],
    f: &[(&'static str, &str)],
) -> Option<bool> {
    let (first, fields) = (frame(1, data), fields(f));
    match Filter::parse_as(expr, compat) {
        Ok(filter) => {
            let want = filter.matches_reference(&first, &fields);
            assert_eq!(filter.matches(&first, &fields), want, "{expr}");
            assert_eq!(filter.matches_enum(&first, &fields), want, "{expr}");
            Some(want)
        }
        Err(e) => {
            assert_ne!(e.kind, ErrorKind::Unsupported, "{expr}: {e}");
            None
        }
    }
}

const RELEASES: [oxishark_core::Compat; 5] = {
    use oxishark_core::Compat::{V40, V42, V44, V46, V46Early};
    [V40, V42, V44, V46Early, V46]
};

/// Checks the answers on 4.0, 4.2 and from 4.4 on.
fn by_release(f: &[(&'static str, &str)], cases: &[(&str, [Option<bool>; 3])]) {
    frame_by_release(&[], f, cases);
}

/// [`by_release`] for a frame with these bytes.
fn frame_by_release(data: &[u8], f: &[(&'static str, &str)], cases: &[(&str, [Option<bool>; 3])]) {
    for (expr, want) in cases {
        for (compat, want) in RELEASES
            .iter()
            .zip([want[0], want[1], want[2], want[2], want[2]])
        {
            assert_eq!(answer(*compat, expr, data, f), want, "{expr} on {compat:?}");
        }
    }
}

const YES: Option<bool> = Some(true);
const NO: Option<bool> = Some(false);

const HTTP: &[(&str, &str)] = &[
    ("eth.src", "02:00:00:00:00:0a"),
    ("eth.dst", "03:00:00:00:00:0a"),
    ("ip.src", "10.0.0.1"),
    ("ip.dst", "10.0.0.2"),
    ("ip.ttl", "64"),
    ("tcp.srcport", "1000"),
    ("tcp.dstport", "80"),
    ("tcp.flags", "0x0018"),
    ("http.host", "caf\u{e9}.example"),
    ("http.request.uri", "/a/www"),
];

#[test]
fn slices_of_addresses_and_texts() {
    by_release(
        HTTP,
        &[
            ("eth.src[0:3] == 02:00:00", [YES; 3]),
            ("eth.src[-1] == eth.dst[5]", [YES; 3]),
            ("eth.src[1-2,5] == 00:00:0a", [YES; 3]),
            ("eth.src[4:3]", [NO; 3]),
            ("eth.src[4:3] != 00", [YES; 3]),
            ("eth.src[3]", [YES; 3]),
            ("eth.src[0:3][0] == 02", [YES; 3]),
            ("ip.src[0:4] == ip.src", [YES; 3]),
            ("ip.src == ip.src[0:4]", [YES, None, None]),
            ("http.host[0:3] == \"caf\"", [YES; 3]),
            ("http.host[0:3] == 63:61:66", [YES, NO, NO]),
            ("http.host[4] == \".\"", [NO, YES, YES]),
            ("http.host[-7:] == \"example\"", [YES; 3]),
            ("http.host[0:3] == eth.src[0:3]", [NO, None, None]),
            ("ip.ttl[0] == 40", [None; 3]),
            ("eth.src[0:0]", [None; 3]),
            ("eth.src[0:3", [None; 3]),
            ("eth.src[0]] == 02", [None; 3]),
            // 4.0 orders byte strings by their length first.
            ("eth.src[0:2] > 05", [YES, NO, NO]),
            ("eth.src[0:2] > 01:ff", [YES; 3]),
        ],
    );
}

#[test]
fn words_that_stand_for_bytes() {
    let ten = &[("eth.src", "0a:10:00:00:0c:09")][..];
    by_release(
        ten,
        &[
            ("eth.src[0] == 0a", [YES; 3]),
            ("eth.src[0] == a", [YES; 3]),
            ("eth.src[0] == 0x0a", [YES; 3]),
            ("eth.src[0] == '\\n'", [YES; 3]),
            ("eth.src[0] == \"\\x0a\"", [YES; 3]),
            // A number is decimal from 4.4 on, and one byte.
            ("eth.src[0] == 10", [NO, NO, YES]),
            ("eth.src[1] == 10", [YES, YES, NO]),
            ("eth.src[0:2] == 0a10", [YES; 3]),
            ("eth.src[1:2] == 1000", [YES, YES, None]),
            ("eth.src[1:2] == 10.00", [YES, YES, None]),
            ("eth.src[4:2] == c9", [NO; 3]),
            ("eth.src[4:2] == c:9", [None, YES, YES]),
            ("eth.src[3:3] == 000c9", [YES, YES, None]),
            ("eth.src[0] == true", [None; 3]),
            ("eth.src[0] == -1", [None; 3]),
            ("eth.src contains 10:00", [YES; 3]),
            ("eth.src contains 10", [YES, YES, None]),
            ("eth.src contains \"\\x10\"", [None; 3]),
            ("eth.src matches \"^\\n\"", [YES; 3]),
            ("eth.src == 0a10.0000.0c09", [YES; 3]),
        ],
    );
    by_release(
        &[("eth.src", "ff:00:00:00:0c:09")],
        &[
            ("eth.src matches \"\\xff\"", [YES; 3]),
            ("eth.src[0] == 0xff", [YES; 3]),
            ("eth.src[0] == 255", [NO, NO, YES]),
            ("eth.src[0] == 256", [NO, NO, None]),
        ],
    );
}

#[test]
fn functions_and_masks() {
    let bare = "len(http.host)";
    by_release(
        HTTP,
        &[
            ("len(http.host) == 12", [NO, YES, YES]),
            ("len(http.host) == 13", [YES, NO, NO]),
            ("len(eth.src) == 6 and len(ip.src) == 4", [YES; 3]),
            ("len(ip.addr) & 4 == 4", [YES; 3]),
            (bare, [None, None, YES]),
            ("count(ip.addr) == 2", [YES; 3]),
            // The count of a field that is not there.
            ("count(udp.port) == 0", [NO, YES, YES]),
            ("count(udp.port)", [None, None, NO]),
            ("upper(http.request.uri) == \"/A/WWW\"", [YES; 3]),
            ("lower(http.request.uri) == http.request.uri", [YES; 3]),
            ("upper(http.request.uri)[1] == \"A\"", [YES; 3]),
            ("len(http.request.uri[1:]) == 5", [None, None, YES]),
            ("len(len(http.host)) == 1", [None; 3]),
            // `upper` and `lower` of a field that is not there are an empty list from 4.2 on.
            ("lower(http.cookie) != \"a\"", [NO, YES, YES]),
            ("lower(http.cookie)[0:1] === \"a\"", [NO, YES, YES]),
            ("len(lower(http.cookie)) != 5", [None, None, YES]),
            ("lower(http.cookie[0:1]) != \"a\"", [None, None, NO]),
            ("lower(http.cookie) == \"a\"", [NO; 3]),
            ("lower(http.cookie) != http.referer", [NO; 3]),
            ("all lower(http.cookie) contains \"a\"", [NO, YES, YES]),
            ("len(http.cookie) != 5", [NO; 3]),
            ("lower(eth.src) == \"a\"", [None; 3]),
            ("count(ip.src[0]) == 1", [None; 3]),
            ("len(ip.src, ip.dst) == 4", [None; 3]),
            ("LEN(ip.src) == 4", [None; 3]),
            ("eth.dst[0] & 1", [YES; 3]),
            ("eth.src[0] & 1", [NO; 3]),
            ("eth.src[0:2] & 02 == 02", [YES; 3]),
            ("ip.src & 255.0.0.0 == 10.0.0.0", [YES; 3]),
            ("tcp.flags & 0x18 & 0x08 == 8", [YES; 3]),
            ("http.host & 1", [None; 3]),
        ],
    );
}

#[test]
fn literals_as_masks() {
    by_release(
        HTTP,
        &[
            ("eth.src[0] & 02 and eth.src[0] & 0a", [YES; 3]),
            ("eth.src[0:2] & 0a00 and eth.src[0:2] & 0a:00", [YES; 3]),
            ("eth.src & 02-00-00-00-00-00", [YES; 3]),
            ("ip.src & 255.0.0.0/8 == 10.0.0.0", [YES; 3]),
            // From 4.4 on these are names.
            ("eth.src[0] & 1a", [YES, YES, None]),
            ("eth.src[0] & ae", [YES, YES, None]),
            ("eth.src[0:2] & 0a-00", [YES, YES, None]),
            ("eth.src[0:2] & 0a.00", [YES, YES, None]),
            ("tcp.flags & abc", [None; 3]),
            // Quotes are new in 4.4.
            ("eth.src[0] & \"\\x02\"", [None, None, YES]),
            ("eth.src[0] & 'c'", [None, None, YES]),
        ],
    );
}

#[test]
fn patterns_match_bytes() {
    by_release(
        &[
            ("dns.qry.name", "\u{e9}.de"),
            ("eth.src", "02:0a:c3:a9:00:01"),
        ],
        &[
            (r#"dns.qry.name matches r"^..\.de""#, [YES; 3]),
            (r#"dns.qry.name matches r"^.\.de""#, [NO; 3]),
            (r#"dns.qry.name matches "^[^a]{2}\\.""#, [YES; 3]),
            (r#"eth.src matches "^.\\n.{4}$""#, [YES; 3]),
            (r#"eth.src matches "^.{6}$""#, [NO; 3]),
            (r#"eth.src matches r"\b*a""#, [None; 3]),
        ],
    );
}

#[test]
fn quantifiers_sets_and_literals_on_the_left() {
    by_release(
        HTTP,
        &[
            ("tcp.port not in {80}", [NO; 3]),
            ("tcp.port not in {81, 82}", [YES; 3]),
            ("udp.port not in {80}", [YES, NO, NO]),
            ("udp.port !in {80}", [YES, NO, NO]),
            ("all tcp.port in {80, 1000}", [NO, YES, YES]),
            ("all tcp.port in {80}", [NO; 3]),
            ("all tcp.port not in {80}", [NO, YES, YES]),
            ("tcp.port in {ip.ttl, 79 .. 81}", [YES; 3]),
            ("tcp.dstport in {1..tcp.srcport}", [YES; 3]),
            ("http.request.uri in {\"/\"..\"/b\"}", [YES; 3]),
            ("len(ip.src) in {4}", [None; 3]),
            ("all tcp.port > 79", [YES; 3]),
            ("all tcp.port > 80", [NO; 3]),
            ("all http.host contains \"a\"", [YES; 3]),
            ("any tcp.port !== 80", [YES; 3]),
            ("all tcp.port !== 80", [NO; 3]),
            ("any len(http.host) > 3", [YES; 3]),
            ("80 == tcp.dstport", [None, YES, YES]),
            ("10.0.0.0/8 == ip.src", [None, YES, YES]),
            ("caf == http.host[0:3]", [None, YES, None]),
            ("79 < tcp.port < 81", [None, YES, YES]),
            ("tcp.srcport > tcp.dstport > ip.ttl", [YES; 3]),
            ("1 < ip.ttl < 80 < tcp.srcport", [None, YES, YES]),
            ("tcp.srcport > 80 > 5", [None; 3]),
            ("80 == 80", [None; 3]),
            ("http.host contains \"\"", [NO; 3]),
            ("http.request.uri contains http.request.uri[1:2]", [YES; 3]),
            (r#"http.request.uri matches r"^/\w/w{3}$""#, [YES; 3]),
            (r#"http.request.uri matches "\w""#, [None; 3]),
            ("http.request.uri matches www", [None; 3]),
            ("http.request.uri contains 12", [NO, NO, None]),
            ("http.request.uri contains 1.5", [NO, NO, None]),
            ("http.request.uri contains '/'", [YES; 3]),
            ("http.request.uri == -a", [None; 3]),
            ("http.request.uri == tcp", [None; 3]),
        ],
    );
}

#[test]
fn byte_strings_of_a_field() {
    let padded = &[("eth.padding", "00000a"), ("ah.icv", "<MISSING>")][..];
    by_release(
        padded,
        &[
            ("eth.padding", [YES; 3]),
            ("eth.padding == 00:00:0a", [YES; 3]),
            ("eth.padding[2] == 0a and len(eth.padding) == 3", [YES; 3]),
            ("eth.padding contains 00:0a", [YES; 3]),
            ("eth.padding matches r\"\\x00{2}\"", [YES; 3]),
            ("eth.padding in {00:00:0a}", [YES; 3]),
            ("len(ah.icv) == 0 and ah.icv", [YES; 3]),
        ],
    );
}

#[test]
fn bytes_of_the_frame() {
    let data = b"\x02\0\0\0\0\x0a\x03\0\0\0\0\x0b\x08\0GET /a HTTP/1.1\r\n";
    let fields = &[
        ("eth.dst", "02:00:00:00:00:0a"),
        ("eth.src", "03:00:00:00:00:0b"),
        ("frame.cap_len", "31"),
        ("eth.padding", "0000"),
        ("http.host", ""),
        ("ip.src", "2.0.0.0"),
    ];
    frame_by_release(
        data,
        fields,
        &[
            ("frame contains \"GET\"", [YES; 3]),
            ("frame contains \"get\"", [NO; 3]),
            ("frame contains 47:45:54", [YES; 3]),
            (
                "frame contains 'G' and any frame contains \"T /\"",
                [YES; 3],
            ),
            ("all frame contains \"POST\"", [NO; 3]),
            // Nothing is not found in a frame, but in a slice of it.
            ("frame contains \"\"", [NO; 3]),
            ("frame[0:3] contains \"\"", [YES; 3]),
            ("frame contains frame", [YES; 3]),
            (
                "frame ~ \"get.*http\" and frame matches r\"^\\x02\"",
                [YES; 3],
            ),
            ("frame matches \"(?-i)get\"", [NO; 3]),
            ("frame[0:6] == eth.dst and eth.src == frame[6:6]", [YES; 3]),
            ("frame[12] == 8 and frame[-1] == 0a", [YES; 3]),
            ("frame[40:1] or frame[40]", [NO; 3]),
            ("frame[0] & 2", [YES; 3]),
            ("len(frame) == frame.cap_len", [YES; 3]),
            // (4.0 and 4.2 take only a field)
            ("len(frame[1:]) == 30", [None, None, YES]),
            // Of a whole frame the longer one is the greater one, of a slice only in 4.0.
            ("frame > ff:ff and not frame < ff:ff", [YES; 3]),
            ("frame in {00:00..ff:ff}", [NO; 3]),
            ("frame in {00:00..frame} and frame not in {00:01}", [YES; 3]),
            ("frame[0:3] > 10:00", [YES, NO, NO]),
            ("frame[6:20] > frame", [NO, YES, YES]),
            ("frame === frame and frame !== 02:00", [YES; 3]),
            // One number is a byte up to 4.2 and nothing to compare a frame with later.
            ("frame contains 47", [YES, YES, None]),
            ("frame == 10", [NO, NO, None]),
            // Only 4.0 mixes a whole frame with a slice, and an address with bytes.
            ("frame contains eth.src[0:3]", [YES, None, None]),
            ("frame contains http.host[0:3]", [YES, None, None]),
            ("frame == frame[0:]", [YES, None, None]),
            ("frame == eth.dst", [None; 3]),
            ("eth.dst == frame", [None; 3]),
            ("eth.padding == frame", [None; 3]),
            ("frame contains eth.padding", [None; 3]),
            ("eth.dst in {frame}", [None; 3]),
            ("http.host contains frame", [None; 3]),
            ("frame & 02:00 == 02:00", [None; 3]),
            ("frame & 1", [None; 3]),
            ("upper(frame) == \"A\"", [None; 3]),
            ("frame contains get", [None; 3]),
            ("frame[0:6] in {eth.dst}", [None; 3]),
            ("len(frame)", [None, None, YES]),
        ],
    );
    // A frame that was cut to nothing.
    frame_by_release(
        &[],
        &[],
        &[
            ("frame", [YES; 3]),
            ("frame matches \"^$\"", [NO; 3]),
            ("frame contains \"a\" or frame[0:]", [NO; 3]),
            ("len(frame) == 0", [YES; 3]),
        ],
    );
}

#[test]
fn bytes_of_a_protocol() {
    // A datagram to port 53 with six bytes, and one that was cut in its header.
    let whole = &[
        ("eth.src", "13:88:00:35:00:0e"),
        ("udp.srcport", "5000"),
        ("udp.@", "8:13880035000e000047455420000a"),
        ("udp.payload", "47455420000a"),
    ];
    by_release(
        whole,
        &[
            // A search goes through everything behind the header too.
            ("udp contains \"GET\"", [YES; 3]),
            ("udp contains 00:0e:00:00:47", [YES; 3]),
            ("udp contains \"get\" or udp contains \"\"", [NO; 3]),
            ("udp matches \"get\" and udp ~ r\"^\\x13\"", [YES; 3]),
            ("udp contains udp and all udp contains \"T \"", [YES; 3]),
            // All other operators have the header alone.
            ("len(udp) == 8", [YES; 3]),
            ("udp == 13:88:00:35:00:0e:00:00", [YES; 3]),
            ("udp > 14:00 and not udp < 14:00", [YES; 3]),
            ("udp[0:2] == 13:88 and udp[2:2] == 00:35", [YES; 3]),
            ("udp[-2:] == 00:00 and udp[4:] == 00:0e:00:00", [YES; 3]),
            ("udp[8] or udp[8:] or udp[7:2]", [NO; 3]),
            ("udp[0] & 2", [YES; 3]),
            ("eth.src == udp[0:6]", [YES; 3]),
            ("udp in {13:00..14:00} or udp in {13:88}", [NO; 3]),
            ("count(udp) == 1", [YES; 3]),
            ("udp.payload contains \"GET\"", [YES; 3]),
            ("len(udp.payload) == 6", [YES; 3]),
            ("udp == eth.src", [None; 3]),
            ("udp.payload == udp", [None; 3]),
            ("udp & 1", [None; 3]),
            ("lower(udp) == \"a\"", [None; 3]),
            // 4.0 takes a slice on the right, and looks for it in the header.
            ("udp contains udp[0:4]", [YES, None, None]),
            ("udp contains udp.payload[0:3]", [NO, None, None]),
            // A protocol that the frame does not have is no match, whatever is asked.
            ("tcp contains \"GET\" or len(tcp) < 100", [NO; 3]),
            (
                "!(tcp contains \"GET\") and count(tcp) == 0",
                [NO, YES, YES],
            ),
            ("!(tcp contains \"GET\")", [YES; 3]),
        ],
    );
    let cut = &[("udp.@", "8:13880035"), ("udp.srcport", "5000")];
    by_release(
        cut,
        &[
            ("udp contains 00:35 and udp matches \"5$\"", [YES; 3]),
            ("len(udp) == 8", [YES; 3]),
            // Nothing is known about the bytes, so the length decides.
            ("udp == 01:02:03:04:05:06:07:08", [YES; 3]),
            ("udp != 01:02:03:04:05:06:07:08", [NO; 3]),
            ("udp > 99:99:99:99:99:99:99", [YES; 3]),
            ("udp[0:4] == 13:88:00:35", [YES; 3]),
            ("udp[3:2] or udp[4]", [NO; 3]),
            ("udp[0:2,3:2] == 13:88", [YES; 3]),
            // Next to a slice 4.0 compares the bytes of the header, and has none of them here.
            ("udp == udp[0:] and udp == udp[1:]", [YES, None, None]),
            ("udp < udp[0:4] and not udp > udp[0:2]", [YES, None, None]),
            ("udp[0:] == udp", [YES; 3]),
        ],
    );
}

#[test]
fn elements_of_a_set() {
    by_release(
        HTTP,
        &[
            ("eth.src in {eth.dst[0:6]}", [None; 3]),
            ("eth.src in {eth.src[0:3]..eth.dst}", [None; 3]),
            ("ip.ttl in {ip.ttl & 64}", [None, YES, YES]),
            ("ip.ttl in {count(ip.src)..64}", [YES; 3]),
            ("http.request.uri in {lower(http.request.uri)}", [YES; 3]),
        ],
    );
}

#[test]
fn computed_operands_are_bounded() {
    let open = "upper(".repeat(10_000);
    for text in [
        format!("{open}http.host{} == \"A\"", ")".repeat(10_000)),
        format!("http.host{} == \"a\"", "[0:]".repeat(10_000)),
        // Each of these doubles the text: 40 of them would take a terabyte per byte.
        format!("http.host{} == \"a\"", "[0:,0:]".repeat(40)),
        "upper(upper(http.host[0:,0:])[0:,0:])".to_owned() + &"[0:,0:]".repeat(5),
        format!("tcp.flags{} == 1", " & 1".repeat(10_000)),
        format!("http.host[0{}] == \"a\"", ",0:".repeat(10_000)),
        format!("ip.ttl{} < 1", " < ip.ttl".repeat(10_000)),
        format!("ip.ttl{} == 1", " + 1".repeat(10_000)),
        format!("ip.ttl == {}1", "-".repeat(10_000)),
        format!("ip.ttl == {}1{}", "{".repeat(10_000), "}".repeat(10_000)),
    ] {
        assert_eq!(kind(&text), ErrorKind::Syntax);
    }
}

#[test]
fn calculations() {
    by_release(
        HTTP,
        &[
            ("ip.ttl + 1 == 65", [YES; 3]),
            ("ip.ttl - 1 == 63", [YES; 3]),
            ("ip.ttl * 4 == 256", [None; 3]),
            ("ip.ttl / 5 == 12", [YES; 3]),
            ("ip.ttl % 5 == 4", [YES; 3]),
            ("ip.ttl + 200 == 264", [None; 3]),
            ("ip.ttl + 200 > 255", [YES; 3]),
            ("tcp.srcport - tcp.dstport == 920", [YES; 3]),
            ("tcp.dstport - tcp.srcport == -920", [YES; 3]),
            ("tcp.dstport - tcp.srcport < 0", [YES; 3]),
            ("{tcp.dstport - tcp.srcport} / 100 == -9", [YES; 3]),
            ("{tcp.dstport - tcp.srcport} % 100 == -20", [YES; 3]),
            ("tcp.port + tcp.port == 160", [YES; 3]),
            ("tcp.port + tcp.port == 1080", [YES; 3]),
            ("all tcp.port + tcp.port >= 160", [YES; 3]),
            ("ip.ttl + 1 * 2 == 66", [YES; 3]),
            ("{ip.ttl + 1} * 2 == 130", [YES; 3]),
            ("ip.ttl - 1 - 1 == 62", [YES; 3]),
            ("ip.ttl * 4 / 3 == 85", [YES; 3]),
            ("ip.ttl & 15 + 81 == 64", [YES; 3]),
            ("{ip.ttl & 15} + 80 == 80", [YES; 3]),
            ("tcp.flags & tcp.flags == 0x18", [YES; 3]),
            ("ip.src & ip.dst == 10.0.0.0", [YES; 3]),
            ("eth.src & eth.dst", [YES; 3]),
            ("-ip.ttl == -64", [YES; 3]),
            ("-ip.ttl < 0", [YES; 3]),
            ("--ip.ttl == 64", [None, YES, YES]),
            ("-{ip.ttl + 1} == -65", [None, YES, YES]),
            ("+ip.ttl == 64", [YES; 3]),
            ("{ip.ttl} == {64}", [YES; 3]),
            ("{{ip.ttl}} == 64", [YES; 3]),
            ("ip.ttl == 60 + 4", [YES; 3]),
        ],
    );
}

#[test]
fn calculations_without_a_result_or_a_field() {
    by_release(
        HTTP,
        &[
            ("ip.ttl == -1", [NO, YES, NO]),
            ("ip.ttl != -1", [YES; 3]),
            ("all ip.ttl >= -1", [YES; 3]),
            ("-ip.ttl < tcp.srcport", [YES; 3]),
            ("ip.ttl - 64", [NO; 3]),
            ("ip.ttl - 63", [YES; 3]),
            ("-ip.ttl", [YES; 3]),
            ("{ip.ttl}", [YES; 3]),
            ("{http.host}", [YES; 3]),
            ("ip.ttl / 0 == 1", [NO; 3]),
            ("ip.ttl % 0 == 1", [NO; 3]),
            ("ip.ttl - 64 / 0 != 1", [YES, YES, None]),
            ("udp.srcport + 1 != 5", [NO; 3]),
            ("udp.srcport + ip.ttl != 5", [NO; 3]),
            ("ip.ttl + udp.srcport != 5", [NO; 3]),
        ],
    );
}

/// Only from 4.6 on does tshark compare an unsigned field with a negative number.
#[test]
fn negative_numbers_and_unsigned_fields() {
    for (expr, want) in [
        ("ip.ttl > -1", [NO, YES, NO, YES, YES]),
        ("ip.ttl in {-1 .. 100}", [NO, YES, NO, YES, YES]),
        ("ip.ttl in {-ip.ttl .. 100}", [NO, YES, NO, YES, YES]),
    ] {
        for (compat, want) in RELEASES.iter().zip(want) {
            assert_eq!(
                answer(*compat, expr, &[], HTTP),
                want,
                "{expr} on {compat:?}"
            );
        }
    }
}

#[test]
fn calculations_with_times() {
    by_release(
        &[
            ("frame.time_epoch", "100.000000000"),
            ("tcp.time_relative", "0.000000000"),
        ],
        &[
            ("tcp.time_relative + 1.5 == 1.5", [YES; 3]),
            ("tcp.time_relative - 1.5 == -1.5", [YES; 3]),
            ("-tcp.time_relative == 0", [YES; 3]),
            ("tcp.time_relative + tcp.time_relative", [NO; 3]),
            ("frame.time_epoch - 100 == 0", [YES; 3]),
            (
                "frame.time_epoch - tcp.time_relative == 100",
                [YES, None, YES],
            ),
            (
                "frame.time_epoch - 100 > tcp.time_relative",
                [NO, None, None],
            ),
            ("frame.time_epoch > tcp.time_relative", [YES, None, None]),
        ],
    );
}

#[test]
fn dates() {
    by_release(
        // (2023-11-14 22:13:20.5 UTC)
        &[
            ("frame.time_epoch", "1700000000.500000000"),
            ("tcp.time_relative", "0.000000000"),
        ],
        &[
            ("frame.time", [YES; 3]),
            ("frame.time == \"2023-11-14 22:13:20.5\"", [YES; 3]),
            ("frame.time > 2023-11-14", [YES; 3]),
            ("frame.time > 2023-11-14T22:13:20Z", [None, YES, YES]),
            ("frame.time in {\"2023-11-14\" .. \"2023-11-15\"}", [YES; 3]),
            ("frame.time < \"Nov 14, 2023 22:13:20\"", [NO; 3]),
            ("frame.time > 1700000000", [None, YES, YES]),
            ("frame.time > \"2023\"", [None, YES, YES]),
            ("frame.time_utc > \"2023-11-14\"", [None, YES, YES]),
            ("\"2023-11-14\" < frame.time", [None, YES, YES]),
            // 4.0 has one date and takes `frame.time_epoch` for a duration.
            ("frame.time_epoch > \"2023-11-14\"", [None, YES, YES]),
            ("frame.time == frame.time_epoch", [None, YES, YES]),
            ("frame.time > tcp.time_relative", [None; 3]),
            ("tcp.time_relative > \"2023-11-14\"", [None; 3]),
            ("tcp.time_relative > \"1.5\"", [None; 3]),
            ("frame.time - 1 < 2023-11-14T22:13:20Z", [None, YES, YES]),
            ("frame.time > \"2023-11-14\" + 3600", [None, None, YES]),
            ("max(frame.time, tcp.time_relative) > 5", [None; 3]),
            ("abs(frame.time) > 5", [None, YES, YES]),
            ("frame.time contains \"2023\"", [None; 3]),
            ("frame.time > \"yesterday\"", [None; 3]),
        ],
    );
}

#[test]
fn a_date_without_a_zone_is_in_the_zone_of_the_caller() {
    use oxishark_core::Compat;
    let east = |shown: i64| Some(shown - 3600);
    let unknown = |_: i64| None;
    let first = fields(&[("frame.time_epoch", "1700000000.000000000")]);
    for (text, there) in [
        ("frame.time == \"2023-11-14 23:13:20\"", true),
        ("frame.time == \"2023-11-14 22:13:20\"", false),
        ("frame.time == \"2023-11-14 22:13:20Z\"", true),
        ("frame.time == 1700000000", true),
    ] {
        let supplied = oxishark_filter::Supplied {
            zone: &east,
            ..Default::default()
        };
        let filter = Filter::parse_with(text, Compat::V46, supplied).unwrap();
        assert_eq!(filter.matches(&frame(1, &[]), &first), there, "{text}");
    }
    let supplied = oxishark_filter::Supplied {
        zone: &unknown,
        ..Default::default()
    };
    let read = |text| Filter::parse_with(text, Compat::V46, supplied);
    assert!(read("frame.time > \"2023-11-14 22:13:20\"").is_err());
    assert!(read("frame.time > \"2023-11-14 22:13:20 UTC\"").is_ok());
}

#[test]
fn columns_are_known_where_they_are_supplied() {
    use oxishark_core::Compat;
    let supplied = oxishark_filter::Supplied {
        columns: true,
        ..Default::default()
    };
    let row = fields(&[
        ("_ws.col.protocol", "TCP"),
        ("_ws.col.info", "80 → 40000 [SYN, ACK]"),
    ]);
    for (text, there) in [
        (r#"_ws.col.protocol == "TCP""#, true),
        (r#"_ws.col.protocol in {"DNS", "HTTP"}"#, false),
        (r#"_ws.col.info contains "SYN""#, true),
        (r#"_ws.col.info matches "^\\d+ → \\d+ ""#, true),
        (r#"lower(_ws.col.info[-4:]) == "ack]""#, true),
        ("_ws.col.def_src", false),
    ] {
        let filter = Filter::parse_with(text, Compat::V46, supplied).unwrap();
        assert_eq!(filter.matches(&frame(1, &[]), &row), there, "{text}");
        assert!(Filter::parse_with(text, Compat::V40, supplied).is_err());
        assert!(Filter::parse_with_record(text, Compat::V46).is_err());
    }
    // The names by title are for `-e` only.
    assert!(Filter::parse_with("_ws.col.Info", Compat::V46, supplied).is_err());
}

#[test]
fn literals_in_calculations() {
    by_release(
        HTTP,
        &[
            ("80 + 1 == tcp.dstport + 1", [None, None, YES]),
            ("1 + tcp.dstport == 81", [None, None, YES]),
            ("tcp.dstport + 1 == 1 + tcp.dstport", [YES; 3]),
            ("tcp.dstport == 16 + ip.ttl", [YES; 3]),
            ("tcp.srcport == 1000 + 0 * ip.ttl", [YES; 3]),
            ("{80} == tcp.dstport", [None, YES, YES]),
            ("-1 < tcp.dstport", [None, None, YES]),
            ("50 + 30 == tcp.dstport", [None, None, YES]),
            ("1 < ip.ttl + 1 < 100", [None, YES, YES]),
            ("ip.ttl < 60 + 5 < 100", [None; 3]),
        ],
    );
    by_release(
        &[("frame.time_epoch", "100.000000000")],
        &[("100 == frame.time_epoch", [None, YES, YES])],
    );
}

#[test]
fn calculations_in_sets_and_functions() {
    by_release(
        HTTP,
        &[
            ("ip.ttl in {60 + 4}", [None, YES, YES]),
            ("ip.ttl in {tcp.dstport - 16 .. 100}", [None, YES, YES]),
            ("ip.ttl in {{64}}", [None, YES, YES]),
            ("ip.ttl in {+64, 5}", [YES; 3]),
            ("len({ip.src}) == 4", [YES; 3]),
            ("count({ip.src}) == 1", [YES; 3]),
            ("len(+http.request.uri) == 6", [YES; 3]),
            ("count(ip.src + 1) == 1", [None; 3]),
            ("upper({http.request.uri}) == \"/A/WWW\"", [YES; 3]),
            ("len(ip.src & ip.dst) == 4", [None, None, YES]),
            ("len(ip.src) + 1 == 5", [YES; 3]),
            ("{ip.src} == 10.0.0.1", [YES; 3]),
            ("tcp.dstport == 'a' - 17", [None, None, YES]),
            ("tcp.dstport == \"80\" + 1", [None; 3]),
            ("tcp.dstport + 'a' == 177", [None, None, YES]),
        ],
    );
}

#[test]
fn refused_calculations() {
    by_release(
        HTTP,
        &[
            ("ip.ttl + 256 == 1", [None; 3]),
            ("ip.ttl + 1 == 300", [None; 3]),
            ("ip.ttl & 1 == 300", [None; 3]),
            ("ip.ttl + abc == 1", [None; 3]),
            ("ip.ttl == 1 / 0", [NO, NO, None]),
            ("ip.src + 1 == 10.0.0.2", [None; 3]),
            ("-ip.src == 1", [None; 3]),
            ("http.host + \"a\" == \"a\"", [None; 3]),
            ("tcp.flags.syn + 1 == 2", [None; 3]),
            ("ip.ttl + 0.5 == 1", [None; 3]),
            ("ip.ttl + tcp.time_relative == 1", [None; 3]),
            ("tcp.time_relative % 2 == 0", [None; 3]),
            ("tcp.time_relative & 2 == 0", [None; 3]),
            ("ip.src & eth.src", [None; 3]),
            ("ip.ttl - == 1", [None; 3]),
            ("ip.ttl + 1}", [None; 3]),
            ("{ip.ttl + 1", [None; 3]),
            ("{} == 1", [None; 3]),
            ("(ip.ttl + 1) == 65", [None; 3]),
            ("{ip.ttl == 64}", [None; 3]),
            ("{ip.ttl} in {64}", [None; 3]),
            ("{http.host} contains \"a\"", [None; 3]),
            ("ip.ttl + 1 in {65}", [None; 3]),
            ("ip.ttl & 64 in {64}", [None; 3]),
            ("http.host contains {\"a\"}", [None; 3]),
            ("1 + 1 == 2", [None; 3]),
            ("1 + 1", [None; 3]),
            ("{64}", [None; 3]),
            ("-64", [None; 3]),
            ("eth.src[0] + 1 == 03", [None; 3]),
            ("ip.ttl-1 == 63", [None; 3]),
        ],
    );
}

/// All pairs of the values are calculated: with too many different ones there is no result.
#[test]
fn calculations_with_many_values_are_bounded() {
    let frame = |ports: &mut dyn Iterator<Item = usize>| {
        let mut f = Fields::default();
        f.0 = ports.map(|p| ("tcp.srcport", p.to_string())).collect();
        f
    };
    let same = frame(&mut std::iter::repeat_n(1, 5_000));
    let (few, many) = (frame(&mut (1..65)), frame(&mut (1..66)));
    let sum = "tcp.srcport + tcp.srcport";
    assert!(passes(&format!("{sum} == 2"), 1, &same));
    assert!(passes(&format!("{sum} == 128"), 1, &few));
    assert!(!passes(&format!("{sum} == 128"), 1, &many));
    // (fields are compared whatever they hold)
    let all = frame(&mut (1..5_000));
    assert!(passes("tcp.srcport == tcp.srcport", 1, &all));

    let doubled = format!("tcp.srcport{}", " + tcp.srcport".repeat(150));
    assert!(!passes(&format!("{doubled} == 1"), 1, &frame(&mut (1..3))));
    // Every value of one calculation with every value of the other, also in sets.
    let product = "tcp.srcport * tcp.srcport";
    assert!(!passes(&format!("{product} === {sum}"), 1, &few));
    let set = format!(
        "tcp.srcport in {{{}0}}",
        format!("{product} * 0, ").repeat(40)
    );
    assert!(!passes(&set, 1, &few));
    let ands = " & tcp.srcport".repeat(7);
    let mask = format!("tcp.srcport{ands} === tcp.srcport{ands}");
    assert!(!passes(&mask, 1, &frame(&mut (1..40))));
}

#[test]
fn largest_and_smallest_values() {
    by_release(
        HTTP,
        &[
            ("max(tcp.srcport, tcp.dstport) == 1000", [YES; 3]),
            ("max(tcp.port) == 1000", [YES; 3]),
            ("min(tcp.port) == 80", [YES; 3]),
            ("max(tcp.port) == 80", [NO; 3]),
            ("min(ip.ttl, tcp.srcport) == 64", [None, YES, YES]),
            ("max(ip.ttl, 5) == 64", [YES; 3]),
            ("max(5, ip.ttl) == 64", [None, YES, YES]),
            ("max(ip.ttl, 100) == 100", [YES; 3]),
            ("max(ip.ttl) == 64", [YES; 3]),
            ("max(ip.src, ip.dst) == 10.0.0.2", [YES; 3]),
            ("min(ip.src, ip.dst) == 10.0.0.1", [YES; 3]),
            ("max(eth.src, eth.dst) == eth.src", [NO; 3]),
            ("max(tcp.port) - min(tcp.port) == 920", [YES; 3]),
            ("max(ip.ttl + 1, 5) == 65", [YES; 3]),
            ("max(ip.ttl, 2 * 50) == 100", [YES; 3]),
            ("max(ip.ttl, 5) + 1 == 65", [None, YES, YES]),
            ("ip.ttl + 1 == max(ip.ttl, 5) + 1", [YES; 3]),
            ("tcp.srcport == max(tcp.port)", [YES; 3]),
            ("ip.ttl == max(5, 64)", [YES; 3]),
            ("ip.ttl in {max(5, 64)}", [YES; 3]),
            ("ip.ttl in {1 .. max(5, 64)}", [YES; 3]),
            ("max(max(ip.ttl, 5), 7) == 64", [YES; 3]),
            ("max(len(ip.src), 3) == 4", [YES; 3]),
            ("max(http.host, a) == \"www\"", [NO; 3]),
            ("max(http.host, \"zz\") == \"zz\"", [None, None, YES]),
            ("max(http.host)[0:1] == \"w\"", [NO; 3]),
            ("max(eth.src)[0:3] == eth.src[0:3]", [YES; 3]),
            ("max(ip.src)[0:1] == 0a", [YES, YES, None]),
            ("max(ip.ttl)", [None, None, YES]),
            ("max(ip.ttl - 64, 0)", [None, None, NO]),
            ("max(http.request.uri) contains \"www\"", [YES; 3]),
            ("http.request.uri contains max(http.host)", [NO; 3]),
            ("max(http.request.uri) matches \"WWW\"", [YES; 3]),
            ("max(udp.srcport, 7) == 7", [YES; 3]),
            ("max(udp.srcport, 7) != 5", [YES; 3]),
            ("max(udp.srcport) != 5", [NO; 3]),
            ("max(ip.ttl / 0) != 5", [NO; 3]),
            ("max(ip.ttl / 0, 5) == 5", [YES; 3]),
        ],
    );
}

#[test]
fn absolute_values() {
    by_release(
        HTTP,
        &[
            ("abs(ip.ttl) == 64", [YES; 3]),
            ("abs(ip.ttl - 100) == 36", [YES; 3]),
            ("abs(tcp.dstport - tcp.srcport) == 920", [YES; 3]),
            ("abs(-ip.ttl) == 64", [YES; 3]),
            ("abs(tcp.flags.syn) == 0", [YES, YES, None]),
            ("ip.ttl == abs(-64)", [YES; 3]),
            ("ip.ttl in {abs(-64)}", [YES; 3]),
            ("abs(ip.ttl - 64)", [None, None, NO]),
            ("abs(ip.ttl - 65)", [None, None, YES]),
            ("abs(udp.srcport) != 5", [NO; 3]),
            ("abs(ip.ttl / 0) != 5", [NO; 3]),
            ("abs(abs(ip.ttl) - 100) == 36", [YES; 3]),
        ],
    );
}

/// The expected answers are those of tshark 4.0.17, 4.2.2 and 4.4.19 (4.6.10 as 4.4.19).
#[test]
fn functions_of_addresses() {
    by_release(
        HTTP,
        &[
            ("ip_rfc1918(ip.src)", [None, None, YES]),
            ("ip_rfc1918(ip.src) == 0", [None, None, NO]),
            ("ip_rfc1918(ip.src) == True", [None, None, YES]),
            ("not ip_multicast(ip.addr)", [None, None, YES]),
            ("ip_linklocal(ip.addr)", [None, None, NO]),
            ("ip_rfc1918(max(ip.src, ip.dst))", [None, None, YES]),
            ("ip_rfc1918(ip.src#2)", [None, None, NO]),
            ("ip_ula(ipv6.src)", [None, None, NO]),
            ("ip_ula(ipv6.src) != 1", [None, None, NO]),
            (
                "ip_special_name(ip.src) == \"Private-Use\"",
                [None, None, YES],
            ),
            ("ip_special_name(ip.src) != \"Loopback\"", [None, None, YES]),
            (
                "lower(ip_special_name(ip.src)) contains \"private\"",
                [None, None, YES],
            ),
            ("len(ip_special_name(ip.src)) == 11", [None, None, YES]),
            ("ip_special_mask(ip.src) == 28", [None, None, YES]),
            ("ip_special_mask(ip.src) & 1", [None, None, NO]),
            ("ip_special_mask(ip.src) + 1 == 29", [None, None, YES]),
            ("28 == ip_special_mask(ip.src)", [None, None, YES]),
            ("ip_rfc1918(ipv6.src)", [None; 3]),
            ("ip_ula(ip.src)", [None; 3]),
            ("ip_multicast(eth.dst)", [None; 3]),
            ("ip_linklocal(ip)", [None; 3]),
            ("ip_rfc1918(10.0.0.1)", [None; 3]),
            ("ip_rfc1918()", [None; 3]),
            ("ip_rfc1918(ip.src, ip.dst)", [None; 3]),
            ("ip_rfc1918(ip.src) + 1 == 2", [None; 3]),
            ("ip_rfc1918(ip.src) in {1}", [None; 3]),
            ("ip_rfc1918", [None; 3]),
        ],
    );
}

/// An echo reply (tshark 4.0.17, 4.2.2 and 4.4.19; 4.6.10 as 4.4.19).
#[test]
fn floating_point_numbers() {
    let reply = |ms| {
        [
            ("dns.time", "0.001000000"),
            ("ip.ttl", "64"),
            ("icmp.@", "8"),
            ("icmp.type", "0"),
            ("icmp.resp_to", "1"),
            ("icmp.resptime", ms),
        ]
    };
    by_release(
        &reply("64"),
        &[
            ("icmp.resptime", [YES; 3]),
            ("icmp.resptime == 64", [YES; 3]),
            ("icmp.resptime == 6.4e1", [YES; 3]),
            ("icmp.resptime == 0x40", [YES; 3]),
            ("icmp.resptime == 0x1p6", [YES; 3]),
            ("icmp.resptime == 064", [YES, YES, NO]),
            ("icmp.resptime == 0100", [NO, NO, YES]),
            ("icmp.resptime == 0b1000000", [None, None, YES]),
            ("icmp.resptime == 6.4e+1", [None, YES, YES]),
            ("icmp.resptime == 6.4e +1", [None; 3]),
            ("icmp.resptime == 1.5.2", [None; 3]),
            ("icmp.resptime == 1e400", [None; 3]),
            ("icmp.resptime != 63.999", [YES; 3]),
            ("icmp.resptime > -1.5", [YES; 3]),
            ("icmp.resptime > 63.5 and icmp.resptime < 64.5", [YES; 3]),
            ("63.5 < icmp.resptime < 64.5", [None, YES, YES]),
            ("icmp.resptime in {0.5..1.5, 64}", [YES; 3]),
            ("icmp.resptime in {64.5..65}", [NO; 3]),
            ("icmp.resptime not in {1..65.5}", [NO; 3]),
            ("icmpv6.resptime not in {1}", [YES, NO, NO]),
            ("all icmp.resptime >= 64", [YES; 3]),
            ("icmp.resptime#1 == 64", [YES; 3]),
            ("count(icmp.resptime) == 1", [YES; 3]),
            ("icmpv6.resptime != 1", [NO; 3]),
            ("icmp.resptime == icmpv6.resptime", [NO; 3]),
            // Calculations.
            ("icmp.resptime / 3 > 21.3", [YES; 3]),
            ("icmp.resptime * 1.5 == 96", [YES; 3]),
            ("icmp.resptime + 0.5 - 64 == 0.5", [YES; 3]),
            ("-icmp.resptime == -64", [YES; 3]),
            ("icmp.resptime == 128 / 2.0", [YES; 3]),
            ("128 / icmp.resptime == 2", [None, None, YES]),
            ("icmp.resptime - 64", [NO; 3]),
            ("icmp.resptime - 63.5", [YES; 3]),
            ("icmp.resptime / 0 > 1e308", [YES; 3]),
            ("icmp.resptime < 1 / 0", [YES, YES, None]),
            ("icmp.resptime < 1e308 * 10", [YES; 3]),
            ("icmp.resptime % 10 == 4", [None; 3]),
            ("icmp.resptime & 1", [None; 3]),
            ("icmp.resptime + ip.ttl == 128", [None; 3]),
            ("icmp.resptime + dns.time > 1", [None; 3]),
            // Functions.
            ("abs(icmp.resptime - 100) == 36", [YES; 3]),
            ("icmp.resptime == abs(-64)", [YES; 3]),
            ("max(icmp.resptime, 64.5) == 64.5", [YES; 3]),
            ("max(icmpv6.resptime, 64) == icmp.resptime", [YES; 3]),
            ("max(icmp.resptime, ip.ttl) == 64", [None; 3]),
            ("string(icmp.resptime) == \"64\"", [YES; 3]),
            ("dec(icmp.resptime) == \"64\"", [None; 3]),
            ("upper(icmp.resptime) == \"64\"", [None; 3]),
            // What does not go with a number.
            ("icmp.resptime == ip.ttl", [None; 3]),
            ("ip.ttl == icmp.resptime", [None; 3]),
            ("icmp.resptime == icmp.resp_to", [None; 3]),
            ("icmp.resptime == \"64\"", [None; 3]),
            ("icmp.resptime == 'a'", [None; 3]),
            ("icmp.resptime == True", [None; 3]),
            ("icmp.resptime == GET", [None; 3]),
            ("icmp.resptime contains \"6\"", [None; 3]),
            ("icmp.resptime matches \"6\"", [None; 3]),
            ("icmp.resptime[0] == 6", [None; 3]),
            ("ip.ttl == 64.0", [None; 3]),
            ("ip.ttl * 1.5 == 96", [None; 3]),
        ],
    );
    // The text of the frame has fifteen digits, the value of the field all of them.
    by_release(
        &reply("33.3"),
        &[
            ("icmp.resptime == 33.3", [YES; 3]),
            ("icmp.resptime * 3 == 99.9", [NO; 3]),
        ],
    );
}

/// Infinity and what is not a number (tshark 4.0.17, 4.2.2, 4.4.19 and 4.6.10).
#[test]
fn special_floating_point_numbers() {
    let cases: &[(&str, [Option<bool>; 4])] = &[
        ("icmp.resptime < inf", [YES, YES, None, YES]),
        ("icmp.resptime > -Infinity", [YES, YES, None, YES]),
        ("inf > icmp.resptime", [None, YES, None, YES]),
        ("icmp.resptime + inf > 1", [YES, YES, None, YES]),
        ("icmp.resptime == nan", [None, YES, None, NO]),
        ("icmp.resptime != nan", [None, NO, None, YES]),
        ("icmp.resptime < nan", [None, NO, None, None]),
        ("icmp.resptime in {nan .. 1}", [None, YES, None, NO]),
        // (0 / 0)
        ("icmp.resptime / 0", [YES; 4]),
        ("icmp.resptime / 0 == 1", [YES, YES, YES, NO]),
        ("icmp.resptime / 0 === 1", [YES; 4]),
        ("icmp.resptime / 0 != 1", [NO, NO, NO, YES]),
        ("icmp.resptime / 0 !== 1", [NO; 4]),
        ("icmp.resptime / 0 <= 1", [YES, YES, YES, NO]),
        ("icmp.resptime / 0 > 1", [NO; 4]),
        ("all icmp.resptime / 0 > 1", [NO, NO, NO, YES]),
        ("icmp.resptime / 0 == icmp.resptime / 0", [YES; 4]),
        ("icmp.resptime / 0 < icmp.resptime / 0", [NO; 4]),
        ("icmp.resptime / 0 == nan", [None, YES, None, YES]),
        ("max(icmp.resptime / 0, 1) == 1", [YES, YES, YES, YES]),
        ("max(1, icmp.resptime / 0) == 1", [None, YES, YES, NO]),
        // A word like any other before 4.6.
        ("http.host == inf", [NO, NO, NO, None]),
        ("http.host == 1e5", [NO, NO, None, None]),
        ("http.host == 0e5", [NO; 4]),
    ];
    let reply = [("icmp.type", "0"), ("icmp.resptime", "0")];
    for (expr, [v40, v42, v44, v46]) in cases {
        for (compat, want) in RELEASES.iter().zip([v40, v42, v44, v46, v46]) {
            assert_eq!(
                answer(*compat, expr, &[], &reply),
                *want,
                "{expr} on {compat:?}"
            );
        }
    }
}

/// `float()` and `double()`, which only tshark 4.6 has (4.6.4 and 4.6.10).
#[test]
fn numbers_made_floating_point() {
    let reply = [
        ("dns.time", "0.000500000"),
        ("ip.ttl", "64"),
        ("ip.src", "10.0.0.1"),
        ("icmp.type", "0"),
        ("icmp.resptime", "33.3"),
    ];
    for (expr, want) in [
        ("float(ip.ttl) == 64", YES),
        ("double(ip.ttl) / 10 == 6.4", YES),
        ("double(dns.time) * 1000 == 0.5", YES),
        ("double(ip.ttl - 100) == -36", YES),
        ("double(-ip.ttl) == -64", YES),
        ("double({ip.ttl + 1}) == 65", YES),
        ("float(len(ip.src)) == 4", YES),
        ("double(float(ip.ttl)) == 64", YES),
        ("double(icmp.resptime) == 33.3", YES),
        ("float(icmp.resptime) == 33.3", NO),
        ("float(icmp.resptime) == 33.299999237060546875", YES),
        ("float(icmp.resptime) * 3 == 99.899997711181640625", YES),
        ("icmp.resptime < double(ip.ttl)", YES),
        ("icmp.resptime in {double(ip.ttl), 33.3}", YES),
        ("max(icmp.resptime, double(ip.ttl)) == 64", YES),
        ("double(max(icmp.resptime, 64)) == 64", YES),
        ("double(ip.ttl)", YES),
        ("double(udp.srcport)", NO),
        ("double(udp.srcport) != 1", NO),
        ("double(ip.ttl / 0) != 1", NO),
        ("double(ip.ttl) == ip.ttl", None),
        ("double(ip.ttl) / ip.ttl == 1", None),
        ("double(1 + ip.ttl) == 65", None),
        ("double(max(ip.ttl, 1)) == 64", None),
        ("double(ip.ttl) % 2 == 0", None),
        ("double(ip.ttl) in {64}", None),
        ("double(ip.ttl) contains \"6\"", None),
        ("string(double(ip.ttl)) == \"64\"", None),
        ("double(ip.src) == 1", None),
        ("double(http.host) == 1", None),
        ("double(ip) == 1", None),
        ("double(5) == 5", None),
        ("double(1 + 2) == 3", None),
        ("double(max(1, 2)) == 2", None),
        ("double() == 1", None),
        ("double(ip.ttl, 1) == 1", None),
        ("DOUBLE(ip.ttl) == 64", None),
    ] {
        for compat in RELEASES {
            let has = matches!(compat, Compat::V46Early | Compat::V46);
            let want = want.filter(|_| has);
            assert_eq!(
                answer(compat, expr, &[], &reply),
                want,
                "{expr} on {compat:?}"
            );
        }
    }
}

/// Times with an exponent (tshark 4.0.17, 4.2.2 and 4.4.19; 4.6.10 as 4.4.19).
#[test]
fn times_as_numbers() {
    by_release(
        &[("dns.time", "0.001000000")],
        &[
            ("dns.time == 1e-3", [None, None, YES]),
            ("dns.time < 1e-3", [None, None, NO]),
            ("1e-4 < dns.time < 1e0", [None, None, YES]),
            ("dns.time in {1e-4 .. 1e-2}", [None, None, YES]),
            ("dns.time + 1e0 > 1", [None, None, YES]),
            ("dns.time < 0x1", [None, None, YES]),
            ("dns.time == 0.001", [YES; 3]),
            ("dns.time == 0.0010000009", [None, None, YES]),
            ("dns.time == 1.", [None; 3]),
            ("dns.time < 1e", [None; 3]),
        ],
    );
}

#[test]
fn values_as_texts() {
    by_release(
        HTTP,
        &[
            ("string(ip.ttl) == \"64\"", [YES; 3]),
            ("string(ip.ttl) matches \"4$\"", [YES; 3]),
            ("string(ip.ttl) contains \"6\"", [YES; 3]),
            ("string(tcp.flags) == \"24\"", [YES; 3]),
            ("string(ip.src) == \"10.0.0.1\"", [YES; 3]),
            ("string(eth.src) contains \":\"", [YES; 3]),
            ("string(ip.src)[0:2] == \"10\"", [YES; 3]),
            ("string(tcp.port) == \"80\"", [YES; 3]),
            ("string(tcp.port) != \"80\"", [NO; 3]),
            ("string({ip.ttl}) == \"64\"", [YES; 3]),
            ("string(udp.srcport) != \"5\"", [NO, YES, YES]),
            ("string(udp.srcport) == \"5\"", [NO; 3]),
            ("string(ip.ttl)", [None, None, YES]),
            ("len(string(ip.ttl)) == 2", [None, None, YES]),
            ("upper(string(ip.ttl)) == \"64\"", [None, None, YES]),
            ("max(string(ip.ttl)) == \"64\"", [YES; 3]),
            ("hex(ip.ttl) == \"0x40\"", [None, None, YES]),
            ("hex(tcp.flags) == \"0x0018\"", [None, None, YES]),
            ("hex(tcp.dstport) == \"0x0050\"", [None, None, YES]),
            ("dec(tcp.flags) == \"24\"", [None, None, YES]),
            ("hex(udp.srcport) != \"1\"", [None, None, YES]),
        ],
    );
}

#[test]
fn refused_functions() {
    by_release(
        HTTP,
        &[
            ("max(5, 6) == ip.ttl", [None, None, NO]),
            ("max(5, 64) == ip.ttl", [None, None, YES]),
            ("abs(64) == ip.ttl", [None, None, YES]),
            ("abs(-64) + 1 == ip.ttl + 1", [None, None, YES]),
            ("max()", [None; 3]),
            ("max(ip.ttl,) == 64", [None; 3]),
            ("abs(ip.ttl, 5) == 64", [None; 3]),
            ("abs() == 5", [None; 3]),
            ("max(5, 6) == 6", [None; 3]),
            ("abs(5)", [None; 3]),
            ("abs(ip.src) == 10.0.0.1", [None; 3]),
            ("abs(http.host) == \"a\"", [None; 3]),
            ("abs(eth.src[0]) == 1", [None; 3]),
            ("max(ip.ttl, ip.src) == 64", [None; 3]),
            ("max(ip.src, eth.src) == 10.0.0.1", [None; 3]),
            ("max(ip.ttl, 300) == 64", [None; 3]),
            ("max(ip.ttl, \"5\") == 64", [None; 3]),
            ("max(ip.ttl) == 300", [None; 3]),
            ("max(ip.ttl)[0] == 1", [None; 3]),
            ("max(ip.ttl) in {64}", [None; 3]),
            ("max(ip.ttl) contains \"6\"", [None; 3]),
            ("len(max(eth.src)) == 6", [None; 3]),
            ("count(max(ip.ttl)) == 1", [None; 3]),
            ("string(http.host) == \"www\"", [None; 3]),
            ("string(tcp.time_relative) == \"0\"", [None; 3]),
            ("string(tcp.flags.syn) == \"1\"", [None; 3]),
            ("string(ip.ttl + 1) == \"65\"", [None; 3]),
            ("string(\"a\") == \"a\"", [None; 3]),
            ("string(ip.ttl, ip.src) == \"64\"", [None; 3]),
            ("hex(ip.src) == \"1\"", [None; 3]),
            ("hex(tcp.flags.syn) == \"1\"", [None; 3]),
            ("MAX(ip.ttl) == 64", [None; 3]),
            ("max(ip.src[0:2]) == 0a:00", [None, None, YES]),
            ("max ip.ttl", [None; 3]),
            ("max(ip.ttl", [None; 3]),
        ],
    );
}

/// What a function picks from numbers below zero, times and networks.
#[test]
fn functions_of_negative_numbers_times_and_networks() {
    for (expr, want) in [
        ("max(ip.ttl, -5) > 0", [YES, YES, NO, YES, YES]),
        ("max(ip.ttl, -5) < 0", [NO, NO, YES, NO, NO]),
        ("min(ip.ttl, -5) < 0", [NO, NO, YES, YES, YES]),
        ("min(ip.ttl, -5) == 64", [YES, YES, NO, NO, NO]),
        ("max(-ip.ttl, -5) == -5", [YES; 5]),
        ("max(-5, ip.ttl) == 64", [None, None, YES, YES, YES]),
        ("ip.ttl == max(-5, ip.ttl)", [YES; 5]),
        ("abs(-ip.ttl) > -1", [YES; 5]),
        ("abs(ip.ttl) > -1", [NO, YES, NO, YES, YES]),
    ] {
        for (compat, want) in RELEASES.iter().zip(want) {
            assert_eq!(
                answer(*compat, expr, &[], HTTP),
                want,
                "{expr} on {compat:?}"
            );
        }
    }
    by_release(
        HTTP,
        &[
            ("max(ip.src, 10.0.0.0/8) == 10.9.9.9", [YES; 3]),
            ("max(ip.src, 10.0.0.0/8, 10.0.0.0) == 10.9.9.9", [NO; 3]),
        ],
    );
    by_release(
        &[
            ("frame.time_epoch", "100.000000000"),
            ("tcp.time_relative", "3.000000000"),
            ("tcp.time_delta", "-0.250000000"),
            ("ipv6.src", "2001:db8::1"),
        ],
        &[
            ("max(tcp.time_relative, 1.5) == 3", [YES; 3]),
            ("min(tcp.time_relative, 1.5) == 1.5", [YES; 3]),
            ("abs(tcp.time_relative - 5) == 2", [YES; 3]),
            // Less than a second below zero keeps its sign up to 4.2.
            ("abs(tcp.time_delta) == 0.25", [NO, NO, YES]),
            ("abs(tcp.time_delta) < 0", [YES, YES, NO]),
            (
                "max(frame.time_epoch, tcp.time_relative) > 4",
                [YES, None, None],
            ),
            (
                "tcp.time_relative < max(frame.time_epoch)",
                [YES, None, None],
            ),
            ("string(ipv6.src) == \"2001:db8::1\"", [YES; 3]),
        ],
    );
}

/// On 4.0 a literal in a function cannot stand at the start of a calculation.
#[test]
fn literals_in_functions() {
    by_release(
        HTTP,
        &[
            ("max(ip.ttl, 5) + 1 > 1", [None, YES, YES]),
            ("max(ip.ttl, 2 + 3) + 1 > 1", [YES; 3]),
            ("max(ip.ttl, abs(5)) + 1 > 1", [None, YES, YES]),
            ("-max(ip.ttl, 7) < 0", [None, YES, YES]),
            ("{max(ip.ttl, 7)} == 64", [YES; 3]),
            ("ip.ttl + max(ip.ttl, 7) > 1", [YES; 3]),
            ("ip.ttl + max(ip.ttl, 7) + 1 > 1", [None, YES, YES]),
            ("abs(max(ip.ttl, 7) + 1) == 65", [YES; 3]),
            ("max({5}, ip.ttl) == 64", [None, YES, YES]),
            ("max(2 * 3, ip.ttl) == 64", [None, None, YES]),
            ("max(max(5, 6), ip.ttl) == 64", [None, None, YES]),
            ("ip.ttl == max({5 + 1}, ip.ttl)", [YES; 3]),
            // What the function is compared with gives a literal its type from 4.2 on.
            ("tcp.srcport == max(ip.ttl, 1000)", [None, YES, YES]),
            ("max(ip.ttl, 1000) == tcp.srcport", [None; 3]),
            ("ip.ttl < max(tcp.srcport, 300)", [YES, None, None]),
            ("tcp.srcport + max(ip.ttl, 300) == 1300", [None, YES, YES]),
            ("tcp.srcport > abs(ip.ttl) * 1000", [None; 3]),
            ("max(eth.src, 04:00)[0:1] == 04:", [None, None, YES]),
            ("len(upper(max(string(ip.ttl)))) == 2", [None; 3]),
            ("max(ip.ttl, 'a') == 97", [None, None, YES]),
            ("ip.ttl == 128 / max(0, 0)", [NO; 3]),
        ],
    );
}

/// Calls in calls are read once each, and there can only be so many.
#[test]
fn nested_functions_are_bounded() {
    for open in ["max(", "max(ip.ttl, abs(", "abs({"] {
        let close = if open.ends_with('{') { "})" } else { ")" };
        let n = open.matches('(').count();
        let nest = |depth: usize| {
            format!(
                "{}ip.ttl{} == 64",
                open.repeat(depth),
                close.repeat(depth * n)
            )
        };
        assert!(passes(&nest(50), 1, &fields(HTTP)), "{open}");
        assert_eq!(kind(&nest(10_000)), ErrorKind::Syntax);
    }
    let sliced = format!("{}eth.src{} == 02:", "max(".repeat(60), ")[0:]".repeat(60));
    assert_eq!(kind(&format!("{sliced}:::")), ErrorKind::Type);
    let many = format!("max(ip.ttl{}) == 64", ", ip.ttl".repeat(10_000));
    assert_eq!(kind(&many), ErrorKind::Syntax);
}

/// A UDP packet with a DNS question for an address, and values that few captures have.
const NAMED: &[(&str, &str)] = &[
    ("eth.type", "0x0800"),
    ("ip.proto", "17"),
    ("ip.ttl", "64"),
    ("dns.qry.type", "28"),
    ("dns.qry.class", "0x0001"),
    ("dns.flags", "0x0100"),
    ("dns.opt.ext_error.info_code", "40"),
    ("arp.opcode", "77"),
    ("vlan.tci", "0x4001"),
    ("vlan.etype", "0x1234"),
    ("tcp.flags", "0x0002"),
];

/// Checks the answers on 4.0, 4.2, 4.4 and from 4.6 on.
fn named(cases: &[(&str, [Option<bool>; 4])]) {
    for (expr, want) in cases {
        for (compat, want) in RELEASES
            .iter()
            .zip([want[0], want[1], want[2], want[3], want[3]])
        {
            assert_eq!(
                answer(*compat, expr, &[], NAMED),
                want,
                "{expr} on {compat:?}"
            );
        }
    }
}

#[test]
fn names_of_values() {
    named(&[
        ("ip.proto == UDP", [YES; 4]),
        ("ip.proto == \"udp\"", [YES; 4]),
        ("ip.proto == Tcp", [NO; 4]),
        ("ip.proto != TCP", [YES; 4]),
        ("ip.proto > TCP", [YES; 4]),
        ("ip.proto in {TCP, UDP}", [YES; 4]),
        ("ip.proto in {ICMP .. TCP, 17}", [YES; 4]),
        ("ip.proto not in {UDP}", [NO; 4]),
        ("\"UDP\" == ip.proto", [None, YES, YES, YES]),
        ("UDP == ip.proto", [None, YES, None, None]),
        // A protocol name is no value, and a text has to be a whole name.
        ("ip.proto == udp", [None; 4]),
        ("ip.proto == pim", [None; 4]),
        ("ip.proto == PIM", [NO; 4]),
        ("ip.proto == \"UD\"", [None; 4]),
        ("ip.proto == \"\"", [None; 4]),
        ("ip.proto == \"17\"", [None; 4]),
        ("ip.ttl == UDP", [None; 4]),
        ("udp.srcport == domain", [None; 4]),
        // The release decides which names there are.
        ("dns.qry.type == AAAA", [None, YES, YES, YES]),
        ("dns.qry.type in {A, AAAA}", [None, YES, YES, YES]),
        ("dns.qry.class == IN", [YES; 4]),
        ("dns.qry.class == in", [None; 4]),
        ("http.host == any", [None; 4]),
        ("http.host == \"any\"", [NO; 4]),
        ("http.host in {eq}", [None; 4]),
        ("http.host contains eq", [None; 4]),
        ("http.host == xor", [NO, None, None, None]),
        ("dns.qry.type == any", [None; 4]),
        // Calculations took names in 4.0 only.
        ("ip.proto + 1 == TCP", [NO, None, None, None]),
        ("ip.proto + 0 == UDP", [YES, None, None, None]),
        ("ip.proto == UDP + 1", [None; 4]),
        ("max(ip.proto, TCP) == 17", [None; 4]),
    ]);
}

/// From 4.4 on, a name of several values is a text that the names of the values are compared with.
#[test]
fn names_of_several_values() {
    named(&[
        ("arp.opcode == reserved", [NO; 4]),
        // (77 has no name: the later releases differ in what that means)
        ("arp.opcode != reserved", [YES, YES, NO, YES]),
        ("arp.opcode < reserved", [NO, NO, None, None]),
        ("arp.opcode in {reserved, request}", [NO; 4]),
        ("arp.opcode in {reserved, 1}", [NO, NO, None, None]),
        (
            "dns.opt.ext_error.info_code == Unassigned",
            [None, None, YES, YES],
        ),
        (
            "dns.opt.ext_error.info_code == unassigned",
            [None, None, NO, NO],
        ),
        ("dns.opt.ext_error.info_code > Unassigned", [None; 4]),
        // A field with several tables: in quotes the first, without the last, then all.
        ("vlan.priority == \"Spare\"", [YES, YES, YES, NO]),
        ("vlan.priority == Spare", [None, None, None, NO]),
        ("vlan.priority == \"Excellent Effort\"", [NO, NO, NO, YES]),
        ("vlan.priority < \"Network Control\"", [YES; 4]),
        ("\"Spare\" == vlan.priority", [None, None, None, NO]),
        (
            "\"Critical Applications\" > vlan.priority",
            [None, YES, YES, None],
        ),
    ]);
}

#[test]
fn searching_in_names() {
    named(&[
        ("ip.proto matches \"^udp$\"", [None, None, YES, YES]),
        ("ip.proto contains \"UD\"", [None, None, None, YES]),
        ("ip.proto contains \"ud\"", [None, None, None, NO]),
        ("arp.opcode matches \"77\"", [None, None, NO, YES]),
        ("vlan.etype matches \"^0x1234$\"", [None, None, NO, YES]),
        ("vlan.priority matches \"drop\"", [None, None, YES, NO]),
        ("ip.ttl matches \"6\"", [None; 4]),
        ("vals(ip.proto) == \"UDP\"", [None, None, YES, YES]),
        ("vals(ip.proto)[0:1] == \"U\"", [None, None, YES, YES]),
        ("lower(vals(ip.proto)) == \"udp\"", [None, None, YES, YES]),
        ("len(vals(arp.opcode)) == 2", [None, None, NO, YES]),
        ("vals(arp.opcode)", [None, None, NO, YES]),
        ("vals(ip.proto)", [None, None, YES, YES]),
        ("vals(ip.ttl) == \"64\"", [None; 4]),
        ("vals(ip.proto) in {\"UDP\"}", [None; 4]),
        ("vals(\"a\") == \"a\"", [None; 4]),
        ("vals(ip.proto, ip.ttl) == \"a\"", [None; 4]),
        ("count(vals(ip.proto)) == 1", [None; 4]),
    ]);
}

#[test]
fn texts_of_flags() {
    named(&[
        ("tcp.flags.syn == Set", [YES; 4]),
        ("tcp.flags.syn == \"set\"", [YES; 4]),
        ("tcp.flags.ack == \"Not set\"", [YES; 4]),
        ("tcp.flags.syn in {\"Not set\"}", [NO; 4]),
        ("dns.flags.response == \"Message is a query\"", [YES; 4]),
        ("tcp.flags.syn == True", [YES; 4]),
        ("tcp.flags.syn == TRUE", [YES; 4]),
        ("tcp.flags.syn == true", [None, YES, YES, YES]),
        ("tcp.flags.syn == \"True\"", [None, YES, YES, None]),
        ("tcp.flags.syn == \"tr\"", [None, YES, YES, None]),
        ("tcp.flags.syn == \"\"", [None, YES, YES, None]),
        ("tcp.flags.syn == \"FALSE\"", [None, NO, NO, None]),
        ("tcp.flags.ack in {\"f\"}", [None, YES, YES, None]),
        ("tcp.flags.syn == \"Se\"", [None; 4]),
        ("http.request == \"True\"", [NO; 4]),
        ("http.request == \"tr\"", [None, NO, NO, None]),
        ("tcp.flags.syn matches \"^set\"", [None, None, NO, YES]),
        ("tcp.flags.syn contains \"Set\"", [None, None, None, YES]),
        ("http.request matches \"true\"", [None; 4]),
        ("vals(tcp.flags.syn) == \"Set\"", [None, None, NO, YES]),
    ]);
}

#[test]
fn one_layer_of_a_protocol() {
    // UDP in IPv4 in IPv4 in IPv6. Only the first IPv4 layer has a `ip.ttl`, for the test.
    let tunnel = &[
        ("eth.@", "14:0200"),
        ("eth.type", "0x86dd"),
        ("ipv6.@", "40:60"),
        ("ip.version", "6"),
        ("ipv6.src", "fe80::1"),
        ("ip.@", "20:4500"),
        ("ip.version", "4"),
        ("ip.src", "10.0.0.1"),
        ("ip.dst", "10.0.0.2"),
        ("ip.ttl", "64"),
        ("ip.@", "20:4510"),
        ("ip.version", "4"),
        ("ip.src", "192.168.0.1"),
        ("ip.dst", "192.168.0.2"),
        ("udp.@", "8:0001"),
        ("udp.srcport", "5000"),
    ];
    by_release(
        tunnel,
        &[
            ("ip.src#1 == 10.0.0.1 and ip.src#2 == 192.168.0.1", [YES; 3]),
            ("ip.src#1 == 192.168.0.1 or ip.src#3", [NO; 3]),
            ("ip.addr #2 == 192.168.0.2", [YES; 3]),
            ("ip.src#0 or ip.src#99", [NO; 3]),
            ("ip.src#[-1] == 192.168.0.1", [YES; 3]),
            ("ip.src#[-2] == 10.0.0.1", [YES; 3]),
            ("ip.src#[-3]", [NO; 3]),
            // Ranges may go beyond the last layer.
            ("count(ip.src#[1-2]) == 2", [YES; 3]),
            ("count(ip.src#[2:9]) == 1", [YES; 3]),
            ("count(ip.src#[:2]) == 1", [YES; 3]),
            ("count(ip.src#[2,1,1]) == 2", [YES; 3]),
            ("count(ip.src#[-2:]) == 2", [YES; 3]),
            ("ip.src#[-2--1]", [NO; 3]),
            ("ip.src#[2:2147483647]", [NO; 3]),
            // The last layer is the last one with the field.
            ("ip.ttl#[-1] == 64 and !ip.ttl#2", [YES; 3]),
            ("ip.ttl#1 == ip.ttl#2", [NO; 3]),
            // IPv6 numbers its own layers.
            ("count(ip.version#1) == 2", [YES; 3]),
            ("ip.version#2 == 4 and !(ip.version#2 == 6)", [YES; 3]),
            ("count(ip.version#[-1]) == 2", [YES; 3]),
            // Everything that a field can do.
            ("ip.src#2[0] == c0", [YES; 3]),
            ("len(ip.src#2) == 4 and !(len(ip.src#3) == 4)", [YES; 3]),
            ("all ip.addr#2 == 192.168.0.0/24", [YES; 3]),
            ("ip.addr#2 not in {10.0.0.0/8}", [YES; 3]),
            ("ip.ttl#1 & 64 and max(ip.ttl#1, 3) == 64", [YES; 3]),
            ("192.168.0.1 == ip.src#2", [None, YES, YES]),
            // The protocol itself.
            ("ip#2 and udp#1 and !ip#3 and !udp#2", [YES; 3]),
            ("ip#2[0:2] == 45:10 and !(ip#1[0:2] == 45:10)", [YES; 3]),
            ("frame#1 and !frame#2", [YES; 3]),
            ("ip.src#", [None; 3]),
            ("ip.src#x", [None; 3]),
            ("ip.src#08", [None; 3]),
            ("ip.src#[]", [None; 3]),
            ("ip.src#[3-2]", [None; 3]),
            ("ip.src#1#2", [None; 3]),
            ("5#1 == ip.ttl", [None; 3]),
        ],
    );
    // The options of two extension headers.
    by_release(
        &[
            ("ipv6.@", "40:60"),
            ("ipv6.hopopts.nxt", "60"),
            ("ipv6.opt.type", "5"),
            ("ipv6.dstopts.nxt", "60"),
            ("ipv6.opt.type", "30"),
            ("ipv6.dstopts.nxt", "17"),
            ("ipv6.opt.type", "1"),
        ],
        &[
            ("count(ipv6.opt.type#1) == 2", [YES; 3]),
            ("ipv6.opt.type#2 == 1 and ipv6.opt.type#[-1] == 1", [YES; 3]),
            ("count(ipv6.opt.type#[-1]) == 1", [YES; 3]),
            ("ipv6.hopopts.nxt#1 == 60 and !ipv6.hopopts.nxt#2", [YES; 3]),
            ("ipv6.dstopts.nxt#2 == 17", [YES; 3]),
        ],
    );
}
