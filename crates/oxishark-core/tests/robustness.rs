//! No input may make the parser panic or loop forever. Poor man's fuzzing: deterministic,
//! runs in `cargo test`. Real fuzzing with cargo-fuzz comes later.

use oxishark_core::dissect::ipv6_addr;
use oxishark_core::{Frame, dissect, read_capture};

fn frame(data: Vec<u8>, orig: u32) -> Frame<'static> {
    Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 0,
        orig_len: orig,
        linktype: 1,
        // Test helper: leaking keeps the call sites as they were.
        data: Box::leak(data.into_boxed_slice()),
    }
}

/// Ethernet + IPv4 + TCP SYN with MSS/SACK/TS/WS options.
fn sample_tcp() -> Vec<u8> {
    let mut p = vec![
        0xaa, 0xbb, 0xcc, 0, 0, 2, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0x08, 0x00,
    ];
    p.extend([
        0x45, 0, 0, 60, 0x12, 0x34, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ]);
    p.extend([
        0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0xa0, 0x02, 0xff, 0xff, 0, 0, 0, 0,
    ]);
    p.extend([
        2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
    ]);
    p
}

fn sample_v6() -> Vec<u8> {
    let mut p = vec![
        0xaa, 0xbb, 0xcc, 0, 0, 2, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0x86, 0xdd,
    ];
    p.extend([0x60, 0, 0, 0, 0, 8, 58, 64]);
    let mut a = [0u8; 16];
    a[0] = 0xfe;
    a[1] = 0x80;
    a[15] = 1;
    let mut b = a;
    b[15] = 2;
    p.extend(a);
    p.extend(b);
    p.extend([128, 0, 0, 0, 0, 0, 0, 0]);
    p
}

/// Ethernet + `IPv4` + `ICMP` "port unreachable" quoting an IPv4/UDP datagram.
fn sample_icmp_error() -> Vec<u8> {
    let mut p = vec![
        0xaa, 0xbb, 0xcc, 0, 0, 2, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0x08, 0x00,
    ];
    p.extend([
        0x45, 0, 0, 56, 0x12, 0x34, 0, 0, 64, 1, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1,
    ]);
    p.extend([3, 3, 0, 0, 0, 0, 0, 0]);
    p.extend([
        0x45, 0, 0, 36, 0x43, 0x21, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ]);
    p.extend([0x9c, 0x40, 0, 53, 0, 16, 0, 0]);
    p
}

/// Ethernet + `IPv6` + `ICMPv6` "time exceeded" quoting an IPv6/TCP header.
fn sample_icmpv6_error() -> Vec<u8> {
    let mut p = sample_v6();
    p.truncate(14 + 40);
    p.splice(14 + 4..14 + 6, [0, 8 + 40 + 20]); // payload length
    p.extend([3, 0, 0, 0, 0, 0, 0, 0]);
    p.extend([0x60, 0, 0, 0, 0, 20, 6, 64]);
    p.extend([0u8; 32]);
    p.extend([
        0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x10, 0, 1, 0, 0, 0, 0,
    ]);
    p
}

/// Ethernet + IPv4 + UDP + a DNS answer with a compressed name and an A record.
fn sample_dns() -> Vec<u8> {
    let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    msg.extend([
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
    ]);
    msg.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
    let mut p = vec![
        0xaa, 0xbb, 0xcc, 0, 0, 2, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0x08, 0x00,
    ];
    let total = 20 + 8 + msg.len();
    p.extend([
        0x45,
        0,
        0,
        total as u8,
        0,
        1,
        0,
        0,
        64,
        17,
        0,
        0,
        10,
        0,
        0,
        1,
        10,
        0,
        0,
        2,
    ]);
    p.extend([0, 53, 0xc3, 0x50, 0, (8 + msg.len()) as u8, 0, 0]);
    p.extend(msg);
    p
}

/// Ethernet + IPv4 + TCP (port 80) carrying `payload`.
fn sample_http(payload: &[u8]) -> Vec<u8> {
    let mut p = vec![
        0xaa, 0xbb, 0xcc, 0, 0, 2, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0x08, 0x00,
    ];
    let total = 20 + 20 + payload.len();
    p.extend([
        0x45,
        0,
        0,
        total as u8,
        0,
        1,
        0,
        0,
        64,
        6,
        0,
        0,
        10,
        0,
        0,
        1,
        10,
        0,
        0,
        2,
    ]);
    p.extend([
        0xc3, 0x50, 0, 80, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0x20, 0, 0, 0, 0, 0,
    ]);
    p.extend(payload);
    p
}

fn http_request() -> Vec<u8> {
    sample_http(
        b"POST /a HTTP/1.1\r\nHost: x.test\r\nContent-Length: 3\r\n\r\nabcGET /b HTTP/1.0\r\n\r\n\
          HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nNOTIFY * HTTP/1.1\n\n",
    )
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn every_prefix_of_known_packets_is_safe() {
    for base in [
        sample_tcp(),
        sample_v6(),
        sample_icmp_error(),
        sample_icmpv6_error(),
        sample_dns(),
        http_request(),
    ] {
        for n in 0..=base.len() {
            let _ = dissect(&frame(base[..n].to_vec(), base.len() as u32));
            let _ = dissect(&frame(base[..n].to_vec(), 65535)); // truncated capture
        }
    }
}

#[test]
fn random_mutations_are_safe() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for base in [
        sample_tcp(),
        sample_v6(),
        sample_icmp_error(),
        sample_icmpv6_error(),
        sample_dns(),
        http_request(),
    ] {
        for _ in 0..200_000 {
            let mut d = base.clone();
            for _ in 0..=(rng.next() % 4) {
                let i = (rng.next() as usize) % d.len();
                d[i] = rng.next() as u8;
            }
            if rng.next().is_multiple_of(3) {
                d.truncate((rng.next() as usize) % (d.len() + 1));
            }
            let _ = dissect(&frame(d, rng.next() as u32));
        }
    }
}

#[test]
fn pure_random_bytes_are_safe() {
    let mut rng = Rng(42);
    for _ in 0..100_000 {
        let len = (rng.next() % 200) as usize;
        let d: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let _ = dissect(&frame(d, len as u32));
    }
}

#[test]
fn garbage_capture_files_never_panic() {
    let mut rng = Rng(7);
    // valid-looking headers followed by noise, plus raw noise
    let heads: [&[u8]; 3] = [
        &[
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ],
        &[
            0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 28, 0, 0, 0,
        ],
        &[],
    ];
    for h in heads {
        for _ in 0..20_000 {
            let mut d = h.to_vec();
            let extra = (rng.next() % 300) as usize;
            d.extend((0..extra).map(|_| rng.next() as u8));
            let _ = read_capture(&d);
        }
    }
}

#[test]
fn ipv6_text_form_matches_rfc5952() {
    let mk = |g: [u16; 8]| -> Vec<u8> { g.iter().flat_map(|x| x.to_be_bytes()).collect() };
    assert_eq!(ipv6_addr(&mk([0xfe80, 0, 0, 0, 0, 0, 0, 1])), "fe80::1");
    assert_eq!(ipv6_addr(&mk([0, 0, 0, 0, 0, 0, 0, 1])), "::1");
    assert_eq!(ipv6_addr(&mk([0, 0, 0, 0, 0, 0, 0, 0])), "::");
    assert_eq!(
        ipv6_addr(&mk([0x2001, 0xdb8, 0, 0, 1, 0, 0, 1])),
        "2001:db8::1:0:0:1"
    ); // first longest run
    assert_eq!(
        ipv6_addr(&mk([0x2001, 0xdb8, 0, 1, 1, 1, 1, 1])),
        "2001:db8:0:1:1:1:1:1"
    ); // single zero not compressed
}

#[test]
fn reads_a_minimal_pcap() {
    let mut f = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    let pkt = sample_tcp();
    f.extend(5u32.to_le_bytes());
    f.extend(250_000u32.to_le_bytes());
    f.extend((pkt.len() as u32).to_le_bytes());
    f.extend((pkt.len() as u32).to_le_bytes());
    f.extend(&pkt);
    let cap = read_capture(&f).unwrap();
    assert_eq!(cap.frames.len(), 1);
    assert_eq!(cap.frames[0].ts_nsec, 250_000_000);
    let fields = dissect(&cap.frames[0]);
    assert_eq!(fields.get("tcp.dstport"), Some("443"));
    assert_eq!(fields.get("tcp.options.mss_val"), Some("1460"));
    assert_eq!(fields.get("tcp.options.wscale.shift"), Some("7"));
    assert_eq!(fields.get("tcp.len"), Some("0"));
}

#[test]
fn ipv6_ipv4_compatible_form_matches_inet_ntop() {
    let mk = |g: [u16; 8]| -> Vec<u8> { g.iter().flat_map(|x| x.to_be_bytes()).collect() };
    assert_eq!(
        ipv6_addr(&mk([0, 0, 0, 0, 0, 0, 0x9f70, 0])),
        "::159.112.0.0"
    ); // seen in tshark output
    assert_eq!(
        ipv6_addr(&mk([0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304])),
        "::ffff:1.2.3.4"
    );
    assert_eq!(ipv6_addr(&mk([0, 0, 0, 0, 0, 0, 0, 1])), "::1");
}

#[test]
fn icmp_errors_repeat_the_fields_of_the_quoted_packet() {
    let f = dissect(&frame(sample_icmp_error(), 70));
    assert_eq!(f.get_all("ip.version").collect::<Vec<_>>(), ["4", "4"]);
    assert_eq!(f.get_all("ip.ttl").collect::<Vec<_>>(), ["64", "64"]);
    assert_eq!(f.get_all("udp.dstport").collect::<Vec<_>>(), ["53"]);
    let f = dissect(&frame(sample_icmpv6_error(), 122));
    assert_eq!(f.get_all("ipv6.nxt").collect::<Vec<_>>(), ["58", "6"]);
    assert_eq!(f.get_all("tcp.dstport").collect::<Vec<_>>(), ["443"]);
    assert_eq!(f.get("tcp.seq_raw"), Some("1"));
}

#[test]
fn dns_names_questions_and_addresses() {
    let data = sample_dns();
    let f = dissect(&frame(data.clone(), data.len() as u32));
    assert_eq!(f.get("dns.id"), Some("0x1234"));
    assert_eq!(f.get("dns.flags"), Some("0x8180"));
    assert_eq!(f.get("dns.qry.name"), Some("example.com"));
    assert_eq!(f.get("dns.qry.type"), Some("1"));
    assert_eq!(f.get("dns.a"), Some("93.184.216.34"));
}

#[test]
fn http_messages_in_one_segment() {
    let data = http_request();
    let f = dissect(&frame(data.clone(), data.len() as u32));
    assert_eq!(
        f.get_all("http.request.method").collect::<Vec<_>>(),
        ["POST", "GET", "NOTIFY"]
    );
    assert_eq!(
        f.get_all("http.request.uri").collect::<Vec<_>>(),
        ["/a", "/b", "*"]
    );
    assert_eq!(f.get("http.host"), Some("x.test"));
    assert_eq!(f.get("http.content_length"), Some("3"));
    assert_eq!(f.get("http.response.code"), Some("200"));
}

#[test]
fn http_is_guessed_on_free_ports_but_not_on_claimed_ones() {
    let mut data = http_request();
    data[34 + 2] = 0x23; // destination port 0x2350: not an HTTP port, nobody else owns it either
    data[34 + 3] = 0x50;
    let f = dissect(&frame(data.clone(), data.len() as u32));
    assert_eq!(f.get("http.request.method"), Some("POST"));
    data[34 + 2] = 0;
    data[34 + 3] = 22; // SSH
    let f = dissect(&frame(data.clone(), data.len() as u32));
    assert_eq!(f.get("http.request.method"), None);
    let mut text = http_request();
    text[54] = b'X'; // no longer starts with a method
    text[34 + 3] = 0x50;
    text[34 + 2] = 0x23;
    let f = dissect(&frame(text.clone(), text.len() as u32));
    assert_eq!(f.get("http.request.method"), None);
}

const RAW_LINKTYPES: [u32; 5] = [101, 228, 229, 12, 14];

fn raw_frame(linktype: u32, data: Vec<u8>, orig: u32) -> Frame<'static> {
    Frame {
        linktype,
        ..frame(data, orig)
    }
}

#[test]
fn raw_ip_prefixes_mutations_and_noise_are_safe() {
    let mut rng = Rng(0x5eed_1234_abcd_0001);
    // The same packets without the 14-byte Ethernet header.
    let bases: Vec<Vec<u8>> = [sample_tcp(), sample_v6(), sample_icmp_error(), sample_dns()]
        .into_iter()
        .map(|p| p[14..].to_vec())
        .collect();
    for lt in RAW_LINKTYPES {
        for base in &bases {
            for n in 0..=base.len() {
                let _ = dissect(&raw_frame(lt, base[..n].to_vec(), base.len() as u32));
                let _ = dissect(&raw_frame(lt, base[..n].to_vec(), 65535));
            }
            for _ in 0..20_000 {
                let mut d = base.clone();
                for _ in 0..=(rng.next() % 4) {
                    let i = (rng.next() as usize) % d.len();
                    d[i] = rng.next() as u8;
                }
                d.truncate((rng.next() as usize) % (d.len() + 1));
                let _ = dissect(&raw_frame(lt, d, rng.next() as u32));
            }
        }
        for _ in 0..20_000 {
            let len = (rng.next() % 100) as usize;
            let d: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let _ = dissect(&raw_frame(lt, d, rng.next() as u32));
        }
    }
}

#[test]
fn raw_ip_picks_the_dissector_by_linktype_and_version() {
    let v4 = sample_tcp()[14..].to_vec();
    let v6 = sample_v6()[14..].to_vec();
    let n = |lt: u32, d: &[u8]| dissect(&raw_frame(lt, d.to_vec(), d.len() as u32));
    for lt in [101, 12, 14] {
        assert_eq!(n(lt, &v4).get("ip.src"), Some("10.0.0.1"));
        assert_eq!(n(lt, &v6).get("ipv6.hlim"), Some("64"));
        // Fewer than 8 captured bytes and unknown versions give no IP fields at all.
        assert_eq!(n(lt, &v4[..7]).get("ip.version"), None);
        let mut odd = v4.clone();
        odd[0] = 0x55;
        assert_eq!(n(lt, &odd).get("ip.version"), None);
        assert_eq!(n(lt, &[]).get("frame.cap_len"), Some("0"));
    }
    // 228 and 229 always use their own dissector.
    let mut odd = v4.clone();
    odd[0] = 0x55;
    assert_eq!(n(228, &odd).get("ip.version"), Some("5"));
    assert_eq!(n(228, &v4[..1]).get("ip.hdr_len"), Some("20"));
    assert_eq!(n(228, &v6).get("ipv6.hlim"), Some("64"));
    assert_eq!(n(229, &v4).get("ipv6.version"), Some("4"));
    assert_eq!(n(229, &v4).get("ip.src"), None);
    assert_eq!(n(229, &[]).get("ip.version"), None);
}
