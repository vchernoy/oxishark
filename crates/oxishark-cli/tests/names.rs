//! MAC and port name resolution (#52). Expected text is tshark 4.2.2 output on the same input,
//! except where docs/name-resolution.md lists a data difference.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write as _;
use std::process::{Command, Stdio};

fn run(args: &[&str], stdin: &[u8]) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", "4.2")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(stdin);
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn output(args: &[&str], stdin: &[u8]) -> String {
    let (code, out, err) = run(args, stdin);
    assert_eq!(code, Some(0), "{args:?}: {err}");
    out
}

const LINK: &[u8] = include_bytes!("../../../corpus/synthetic/link_fields.pcap");
const ARP: &[u8] = include_bytes!("../../../corpus/synthetic/arp_icmp.pcap");

/// One Ethernet/IPv4 frame per (source MAC, protocol, source port, destination port).
fn capture(frames: &[([u8; 6], u8, u16, u16)]) -> Vec<u8> {
    let mut data = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    data.extend([0; 8]);
    data.extend(65535u32.to_le_bytes());
    data.extend(1u32.to_le_bytes());
    for &(mac, proto, sport, dport) in frames {
        let mut body = Vec::new();
        body.extend(sport.to_be_bytes());
        body.extend(dport.to_be_bytes());
        match proto {
            17 => body.extend([0, 8, 0, 0]),
            6 => body.extend([0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 4, 0, 0, 0, 0, 0]),
            _ => body.extend([0; 8]),
        }
        let mut f = vec![0xff; 6];
        f.extend(mac);
        f.extend([8, 0, 0x45, 0]);
        f.extend(u16::try_from(20 + body.len()).unwrap().to_be_bytes());
        f.extend([0, 0, 0, 0, 64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        f.extend(body);
        let n = u32::try_from(f.len()).unwrap();
        data.extend([0; 8]);
        data.extend(n.to_le_bytes());
        data.extend(n.to_le_bytes());
        data.extend(f);
    }
    data
}

#[test]
fn mac_names_are_on_by_default() {
    let args = [
        "-r",
        "-",
        "-c3",
        "-T",
        "fields",
        "-e",
        "eth",
        "-e",
        "eth.dst_resolved",
    ];
    let named = "Ethernet II, Src: aa:bb:cc:00:00:01 (aa:bb:cc:00:00:01), Dst: aa:bb:cc:00:00:02 (aa:bb:cc:00:00:02)\taa:bb:cc:00:00:02\n\
Ethernet II, Src: aa:bb:cc:00:00:01 (aa:bb:cc:00:00:01), Dst: IPv4mcast_fb (01:00:5e:00:00:fb)\tIPv4mcast_fb\n\
Ethernet II, Src: 02:00:00:00:00:09 (02:00:00:00:00:09), Dst: Broadcast (ff:ff:ff:ff:ff:ff)\tBroadcast\n";
    let numeric = "Ethernet II, Src: aa:bb:cc:00:00:01, Dst: aa:bb:cc:00:00:02\taa:bb:cc:00:00:02\n\
Ethernet II, Src: aa:bb:cc:00:00:01, Dst: 01:00:5e:00:00:fb\t01:00:5e:00:00:fb\n\
Ethernet II, Src: 02:00:00:00:00:09, Dst: ff:ff:ff:ff:ff:ff\tff:ff:ff:ff:ff:ff\n";
    for (flags, want) in [
        (&[][..], named),
        (&["-N", "m"][..], named),
        (&["-n", "-Nm"][..], named),
        (&["-N", "mtd"][..], named),
        (&["-n"][..], numeric),
        (&["-Nt"][..], numeric),
        (&["-Nm", "-n"][..], numeric),
    ] {
        assert_eq!(output(&[flags, &args].concat(), LINK), want, "{flags:?}");
    }
}

#[test]
fn arp_summary_and_ethernet_tables() {
    let first = |flags: &[&str]| output(&[flags, &["-r", "-", "-c1", "-T", "tabs"]].concat(), ARP);
    assert_eq!(
        first(&[]),
        "    1\t  0.000000\taa:bb:cc:00:00:01\t→\tBroadcast   \tARP\t42\tWho has 10.0.0.1? Tell 10.0.0.5\n"
    );
    assert!(first(&["-n"]).contains("\tff:ff:ff:ff:ff:ff\tARP"));
    let tables = output(
        &["-q", "-r", "-", "-z", "conv,eth", "-z", "endpoints,eth"],
        LINK,
    );
    assert!(
        tables.contains("\nBroadcast                      6           260 "),
        "{tables}"
    );
    assert!(
        tables.contains("aa:bb:cc:00:00:01    <-> IPv4mcast_fb   "),
        "{tables}"
    );
    let numeric = output(&["-n", "-q", "-r", "-", "-z", "conv,eth"], LINK);
    assert!(numeric.contains("<-> ff:ff:ff:ff:ff:ff"), "{numeric}");
}

#[test]
fn vendor_labels_from_the_ieee_listing() {
    let macs = [
        [0x00, 0x50, 0x56, 0xab, 0xcd, 0xef],
        [0x01, 0x50, 0x56, 0, 0, 1],
        [0x02, 0x50, 0x56, 0, 0, 1],
        [0x20, 0x85, 0x93, 0xb1, 0x23, 0x45],
        [0x70, 0xb3, 0xd5, 0xf2, 0xf1, 0x23],
        [0x74, 0x1a, 0xe0, 0x91, 0x23, 0x45],
        [0, 0, 0, 0, 0, 0],
    ];
    let frames: Vec<_> = macs.iter().map(|&m| (m, 17, 1000, 2000)).collect();
    let out = output(
        &["-r", "-", "-T", "fields", "-e", "eth.src_resolved"],
        &capture(&frames),
    );
    // tshark's own data names 00:00:00 "00:00:00"; the IEEE registration is Xerox.
    assert_eq!(
        out,
        "VMware_ab:cd:ef\nVMware_00:00:01\n02:50:56:00:00:01\nIOGProducts_b1:23:45\n\
Teleplatform_f2:f1:23\n74:1a:e0:91:23:45\nXerox_00:00:00\n"
    );
}

#[test]
fn transport_names_in_labels_and_tables() {
    let mac = [2, 0, 0, 0, 0, 1];
    let data = capture(&[
        (mac, 17, 1000, 2000),
        (mac, 6, 40000, 80),
        (mac, 132, 2905, 3868),
        (mac, 17, 40000, 65000),
    ]);
    let fields = [
        "-r", "-", "-T", "fields", "-e", "udp", "-e", "tcp", "-e", "sctp",
    ];
    let out = output(&[&["-Nt"][..], &fields].concat(), &data);
    let lines: Vec<_> = out.lines().collect();
    assert_eq!(
        lines[0],
        "User Datagram Protocol, Src Port: cadlock2 (1000), Dst Port: cisco-sccp (2000)\t\t"
    );
    assert!(lines[1].starts_with(
        "\tTransmission Control Protocol, Src Port: safetynetp (40000), Dst Port: http (80),"
    ));
    assert_eq!(
        lines[2],
        "\t\tStream Control Transmission Protocol, Src Port: m3ua (2905), Dst Port: diameter (3868)"
    );
    assert_eq!(
        lines[3],
        "User Datagram Protocol, Src Port: safetynetp (40000), Dst Port: 65000 (65000)\t\t"
    );
    let plain = output(&fields, &data);
    assert!(plain.starts_with("User Datagram Protocol, Src Port: 1000, Dst Port: 2000\t\t\n"));
    assert!(plain.contains("Src Port: 2905 (2905), Dst Port: 3868 (3868)"));
    let tables = output(&["-Nt", "-q", "-r", "-", "-z", "endpoints,udp"], &data);
    assert!(
        tables.contains("cadlock2") && tables.contains("cisco-sccp"),
        "{tables}"
    );
    // The list has names from the second UDP datagram on in tshark, so those lines are marked. Up to 4.2 the
    // ports of TCP keep their numbers.
    let args = ["-Nt", "-r", "-", "-T", "text"];
    let text = output(&args, &data);
    assert!(
        text.contains("UDP 42 [oxishark] cadlock2(1000) → cisco-sccp(2000) Len=0\n"),
        "{text}"
    );
    assert!(text.contains("TCP 54 40000 → 80 [SYN] "), "{text}");
    let plain = output(&args[1..], &data);
    assert!(plain.contains("UDP 42 1000 → 2000 Len=0\n"), "{plain}");
}

#[test]
fn resolution_letters() {
    let args = ["-r", "-", "-c1", "-T", "fields", "-e", "eth.dst_resolved"];
    for flags in [["-N", "N"], ["-N", "v"], ["-N", "g"]] {
        assert_eq!(
            output(&[&flags[..], &args].concat(), LINK),
            "aa:bb:cc:00:00:02\n"
        );
    }
    let (code, _, err) = run(&[&["-N", "mx"][..], &args].concat(), LINK);
    assert_eq!(code, Some(1));
    assert!(
        err.contains("-N specifies unknown resolving option 'x'"),
        "{err}"
    );
}
