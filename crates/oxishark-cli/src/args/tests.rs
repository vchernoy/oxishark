use super::*;

fn p(a: &[&str]) -> Result<Command, CliError> {
    parse(
        &a.iter().map(ToString::to_string).collect::<Vec<_>>(),
        Compat::V42,
    )
}

#[test]
fn v6_fragments_needs_only_unfiltered_udp_and_ipv6_tables() {
    let on = |a: &[&str]| run(a).v6_fragments();
    assert!(on(&["-r", "x", "-q", "-z", "conv,udp"]));
    assert!(on(&[
        "-r",
        "x",
        "-q",
        "-z",
        "endpoints,ipv6",
        "-z",
        "conv,udp"
    ]));
    assert!(on(&[
        "-r",
        "x",
        "-q",
        "-z",
        "conv,udp",
        "-o",
        "ipv6.defragment:TRUE"
    ]));
    assert!(!on(&["-r", "x", "-q", "-z", "conv,udp", "-z", "conv,tcp"]));
    assert!(!on(&["-r", "x", "-q", "-z", "conv,udp,ip.src==1.2.3.4"]));
    assert!(!on(&["-r", "x", "-q", "-z", "conv,udp", "-Y", "udp"]));
    assert!(!on(&["-r", "x", "-q", "-z", "io,phs"]));
    assert!(!on(&["-r", "x", "-q"]));
}

fn run(a: &[&str]) -> Options {
    match p(a) {
        Ok(Command::Run(o)) => *o,
        other => panic!("{a:?}: {other:?}"),
    }
}

#[test]
fn statistics_in_order() {
    let o = run(&[
        "-r",
        "x.pcap",
        "-q",
        "-z",
        "conv,tcp",
        "-zendpoints,udp,udp.port==53",
    ]);
    assert_eq!(o.stats.len(), 2);
    assert!(
        matches!(&o.stats[1], StatArg::Table(t) if t.filter.as_deref() == Some("udp.port==53"))
    );
    // io,phs takes everything after the first comma as its filter.
    let o = run(&["-r", "x", "-q", "-z", "io,phs", "-z", "io,phs,a,b"]);
    assert!(matches!(&o.stats[0], StatArg::Phs(None)));
    assert!(matches!(&o.stats[1], StatArg::Phs(Some(f)) if f == "a,b"));
    // Valid in tshark but not implemented here: "not supported yet", never a panic.
    assert_eq!(
        p(&["-r", "x", "-q", "-z", "io,graph"])
            .err()
            .map(|e| e.code),
        Some(2)
    );
}

#[test]
fn dccp_is_a_filter_but_has_no_conversation_label() {
    assert!(p(&["-rx", "-Tfields", "-edccp.port", "-Ydccp"]).is_ok());
    assert!(p(&["-rx", "-Tfields", "-edccp"]).is_err());
}

#[test]
fn protocol_controls_require_a_supported_protocol() {
    for option in ["--disable-protocol", "--enable-protocol"] {
        for arg in [
            "",
            "dns",
            "vxlan,dns",
            "mdns,",
            ",ssdp",
            "ntp,,ssdp",
            "mdns, llmnr",
        ] {
            assert!(p(&["-rx", "-Tfields", "-eeth.src", option, arg]).is_err());
        }
        assert!(p(&["-rx", "-Tfields", "-eeth.src", option]).is_err());
        for protocol in [
            "vxlan",
            "ntp",
            "ssdp",
            "mdns",
            "llmnr",
            "mdns,llmnr",
            "ntp,ssdp,vxlan",
        ] {
            assert!(p(&["-rx", "-Tfields", "-eeth.src", option, protocol]).is_ok());
        }
    }
}

#[test]
fn attached_and_clustered() {
    let o = run(&["-rx.pcap", "-Tfields", "-eframe.number", "-c2", "-nq"]);
    assert_eq!(o.input.as_deref(), Some("x.pcap"));
    assert_eq!(o.count, Some(2));
    assert!(o.quiet);
    assert_eq!(o.fields, ["frame.number"]);
}

#[test]
fn count_messages() {
    assert_eq!(parse_count("+2").unwrap(), 2);
    assert_eq!(parse_count(" 02").unwrap(), 2);
    for bad_c in [
        "0",
        "-1",
        "abc",
        "1e1",
        "0x2",
        "",
        "99999999999999999999",
        "2147483648",
    ] {
        assert_eq!(parse_count(bad_c).unwrap_err().code, 1, "{bad_c}");
    }
    assert_eq!(parse_count("2147483647").unwrap(), 2_147_483_647);
}

#[test]
fn e_options() {
    let o = run(&[
        "-r",
        "x",
        "-T",
        "fields",
        "-e",
        "ip.src",
        "-E",
        "separator=/s",
        "-E",
        "quote=d",
        "-E",
        "header=yes",
        "-E",
        "occurrence=l",
        "-E",
        "aggregator=;x",
    ]);
    assert_eq!((o.separator, o.aggregator), (b' ', b';'));
    assert_eq!(o.quote, Quote::Double);
    assert!(o.header);
    assert_eq!(o.occurrence, Occurrence::Last);
    // tshark 4.2.2: an unknown escape becomes a backslash; only the first byte of the rest counts.
    assert_eq!(
        run(&[
            "-r",
            "x",
            "-T",
            "fields",
            "-e",
            "ip.src",
            "-E",
            "separator=/x"
        ])
        .separator,
        b'\\'
    );
    assert_eq!(
        run(&[
            "-r",
            "x",
            "-T",
            "fields",
            "-e",
            "ip.src",
            "-E",
            "separator=/tz"
        ])
        .separator,
        b'\t'
    );
    for e in [
        "header=Y",
        "header=",
        "quote=x",
        "separator=",
        "bogus=y",
        "noeq",
        "occurrence=F",
    ] {
        assert_eq!(
            p(&["-r", "x", "-T", "fields", "-e", "ip.src", "-E", e])
                .unwrap_err()
                .code,
            1,
            "{e}"
        );
    }
}

#[test]
fn ordered_cross_option_checks() {
    // These combinations violate several constraints. Preserve the first
    // diagnostic (including its exit code), not just rejection.
    let expect = |args: &[&str], code, message: &str| {
        assert_eq!(
            p(args).unwrap_err(),
            CliError {
                code,
                message: message.to_owned(),
            },
            "{args:?}"
        );
    };
    expect(
        &["-rx", "-Tfields", "-enosuch", "-x", "-Fpcap"],
        2,
        "hex output requires text or tabs without -w",
    );
    expect(
        &["-rx", "-2", "-M1", "-Tfields", "-enosuch", "-Fpcap"],
        1,
        "-2 does not support auto session reset.",
    );
    expect(
        &["-rx", "-Rudp", "-Tfields", "-enosuch", "-Fpcap"],
        1,
        "-R without -2 is deprecated. For single-pass filtering use -Y.",
    );
    expect(
        &[
            "-r",
            "x",
            "-q",
            "-z",
            "conv,tcp",
            "-o",
            "ip.defragment:TRUE",
            "-e",
            "nosuch",
        ],
        2,
        "ip.defragment:TRUE with statistics requires UDP statistics with at most header filters",
    );
    expect(
        &["-rx", "-Tfields", "-enosuch", "-Fpcap"],
        1,
        "Some fields aren't valid or aren't supported yet:\n\tnosuch",
    );
    expect(&["-rx", "-Tpdml", "-Fpcap"], 2, "-F requires -w");
    expect(
        &["-rx", "-Tfields", "-eframe.number", "-Fpcap"],
        2,
        "-F requires -w",
    );
    expect(
        &["-rx", "-Tpdml"],
        2,
        "PDML currently requires selected -e fields without statistics",
    );
    let hex = run(&["-r", "x", "-x"]);
    assert!(hex.hex.is_some());
    assert_eq!(hex.format.as_deref(), Some("text"));
}

#[test]
fn cross_checks() {
    assert_eq!(p(&["-r", "x", "-e", "ip.src"]).unwrap_err().code, 1);
    assert_eq!(p(&["-r", "x", "-T", "fields"]).unwrap_err().code, 1);
    assert_eq!(
        p(&["-r", "x", "-T", "fields", "-e", "nosuch"])
            .unwrap_err()
            .code,
        1
    );
    assert_eq!(p(&["-r", "x", "-T", "Fields"]).unwrap_err().code, 1);
    assert_eq!(p(&["-r", "x", "-T", "json"]).unwrap_err().code, 2);
    assert_eq!(p(&["-T", "fields", "-e", "ip.src"]).unwrap_err().code, 2);
    assert_eq!(p(&["-r", "x", "-Z"]).unwrap_err().code, 1);
    assert_eq!(p(&["-r"]).unwrap_err().code, 1);
    assert!(matches!(p(&["-r", "x", "-q"]), Ok(Command::Run(_))));
    assert_eq!(p(&["-h"]), Ok(Command::Help));
    assert!(p(&["-r", "x", "-q", "-o", "ip.defragment:FALSE"]).is_ok());
    assert!(p(&["-r", "x", "-q", "-o", "ipv6.defragment:FALSE"]).is_ok());
    assert!(
        p(&[
            "-r",
            "x",
            "-q",
            "-z",
            "io,phs",
            "-o",
            "ipv6.defragment:FALSE"
        ])
        .is_err()
    );
    // The hierarchy follows the defragmentation (#659): TRUE is exact, FALSE is not.
    for pref in ["ip.defragment:TRUE", "ipv6.defragment:TRUE"] {
        assert!(p(&["-r", "x", "-q", "-z", "io,phs", "-o", pref]).is_ok());
    }
    assert!(
        p(&[
            "-r",
            "x",
            "-q",
            "-z",
            "conv,tcp",
            "-o",
            "ipv6.defragment:TRUE"
        ])
        .is_err()
    );
    assert!(
        p(&[
            "-r",
            "x",
            "-q",
            "-z",
            "io,phs",
            "-z",
            "conv,tcp",
            "-o",
            "ip.defragment:TRUE"
        ])
        .is_err()
    );
    assert_eq!(
        p(&[
            "-r",
            "x",
            "-q",
            "-z",
            "conv,tcp",
            "-o",
            "ip.defragment:TRUE"
        ])
        .unwrap_err()
        .code,
        2
    );
    let Ok(Command::Run(o)) = p(&[
        "-r",
        "x",
        "-q",
        "-o",
        "tcp.analyze_sequence_numbers:FALSE",
        "-o",
        "tcp.relative_sequence_numbers:false",
    ]) else {
        panic!("prefs");
    };
    assert!(!o.decoding.prefs.analyze && !o.decoding.prefs.relative);
    assert!(p(&["-r", "x", "-q", "-o", "tcp.relative_sequence_numbers:TRUE"]).is_ok());
    assert_eq!(p(&["-r", "x", "-q", "-o", "nonsense"]).unwrap_err().code, 1);
    assert_eq!(p(&["--version"]), Ok(Command::Version));
}
