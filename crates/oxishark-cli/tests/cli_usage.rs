//! Usage, help, completion, exit codes and bad arguments.
//! Split from the former `cli.rs`; the expected values are fixed by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{run, run_as, sample_pcap};
use std::process::Command;

#[cfg(unix)]
const BASH_PROBE: &str = r#"
            eval "$(oxishark --completions bash)" || exit 1
            COMP_WORDS=(oxishark --compress gz); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == gzip ]] || exit 1
            COMP_WORDS=(oxishark --log-level deb); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == debug ]] || exit 1
            COMP_WORDS=(oxishark -d udp.port == 60000 : 5,n); COMP_CWORD=6
            _oxishark && [[ ${COMPREPLY[*]} == 5,ntp ]] || exit 1
            COMP_WORDS=(oxishark -d udp.port == 53,dn); COMP_CWORD=4
            _oxishark && [[ ${COMPREPLY[*]} == 53,dns ]] || exit 1
            COMP_WORDS=(oxishark -d udp.port==53-123,n); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == udp.port==53-123,ntp ]] || exit 1
            COMP_WORDS=(oxishark --disable-heuristic dn)
            _oxishark && [[ ${COMPREPLY[*]} == dns_udp ]] || exit 1
            COMP_WORDS=(oxishark --disable-protocol md)
            _oxishark && [[ ${COMPREPLY[*]} == mdns ]] || exit 1
            COMP_WORDS=(oxishark --disable-protocol ss)
            _oxishark && [[ ${COMPREPLY[*]} == ssdp ]] || exit 1
            COMP_WORDS=(oxishark -d udp.port==42000,dh)
            _oxishark && [[ ${COMPREPLY[*]} == udp.port==42000,dhcp ]] || exit 1
            for protocol in mdns llmnr ssdp vxlan; do
                COMP_WORDS=(oxishark -d udp.port==42000,"${protocol:0:1}")
                _oxishark && [[ ${COMPREPLY[*]} == udp.port==42000,"$protocol" ]] || exit 1
            done
            COMP_WORDS=(oxishark -d udp.port==65535:2,n)
            _oxishark && [[ ${#COMPREPLY[@]} == 0 ]] || exit 1
            COMP_WORDS=(oxishark -G fields,frame.nu); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == fields,frame.number ]] || exit 1
            COMP_WORDS=(oxishark -Y frame.time_delta_d); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == frame.time_delta_displayed ]] || exit 1
            COMP_WORDS=(oxishark -o ip.defragment : F); COMP_CWORD=4
            _oxishark && [[ ${COMPREPLY[*]} == FALSE ]] || exit 1
            COMP_WORDS=(oxishark -o ip.defragment :); COMP_CWORD=3
            _oxishark && [[ ${COMPREPLY[*]} == "TRUE FALSE" ]] || exit 1
            COMP_WORDS=(oxishark -o ipv6.defragment:F); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == ipv6.defragment:FALSE ]] || exit 1
            COMP_WORDS=(oxishark -o ip.defragment:F); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == ip.defragment:FALSE ]] || exit 1
            COMP_WORDS=(oxishark -u h); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == hms ]] || exit 1
            COMP_WORDS=(oxishark summ); COMP_CWORD=1
            _oxishark && [[ ${COMPREPLY[*]} == summary ]] || exit 1
            COMP_WORDS=(oxishark -z icmpv6); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == icmpv6,srt ]] || exit 1
            COMP_WORDS=(oxishark -z plen); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == plen,tree ]] || exit 1
            COMP_WORDS=(oxishark -z io,p)
            _oxishark && [[ ${COMPREPLY[*]} == io,phs ]] || exit 1
            COMP_WORDS=(oxishark -z follow,udp,)
            _oxishark && [[ ${COMPREPLY[*]} == "follow,udp,raw,0 follow,udp,ascii,0 follow,udp,hex,0 follow,udp,yaml,0" ]] || exit 1
            COMP_WORDS=(oxishark -z follow,tcp,)
            _oxishark && [[ ${COMPREPLY[*]} == "follow,tcp,raw,0 follow,tcp,ascii,0 follow,tcp,hex,0 follow,tcp,yaml,0" ]] || exit 1
            COMP_WORDS=(oxishark -z endpoints,eth)
            _oxishark && [[ ${COMPREPLY[*]} == endpoints,eth ]] || exit 1
            COMP_WORDS=(oxishark -E header =); COMP_CWORD=3
            _oxishark && [[ ${COMPREPLY[*]} == "y n" ]] || exit 1
            COMP_WORDS=(oxishark -E quote = s); COMP_CWORD=4
            _oxishark && [[ ${COMPREPLY[*]} == s ]] || exit 1
            COMP_WORDS=(oxishark -E occurrence=); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == "occurrence=f occurrence=l occurrence=a" ]] || exit 1
            COMP_WORDS=(oxishark -a d); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == duration: ]] || exit 1
            COMP_WORDS=(oxishark -b in)
            _oxishark && [[ ${COMPREPLY[*]} == interval: ]] || exit 1
            # Names of interfaces are never run, and are quoted on the command line.
            oxishark() { printf '%s\n' '1. $(echo run>&2)' '2. `echo run>&2`' '3. eth0' '4. et*' '5. lo (Loopback)'; }
            COMP_WORDS=(oxishark -i ''); COMP_CWORD=2
            [[ -z $(_oxishark 2>&1) ]] || exit 1
            _oxishark && [[ ${#COMPREPLY[@]} == 5 && ${COMPREPLY[4]} == lo ]] || exit 1
            eval "names=(${COMPREPLY[*]})"
            [[ ${names[0]} == '$(echo run>&2)' && ${names[1]} == '`echo run>&2`' ]] || exit 1
            COMP_WORDS=(oxishark -i et)
            _oxishark && [[ ${COMPREPLY[*]} == 'eth0 et\*' ]] || exit 1
            unset -f oxishark
            COMP_WORDS=(oxishark -T fie); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[0]} == fields ]] || exit 1
            COMP_WORDS=(oxishark -G fty)
            _oxishark && [[ ${COMPREPLY[0]} == ftypes ]] || exit 1
            COMP_WORDS=(oxishark -e fram)
            _oxishark && [[ " ${COMPREPLY[*]} " == *" frame "* ]] || exit 1
            COMP_WORDS=(oxishark -e dns.flags.rc)
            _oxishark && [[ ${COMPREPLY[*]} == dns.flags.rcode ]] || exit 1
            COMP_WORDS=(oxishark -e tcp.srcp)
            _oxishark && [[ ${COMPREPLY[0]} == tcp.srcport ]] || exit 1
            COMP_WORDS=(oxishark -Y "ip.src == 1.2.3.4 and tc")
            _oxishark && [[ ${COMPREPLY[0]} == "ip.src == 1.2.3.4 and tcp" ]]
        "#;

#[cfg(unix)]
fn check_shell(shell: &str, flags: &[&str], probe: &str) {
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_oxishark"))
        .parent()
        .unwrap();
    let status = Command::new(shell)
        .env("OXISHARK_COMPAT", "4.6")
        .env(
            "PATH",
            format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
        )
        .args(flags)
        .arg(probe)
        .status();
    match status {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        other => assert!(other.unwrap().success(), "{shell}"),
    }
}

#[test]
fn exit_codes() {
    let cap = sample_pcap();
    assert_eq!(
        run(&["-r", "/nonexistent", "-T", "fields", "-e", "ip.src"], b"").0,
        Some(3)
    );
    assert_eq!(
        run(
            &["-r", "-", "-T", "fields", "-e", "ip.src"],
            b"not a capture"
        )
        .0,
        Some(3)
    );
    // Cut in the middle of the second record: the first frame is still printed, exit code 2.
    let cut = &cap[..cap.len() - 5];
    let (rc, out, _) = run(&["-r", "-", "-T", "fields", "-e", "frame.number"], cut);
    assert_eq!((rc, out.as_str()), (Some(2), "1\n"));
    // ... but -c 1 never reaches the damage.
    assert_eq!(
        run(
            &["-r", "-", "-T", "fields", "-e", "frame.number", "-c", "1"],
            cut
        )
        .0,
        Some(0)
    );
    assert_eq!(
        run(
            &["-T", "fields", "-e", "ip.src", "-c", "0", "-r", "-"],
            &cap
        )
        .0,
        Some(1)
    );
    assert_eq!(run(&["-r", "-", "-T", "json"], &cap).0, Some(2));
    assert_eq!(run(&["--version"], b"").0, Some(0));
}

/// Garbage in every argument position: never a panic (Rust panics exit with 101), never a hang.
#[test]
fn garbage_arguments_do_not_panic() {
    let cap = sample_pcap();
    let atoms = [
        "",
        "-",
        "--",
        "---",
        "-r",
        "-T",
        "-e",
        "-E",
        "-c",
        "-o",
        "-nq",
        "-c0",
        "-c-1",
        "-c99999999999",
        "fields",
        "json",
        "frame.number",
        "ip.src#",
        "é",
        "\u{1f980}",
        "header=",
        "=",
        "==y",
        "separator=/",
        "separator=é",
        "aggregator=\u{1f980}",
        "quote=",
        "occurrence=zz",
        "bom=y",
        "-Efoo",
        "-E\u{0}",
        "\u{7f}",
        "-\u{e9}",
        "-ñq",
        "-T\u{1f980}",
        "-r-",
        "-r\u{1f980}",
        "table",
        "-o",
        "ip.defragment:TRUE",
        "-ofoo",
        "%s%n",
        "../../..",
        "-h",
        "-v",
        "--help",
        "--=",
    ];
    // Deterministic pseudo-random combinations (xorshift), 1 to 6 arguments each.
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..400 {
        let n = 1 + usize::try_from(next() % 6).unwrap();
        let args: Vec<&str> = (0..n)
            .map(|_| atoms[usize::try_from(next()).unwrap() % atoms.len()])
            .collect();
        // Skip candidates with NUL: they cannot be passed to a process at all.
        if args.iter().any(|a| a.contains('\0')) {
            continue;
        }
        let (rc, _, _) = run(&args, &cap);
        assert!(matches!(rc, Some(c) if c != 101), "{args:?} -> {rc:?}");
    }
}

#[test]
fn tshark_46_differs_in_exit_code_escaping_and_field_names() {
    let cap = sample_pcap();
    // A capture cut inside a record: 2 on 4.2, 14 on 4.6; the first frame is printed either way.
    let cut = &cap[..cap.len() - 5];
    let args = ["-r", "-", "-T", "fields", "-e", "frame.number"];
    assert_eq!(run_as("4.2", &args, cut).0, Some(2));
    assert_eq!(
        run_as("4.6", &args, cut),
        (Some(14), "1\n".into(), run_as("4.6", &args, cut).2)
    );
    // 4.6 accepts blanks around a field name, an empty name, and `name#N`; 4.2 rejects them.
    for field in ["ip.ttl ", "ip.ttl#1", ""] {
        let args = ["-r", "-", "-T", "fields", "-e", field];
        assert_eq!(run_as("4.2", &args, &cap).0, Some(1), "4.2 {field:?}");
        assert_eq!(run_as("4.6", &args, &cap).0, Some(0), "4.6 {field:?}");
    }
    let (_, out, _) = run_as(
        "4.6",
        &[
            "-r", "-", "-T", "fields", "-e", "ip.ttl#1", "-e", "ip.ttl#2",
        ],
        &cap,
    );
    assert_eq!(out, "64\t\n64\t\n");
    assert_eq!(
        run_as("4.6", &["-r", "-", "-T", "fields", "-e", "#1"], &cap).0,
        Some(1)
    );
    assert_eq!(
        run_as("4.6", &["-r", "-", "-T", "fields", "-e", "ip.ttl#x"], &cap).0,
        Some(1)
    );
}

#[test]
fn tshark_44_has_the_46_field_names_and_the_42_exit_code() {
    let cap = sample_pcap();
    // Field names: as 4.6 (tshark 4.4.19 accepts blanks, an empty name and `name#N`).
    for field in ["ip.ttl ", "ip.ttl#1", ""] {
        let args = ["-r", "-", "-T", "fields", "-e", field];
        assert_eq!(run_as("4.4.19", &args, &cap).0, Some(0), "4.4 {field:?}");
    }
    let args = ["-r", "-", "-T", "fields", "-e", "ip.ttl#x"];
    assert_eq!(run_as("4.4.19", &args, &cap).0, Some(1));
    let (_, out, _) = run_as(
        "4.4.19",
        &[
            "-r", "-", "-T", "fields", "-e", "ip.ttl#1", "-e", "ip.ttl#2",
        ],
        &cap,
    );
    assert_eq!(out, "64\t\n64\t\n");
    // A capture cut inside a record: exit code 2 as on 4.2 (14 only from 4.6), first frame printed.
    let cut = &cap[..cap.len() - 5];
    let args = ["-r", "-", "-T", "fields", "-e", "frame.number"];
    let (rc, out, _) = run_as("4.4.19", &args, cut);
    assert_eq!((rc, out.as_str()), (Some(2), "1\n"));
}

#[test]
fn shell_completion() {
    let (code, out, err) = run(&["--completions", "unknown"], &[]);
    assert_eq!(code, Some(2));
    assert!(out.is_empty() && err.contains("bash"));
    for shell in ["bash", "fish", "zsh"] {
        let (code, script, err) = run(&["--completions", shell], &[]);
        assert_eq!(code, Some(0), "{err}");
        assert!(script.contains("oxishark --list-fields"));
    }
    let (code, names, _) = run(&["--list-fields"], &[]);
    assert_eq!(code, Some(0));
    let mut web = Vec::new();
    oxishark_filter::registry::completions(|name, _, _| web.push(name));
    assert_eq!(names.lines().collect::<Vec<_>>(), web);
    let (_, cli, _) = run(&["--list-fields", "--cli"], &[]);
    let mut expected = web.clone();
    expected.extend(oxishark_filter::registry::CAPTURE_TIMES);
    expected.extend(oxishark_core::capture::RecordInfo::PACKET_COLUMNS);
    expected.extend(oxishark_filter::registry::COLUMNS);
    assert_eq!(cli.lines().collect::<Vec<_>>(), expected);
    for name in web {
        assert!(oxishark_filter::Filter::parse(name).is_ok(), "{name}");
    }
    let (_, all, _) = run(&["--list-output-fields"], &[]);
    let mut args = vec!["-r", "-", "-Tfields"];
    let mut filter_only = Vec::new();
    for name in cli.lines() {
        let supplied = oxishark_filter::Supplied {
            times: true,
            packet: true,
            columns: true,
            ..Default::default()
        };
        let compat = oxishark_core::Compat::default();
        assert!(
            oxishark_filter::Filter::parse_with(name, compat, supplied).is_ok(),
            "{name}"
        );
        if all.lines().any(|s| s == name) {
            args.extend(["-e", name]);
        } else {
            filter_only.push(name);
        }
    }
    // A DCCP protocol label needs relative sequence numbers. The exception protocols are filter
    // tests only.
    assert_eq!(
        filter_only,
        [
            "dccp",
            "mpls",
            "dhcp",
            "dhcpv6",
            "_ws.malformed",
            "_ws.short",
            "_ws.unreassembled"
        ]
    );
    let (code, _, err) = run(&args, &sample_pcap());
    assert_eq!(code, Some(0), "{err}");
    let (_, output, _) = run(&["--list-output-fields", "tcp."], &[]);
    assert!(output.lines().any(|name| name == "tcp.srcport"));
    assert!(output.lines().any(|name| name == "tcp.port"));
    assert!(output.lines().all(|name| {
        name.starts_with("tcp.")
            && (oxishark_core::table::is_supported_field(name)
                || oxishark_filter::registry::lookup(name)
                    .is_some_and(oxishark_filter::registry::FieldDef::is_header_flag))
    }));
}

/// `tools/oracle/reports.py` compares the types of the glossary with tshark. The fields without a
/// value in it are those that the filters refuse in a comparison (#1108).
#[test]
fn filters_and_glossary_agree_on_the_fields_without_a_value() {
    use oxishark_filter::registry::{FieldDef, fields, lookup};
    let (_, glossary, _) = run(&["-G", "fields"], &[]);
    let types: std::collections::HashMap<&str, &str> = glossary
        .lines()
        .filter_map(|row| {
            let cells: Vec<_> = row.split('\t').collect();
            (cells[0] == "F").then(|| (cells[2], cells[3]))
        })
        .collect();
    let mut refused = 0;
    for def in fields() {
        let Some(&ty) = types.get(def.name) else {
            continue;
        };
        // Bytes from 4.6 on, and no value before.
        let none = ty == "FT_NONE" || def.name == "tls.handshake.verify_data";
        assert_eq!(def.has_no_value(), none, "{} {ty}", def.name);
        refused += usize::from(none);
    }
    assert!(refused > 100, "{refused}");
    assert!(lookup("icmp.no_resp").is_some_and(FieldDef::has_no_value));
}

// Cargo runs these probes in CI as well. Local machines need only their own shells.
#[cfg(unix)]
#[test]
fn load_completion_scripts() {
    for (shell, flags, probe) in [
        ("bash", &["--norc", "-c"][..], BASH_PROBE),
        (
            "zsh",
            &["-fc"][..],
            r#"
            autoload -Uz compinit; compinit -D && source <(oxishark --completions zsh) || exit 1
            # Record what the function hands to the Zsh completion system.
            compadd() { print -rl -- "$@"; }
            words=(oxishark --enable-protocol md); CURRENT=3
            _oxishark | grep -qx mdns || exit 1
            words=(oxishark --enable-protocol ss); CURRENT=3
            _oxishark | grep -qx ssdp || exit 1
            words=(oxishark --compress lz); CURRENT=3
            _oxishark | grep -qx lz4 || exit 1
            words=(oxishark --log-level deb); CURRENT=3
            _oxishark | grep -qx debug || exit 1
            words=(oxishark -a d); CURRENT=3
            _oxishark | grep -qx duration: || exit 1
            words=(oxishark -G he); CURRENT=3
            _oxishark | grep -qx help || exit 1
            words=(oxishark -z conv); CURRENT=3
            _oxishark | grep -qx conv,eth || exit 1
            _oxishark | grep -qx io,phs || exit 1
            _oxishark | grep -qx icmpv6,srt || exit 1
            _oxishark | grep -qx follow,udp,hex,0 || exit 1
            compadd() { print -rl -- "$names[@]"; }
            # Names of interfaces are never run; compadd quotes them for the command line.
            oxishark() { print -r -- '1. $(echo run>&2)'; }
            words=(oxishark -i ''); CURRENT=3; PREFIX=
            _oxishark | grep -qF '$(echo run' || exit 1
            unfunction oxishark
            words=(oxishark -o ip.defragment:F); CURRENT=3; PREFIX=$words[3]
            _oxishark | grep -qx ip.defragment:FALSE || exit 1
            words=(oxishark -e dns.flags.rc); CURRENT=3; PREFIX=$words[3]
            _oxishark | grep -qx dns.flags.rcode || exit 1
            words=(oxishark -e fram); CURRENT=3; PREFIX=$words[3]
            _oxishark | grep -qx frame || exit 1
            words=(oxishark -d udp.port==53:2,n); CURRENT=3; PREFIX=$words[3]
            _oxishark | grep -qx udp.port==53:2,ntp || exit 1
            compset() { :; }
            words=(oxishark -G fields,frame.nu); CURRENT=3; PREFIX=$words[3]
            _oxishark | grep -qx frame.number || exit 1
            compadd() { print -rl -- "$@"; }
            words=(oxishark sum); CURRENT=2
            _oxishark | grep -qx summary
            "#,
        ),
        (
            "fish",
            &["--no-config", "-c"][..],
            r"
            oxishark --completions fish | source
            complete -C 'oxishark summary Cargo.tom' | grep -q '^Cargo.toml'; or exit 1
            complete -C 'oxishark --disable-protocol ss' | grep -qx ssdp; or exit 1
            complete -C 'oxishark --compress no' | grep -qx none; or exit 1
            complete -C 'oxishark --log-level deb' | grep -qx debug; or exit 1
            complete -C 'oxishark -a dur' | grep -qx duration:; or exit 1
            complete -C 'oxishark --disable-protocol md' | grep -qx mdns; or exit 1
            complete -C 'oxishark summ' | grep -q '^summary'; or exit 1
            complete -C 'oxishark -z io,p' | grep -qx io,phs; or exit 1
            complete -C 'oxishark -z follow,udp,y' | grep -qx follow,udp,yaml,0; or exit 1
            complete -C 'oxishark -z icmpv6' | grep -qx 'icmpv6,srt'; or exit 1
            complete -C 'oxishark -z io,stat,' | grep -q '^io,stat,0'; or exit 1
            complete -C 'oxishark -d udp.port==53:2,n' | grep -qx 'udp.port==53:2,ntp'; or exit 1
            complete -C 'oxishark -G hel' | grep -qx help; or exit 1
            complete -C 'oxishark -G fields,frame.nu' | grep -q '^fields,frame.number'; or exit 1
            complete -C 'oxishark -o ip.defragment:F' | grep -qx ip.defragment:FALSE; or exit 1
            complete -C 'oxishark -T jsonr' | grep -q '^jsonraw'; or exit 1
            complete -C 'oxishark -e fram' | grep -qx frame; or exit 1
            complete -C 'oxishark -e dns.flags.rc' | grep -qx dns.flags.rcode; or exit 1
            complete -C 'oxishark -e tcp.srcp' | grep -q '^tcp.srcport'; or exit 1
            # Names of interfaces are never run; fish quotes them for the command line.
            function oxishark; echo '1. $(echo run>&2)'; end
            complete -C 'oxishark -i ' | grep -qF 'echo'
        ",
        ),
    ] {
        check_shell(shell, flags, probe);
    }
}

#[test]
fn help_goes_to_stdout_and_a_bare_call_fails_with_examples() {
    let (code, out, err) = run(&[], &[]);
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(err.contains("  oxishark summary file.pcap\n"), "{err}");
    assert!(err.contains("oxishark -h"), "{err}");
    for args in [&["-h"][..], &["--help"], &["-r", "x", "-h"]] {
        let (code, out, err) = run(args, &[]);
        assert_eq!((code, err.as_str()), (Some(0), ""), "{args:?}");
        assert!(out.contains("\n  -z conv,<type> "), "{out}");
    }
}

#[test]
fn subcommands_have_a_help_of_their_own() {
    for cmd in ["summary", "table", "problems"] {
        for flag in ["-h", "--help"] {
            let (code, out, err) = run(&[cmd, flag], &[]);
            assert_eq!((code, err.as_str()), (Some(0), ""));
            assert!(out.starts_with(&format!("usage: oxishark {cmd} ")), "{out}");
        }
        let (code, out, err) = run(&[cmd], &[]);
        assert_eq!((code, out.as_str()), (Some(2), ""));
        assert!(err.contains(&format!("oxishark {cmd} -h")), "{err}");
        assert_eq!(err.lines().count(), 1, "{err}");
    }
    assert_eq!(run(&["summary", "a", "b"], &[]).0, Some(2));
    assert_eq!(run(&["table", "-", "-x"], &sample_pcap()).0, Some(2));
}

/// The commands that the help shows, run as they stand on a sample.
#[cfg(unix)]
#[test]
fn examples_of_the_help_work() {
    let dir = std::env::temp_dir().join(format!("oxishark-examples-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = include_bytes!("../../../docs/samples/dns_basic.pcap");
    std::fs::write(dir.join("file.pcap"), sample).unwrap();
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_oxishark"));
    let path = std::env::join_paths(
        std::iter::once(bin.parent().unwrap().to_path_buf())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let texts = [
        run(&[], &[]).2,
        run(&["-h"], &[]).1,
        run(&["summary", "-h"], &[]).1,
        run(&["problems", "-h"], &[]).1,
    ];
    let mut commands = 0;
    for line in texts.iter().flat_map(|t| t.lines()) {
        // Not those of a live capture, nor those that need a second program.
        if !line.starts_with("  oxishark ") || line.contains(" -i ") || line.contains(" | ") {
            continue;
        }
        let out = Command::new("sh")
            .args(["-c", line])
            .current_dir(&dir)
            .env("PATH", &path)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && err.is_empty(), "{line}: {err}");
        commands += 1;
    }
    assert!(commands >= 8, "found only {commands} examples");
    assert!(dir.join("web.pcapng").exists() && dir.join("logs/dns.log").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn non_utf8_argument_fails_without_panic() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"a\xff.pcap");
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .arg("-r")
        .arg(bad)
        .arg("-c")
        .arg("1")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("is not valid UTF-8"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}
