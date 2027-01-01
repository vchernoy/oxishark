//! Check the report profiles without requiring a local tshark installation.
#![allow(clippy::expect_used)]

use std::process::Command;

fn report(version: &str, args: &[&str]) -> String {
    let result = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", version)
        .args(args)
        .output()
        .expect("run oxishark");
    assert!(result.status.success());
    String::from_utf8(result.stdout).expect("report")
}

#[test]
fn reference_columns_and_local_plugins() {
    for (version, count) in [("4.0", 50), ("4.2", 46), ("4.4", 46), ("4.6", 47)] {
        let columns = report(version, &["-G", "column-formats"]);
        assert_eq!(columns.lines().count(), count);
        let width = if version == "4.6" { 3 } else { 2 };
        assert!(
            columns
                .lines()
                .all(|line| line.split('\t').count() == width)
        );
        assert_eq!(columns.contains("%md\t"), version == "4.6");
        assert_eq!(columns.contains("%q\t"), version == "4.0");
        assert_eq!(report(version, &["-G", "plugins"]), "");
    }
}

#[test]
fn field_counts_reflect_the_active_glossary() {
    for version in ["4.0", "4.2", "4.4", "4.6"] {
        let rows = report(version, &["-G", "fields"]);
        let keys: std::collections::HashSet<_> = rows
            .lines()
            .filter_map(|row| row.split('\t').nth(2))
            .collect();
        assert_eq!(keys.len(), rows.lines().count());
        let total = keys.len();
        let protocols = rows.lines().filter(|r| r.starts_with("P\t")).count();
        let counts = report(version, &["-G", "fieldcount"]);
        assert!(counts.starts_with(&format!("There are {total} header fields registered, of which:\n\t0 are deregistered\n\t{protocols} are protocols\n\t0 have the same name as another field\n")));
        if version == "4.6" {
            assert_eq!(counts, report(version, &["-Gfieldcount"]));
        }
    }
}

#[test]
fn reports_follow_the_profile_and_registry() {
    let unread: std::collections::HashSet<_> = include_str!("data/fields_not_read_on_4.0.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(unread.len(), 404);
    for version in ["4.0", "4.2", "4.4", "4.6"] {
        let rows = report(version, &["-G", "fields"]);

        let fields: Vec<_> = rows.lines().filter(|s| s.starts_with("F\t")).collect();
        let names: std::collections::HashSet<_> =
            fields.iter().filter_map(|s| s.split('\t').nth(2)).collect();
        assert_eq!(names.len(), fields.len());
        assert!(fields.iter().all(|r| r.split('\t').count() == 8));
        for &name in oxishark_core::table::COLUMNS {
            let present = match name {
                // (every other field, those of TLS too, has to have a row for 4.0)
                name if version == "4.0" && unread.contains(name) => false,
                "tcp.analysis.ambiguous_ack"
                | "dns.opt.zoneversion.labelcount"
                | "dns.opt.zoneversion.type"
                | "dns.opt.zoneversion.soa"
                | "dns.opt.zoneversion.version"
                | "icmpv6.nd.ra.flag.s"
                | "icmpv6.opt.prefix.flag.p"
                | "tls.stream"
                | "x509af.subjectPublicKey.rsa"
                | "x509af.subjectPublicKey.dsa"
                | "pkix1explicit.oid" => version == "4.6",
                "tcp.analysis.partial_ack" => matches!(version, "4.4" | "4.6"),
                "dns.srv.instance"
                | "dns.svcb.svcparam.dohpath"
                | "dns.a.ch.domain"
                | "dns.a.ch.addr"
                | "dns.a.class.undecoded"
                | "tls.handshake.extensions.session_ticket"
                | "tls.handshake.ja4"
                | "tls.handshake.ja4_r" => version != "4.0",
                "dns.svcb.svcparam.echconfig" => version == "4.0",
                "dns.opt.agent_domain" => matches!(version, "4.4" | "4.6"),
                "tls.handshake.extension" | "tls.handshake.legacy_version" => {
                    matches!(version, "4.4" | "4.6")
                }
                "x509ce.IPAddress.ipv4_mask"
                | "x509ce.IPAddress.ipv6_mask"
                | "x509ce.IPAddress.unknown" => matches!(version, "4.4" | "4.6"),
                name if [
                    "trusted_ca.",
                    "extensions.psk.binder",
                    "extensions_ech_outer",
                ]
                .iter()
                .any(|p| {
                    name.strip_prefix("tls.handshake.").is_some_and(|n| {
                        n.starts_with(p) && !n.ends_with("binders") && !n.ends_with("binders_len")
                    })
                }) =>
                {
                    version == "4.6"
                }
                name if name.starts_with("pkcs1.") => version != "4.6",
                name if name.starts_with("pkixalgs.") => version == "4.6",
                _ => true,
            };
            assert_eq!(names.contains(name), present, "{version} {name}");
        }
        let protocols = report(version, &["-G", "protocols"]);
        let columns = if version == "4.0" { 3 } else { 6 };
        assert!(protocols.lines().all(|r| r.split('\t').count() == columns));
        assert_eq!(
            rows.lines().filter(|r| r.starts_with("P\t")).count(),
            protocols.lines().count()
        );
    }
}

#[test]
fn type_widths_follow_the_report_family() {
    for (version, width) in [
        ("4.0", "8 bytes"),
        ("4.2", "64bits"),
        ("4.4", "64 bits"),
        ("4.6", "64 bits"),
    ] {
        let rows = report(version, &["-G", "ftypes"]);

        assert_eq!(rows.lines().count(), 46);
        assert!(rows.contains(&format!("FT_UINT64\tUnsigned integer ({width})\n")));
    }
}

#[test]
fn heuristic_registrations_follow_protocol_profiles() {
    for version in ["4.0", "4.2", "4.4", "4.6.10"] {
        let rows = report(version, &["-G", "heuristic-decodes"]);
        assert_eq!(
            rows.lines().count(),
            if version == "4.6.10" { 21 } else { 18 }
        );
        assert_eq!(rows.matches("dhcp.vendor_id\tdhcp\tT").count(), 3);
        assert_eq!(rows.matches("dhcp.vendor_info\tdhcp\tT").count(), 8);
        assert!(rows.contains("udp\tdns\tT"));
        assert!(rows.contains("usb.bulk\tppp\tF"));
        assert_eq!(rows.contains("gtp.tpdu\teth"), version == "4.6.10");
        for row in rows.lines() {
            assert_eq!(
                row.split('\t').count(),
                if version == "4.0" { 3 } else { 6 }
            );
        }
    }
}

#[test]
fn dispatch_reports_follow_selector_profiles() {
    for version in ["4.0", "4.2", "4.4", "4.6.10"] {
        let tables = report(version, &["-G", "dissector-tables"]);
        assert_eq!(tables.lines().count(), 8);
        let rows = report(version, &["-G", "decodes"]);
        assert_eq!(
            rows.contains("udp.port\t8472\tvxlan\n"),
            matches!(version, "4.4" | "4.6.10")
        );
        assert_eq!(
            rows.contains("ethertype\t0x0800\tip\n"),
            version == "4.6.10"
        );
        assert!(rows.contains("udp.port\t5355\tllmnr\n"));
        if version != "4.0" {
            let services = report(version, &["-G", "services"]);
            assert!(services.contains("llmnr\t5355\tudp\tLLMNR\n"));
            assert_eq!(
                services.contains("otv\t8472\tudp\t"),
                rows.contains("udp.port\t8472\tvxlan")
            );
            assert!(!services.contains("llmnr\t5355\ttcp\t"));
        }
        for line in rows.lines() {
            let (name, _) = line.split_once('\t').expect("selector");
            assert!(
                tables
                    .lines()
                    .any(|row| row.split('\t').next() == Some(name))
            );
        }
    }
}

#[test]
fn current_preferences_follow_version_and_argument_order() {
    let off = "tcp.analyze_sequence_numbers:FALSE";
    let after = ["-G", "currentprefs", "-o", off];
    let before = ["-o", off, "-G", "currentprefs"];
    let changed = report("4.6", &after);
    assert!(
        changed
            .lines()
            .any(|line| line == "tcp.analyze_sequence_numbers: FALSE")
    );
    assert_eq!(changed, report("4.6", &before));
    let defaults = report("4.6", &["-G", "defaultprefs"]);
    assert!(defaults.starts_with("#ip.defragment: TRUE\n#ipv6.defragment: TRUE\n"));
    assert_eq!(
        report("4.6", &["-G", "currentprefs", "-oipv6.defragment:FALSE"]),
        defaults.replace("#ipv6.defragment: TRUE", "ipv6.defragment: FALSE")
    );
    let mixed = report(
        "4.6",
        &["-G", "currentprefs", "-oip.defragment:FALSE", "-o", off],
    );
    assert_eq!(
        mixed,
        changed.replace("#ip.defragment: TRUE", "ip.defragment: FALSE")
    );
    assert_eq!(report("4.6", &["-G", "defaultprefs", "-o", off]), defaults);
    for version in ["4.0", "4.2", "4.4"] {
        assert_eq!(report(version, &after), defaults);
    }
}

#[test]
fn compact_glossary_is_case_sensitive_and_profile_specific() {
    for version in ["4.4", "4.6"] {
        assert_eq!(
            report(version, &["-G", "fields,frame.number"]),
            "frame.number\tFrame Number\n"
        );
        assert!(report(version, &["-G", "fields,ntp"]).starts_with("ntp\tNetwork Time Protocol\n"));
    }
    assert_eq!(
        report("4.6", &["-Gfields,frame.number"]),
        "frame.number\tFrame Number\n"
    );
    for (version, name) in [
        ("4.0", "fields,ip"),
        ("4.2", "fields,"),
        ("4.6", "fields,IP.SRC"),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .env("OXISHARK_COMPAT", version)
            .args(["-G", name])
            .output()
            .expect("run oxishark");
        assert_eq!(result.status.code(), Some(1));
        assert_eq!(result.stdout, [] as [u8; 0]);
    }
}

#[test]
fn named_dissectors_follow_protocol_names() {
    for version in ["4.2", "4.4", "4.6"] {
        let rows = report(version, &["-G", "dissectors"]);
        let protocols = report(version, &["-G", "protocols"]);
        assert!(rows.contains("udp\tUDP\n"));
        assert_eq!(rows.contains("ipv4\tIPv4\n"), version == "4.6");
        for line in rows.lines() {
            let (_, parent) = line.split_once('\t').expect("two columns");
            assert!(
                protocols
                    .lines()
                    .any(|s| s.split('\t').nth(1) == Some(parent))
            );
        }
    }
}

#[test]
fn report_help_and_completion_follow_profile() {
    for version in ["4.0", "4.2", "4.4", "4.6"] {
        let help = report(version, &["-G", "help"]);
        assert_eq!(help, report(version, &["-G", "?"]));
        let list = report(version, &["--complete-reports"]);
        assert_eq!(
            list.lines().any(|name| name == "dissectors"),
            version != "4.0"
        );
        assert_eq!(
            list.lines().any(|name| name == "services"),
            version != "4.0"
        );
        assert_eq!(
            help.contains("fields,<prefix>"),
            matches!(version, "4.4" | "4.6")
        );
        for name in list.lines() {
            let rows = report(version, &["-G", name]);
            assert_eq!(rows.is_empty(), name == "plugins", "{name}");
            if name != "help" {
                assert!(help.contains(&format!("  -G {name} ")));
            }
            let attached = Command::new(env!("CARGO_BIN_EXE_oxishark"))
                .env("OXISHARK_COMPAT", version)
                .arg(format!("-G{name}"))
                .output()
                .expect("attached report");
            if version == "4.6" {
                assert!(attached.status.success());
                assert_eq!(rows.as_bytes(), attached.stdout);
            } else {
                assert_eq!(attached.status.code(), Some(1));
                assert_eq!(attached.stdout, b"");
                assert_eq!(
                    attached.stderr,
                    b"oxishark: -G only valid as first option\n"
                );
            }
        }
        if version != "4.6" {
            assert_eq!(report(version, &["-G"]), report(version, &["-G", "fields"]));
        }
    }
}

#[test]
fn elastic_mapping_limits_layers_and_uses_the_profile() {
    for version in ["4.0", "4.2", "4.4", "4.6"] {
        let text = report(
            version,
            &[
                "-G",
                "elastic-mapping",
                "--elastic-mapping-filter",
                "udp,ospf,udp, frame",
            ],
        );
        assert_eq!(text.matches("udp_udp_srcport").count(), 1);
        assert!(text.contains(r#""ospf_ospf_area_id": {"type": "ip"}"#));
        assert!(!text.contains("frame_frame_number"));
        assert_eq!(text.contains("index_patterns"), version == "4.6");
        assert_eq!(text.contains("dynamic"), version != "4.6");
    }
}

#[test]
fn values_follow_the_release_inside_a_family() {
    // The 16 GREASE signature algorithms are listed by 4.6.10 and newer only (and a bare `4.6`).
    let row = "V\ttls.handshake.sig_hash_alg\t0x1a1a\tGREASE";
    for (version, listed) in [
        ("4.6.4", false),
        ("4.6.9", false),
        ("4.6.10", true),
        ("4.6", true),
        ("4.4.19", false),
        ("4.2.6", false),
    ] {
        let values = report(version, &["-G", "values"]);
        assert_eq!(values.lines().any(|l| l == row), listed, "{version}");
    }
}

/// #1452: the certificate fields (`x509*`, `pkix*`, `pkcs*`) are listed on 4.0 as on 4.2.
#[test]
fn certificate_fields_are_listed_on_every_release() {
    let count = |version: &str| {
        report(version, &["-G", "fields"])
            .lines()
            .filter(|line| {
                let mut cells = line.split('\t');
                cells.next() == Some("F")
                    && cells.nth(1).is_some_and(|abbrev| {
                        ["x509", "pkix", "pkcs"]
                            .iter()
                            .any(|p| abbrev.starts_with(p))
                    })
            })
            .count()
    };
    assert!(count("4.0") > 100);
    assert_eq!(count("4.0"), count("4.2"));
    assert!(report("4.0", &["-G", "values"]).contains("x509sat.DirectoryString"));
}
