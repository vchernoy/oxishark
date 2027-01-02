//! Ordered output and cross-option validation after parsing; the caller owns check order.

use super::{CliError, Options, StatArg, bad, check_live, field_spec, unsupported};
use crate::hex::Time;
use oxishark_core::Compat;

fn check_pdml_layers(layers: &[(char, &str)], compat: Compat) -> Result<(), CliError> {
    if compat == Compat::V40 {
        for _ in layers.iter().skip(1) {
            eprintln!(
                "oxishark: -j or -J was already specified. Overwriting previous protocol filter."
            );
        }
        return Ok(());
    }
    for name in layers
        .iter()
        .flat_map(|(_, list)| list.split_ascii_whitespace())
    {
        if !oxishark_filter::registry::PROTOCOLS.contains(&name)
            && field_spec(name, compat).is_none()
        {
            return Err(bad(format!(
                "Some fields aren't valid or aren't supported yet:\n\t{name}"
            )));
        }
    }
    Ok(())
}

pub(super) fn check_layers(
    opts: &Options,
    layers: &[(char, &str)],
    compat: Compat,
) -> Result<(), CliError> {
    if opts.color
        && !matches!(compat, Compat::V40)
        && matches!(opts.format.as_deref(), Some("jsonraw" | "pdml"))
    {
        return Err(unsupported(
            "--color with jsonraw or PDML requires packet coloring rules",
        ));
    }
    // tshark applies -j/-J only to full trees. An explicit -e list takes precedence.
    if opts.format.as_deref() == Some("jsonraw") {
        if layers != [('j', "frame")] {
            return Err(unsupported("jsonraw currently requires -j frame"));
        }
    } else if opts.format.as_deref() == Some("pdml") && !opts.fields.is_empty() {
        check_pdml_layers(layers, compat)?;
    } else if !layers.is_empty()
        && (opts.fields.is_empty() || !matches!(opts.format.as_deref(), Some("ek" | "json")))
    {
        return Err(unsupported(
            "layer filters require selected JSON, PDML or EK fields",
        ));
    }
    if opts.unique_keys && !matches!(opts.format.as_deref(), Some("json" | "jsonraw")) {
        return Err(bad(
            r#"--no-duplicate-keys can only be used with "-T json" and "-T jsonraw""#,
        ));
    }
    Ok(())
}

pub(super) fn check_hex(opts: &mut Options) -> Result<(), CliError> {
    let selected = !opts.fields.is_empty()
        && matches!(
            opts.format.as_deref(),
            Some("fields" | "ek" | "json" | "pdml")
        );
    // (a filter can read the time of the list, also when none is printed)
    let timed = opts.hex_time || selected || opts.text_summary() || opts.filters_columns();
    if opts.hms.is_some() && !timed {
        return Err(unsupported(
            "-u requires selected fields, text summaries or --hexdump time",
        ));
    }
    // (the tables show the times so too, or have none)
    if opts.time_format.is_some() && !timed && opts.stats.is_empty() {
        return Err(unsupported(
            "-t requires selected fields, text summaries, statistics or --hexdump time",
        ));
    }
    if matches!(
        opts.time_format,
        Some(Time::Delta | Time::DisplayedDelta | Time::Epoch)
    ) && opts.stats.iter().any(|stat| matches!(stat, StatArg::Io(_)))
    {
        return Err(bad(
            "invalid -t operand. io,stat only supports -t <r|a|ad|adoy|u|ud|udoy>",
        ));
    }
    if opts.hex.is_some() {
        if opts.print_packets && (opts.hex_time || opts.color) {
            return Err(unsupported(
                "summary plus hex requires uncolored output without --hexdump time",
            ));
        }
        if matches!(opts.format.as_deref(), Some("pdml" | "psml")) {
            return Err(bad(
                "Raw packet hex data can only be printed as text, PostScript, JSON, JSONRAW or EK JSON",
            ));
        }
        if opts.destination.is_some()
            || !matches!(opts.format.as_deref(), None | Some("tabs" | "text"))
        {
            return Err(unsupported("hex output requires text or tabs without -w"));
        }
        opts.format.get_or_insert_with(|| "text".to_string());
    } else if opts.packet_separator.is_some() {
        return Err(unsupported("-S currently requires -x or --hexdump"));
    }
    Ok(())
}

fn check_destination(o: &Options, fmt: Option<&str>) -> Result<(), CliError> {
    if o.write_names
        && (o.destination.is_none()
            || !matches!(o.capture_format.as_deref(), None | Some("pcapng")))
    {
        return Err(unsupported("-W n requires pcapng output with -w"));
    }
    if o.write_names && o.display_filter.is_some() && !crate::nrb::selects_ip(o) {
        return Err(unsupported(
            "-W n with a filter requires an IPv4 field selection",
        ));
    }
    if o.print_packets && !matches!(fmt, Some("fields" | "pdml" | "psml" | "tabs" | "text")) {
        return Err(unsupported(
            "-P currently requires fields, selected PDML fields, PSML, tabs or text",
        ));
    }
    if o.destination.is_some() {
        if !matches!(
            o.capture_format.as_deref(),
            None | Some("pcapng" | "pcap" | "nsecpcap" | "modpcap" | "rh6_1pcap" | "snoop")
        ) {
            return Err(unsupported(
                "supported capture formats: pcapng, pcap, nsecpcap, modpcap, rh6_1pcap, snoop",
            ));
        }
        if !matches!(fmt, None | Some("fields" | "text" | "tabs" | "psml")) || !o.stats.is_empty() {
            return Err(unsupported(
                "only -T fields, text, tabs or psml without -z can be combined with -w",
            ));
        }
        if fmt.is_some() && o.destination.as_deref() == Some("-") {
            return Err(unsupported(
                "cannot mix capture bytes and packet output on stdout",
            ));
        }
    } else if o.capture_format.is_some() {
        return Err(unsupported("-F requires -w"));
    }
    Ok(())
}

fn check_session(o: &Options) -> Result<(), CliError> {
    if o.reset_count.is_some() {
        if o.two_pass {
            return Err(bad("-2 does not support auto session reset."));
        }
        if !matches!(o.format.as_deref(), Some("fields" | "json" | "ek"))
            || o.destination.is_some()
            || !o.stats.is_empty()
            || o.capture_names
            || o.capture_dns
        {
            return Err(unsupported(
                "-M requires selected fields without statistics, capture writes or captured names",
            ));
        }
    }
    if o.read_filter.is_some() && !o.two_pass {
        return Err(bad(
            "-R without -2 is deprecated. For single-pass filtering use -Y.",
        ));
    }
    Ok(())
}

/// `ip.defragment` and `ipv6.defragment` with statistics: only what the statistics follow.
fn check_defrag_with_stats(o: &Options) -> Result<(), CliError> {
    let v6_phs = o.narrow_stats() && o.decoding.defrag.v6 != Some(false);
    if o.decoding.defrag.v6.is_some()
        && o.follow.is_none()
        && !o.stats.is_empty()
        && !o.v6_fragments()
        && !v6_phs
    {
        return Err(unsupported(
            "ipv6.defragment with statistics is supported for UDP follow, for unfiltered UDP and IPv6 tables and for io,phs and hosts alone",
        ));
    }
    if o.decoding.defrag.v4 == Some(true)
        && !o.stats.is_empty()
        && o.follow.is_none()
        && !o.udp_fragments()
        && !o.narrow_stats()
    {
        return Err(unsupported(
            "ip.defragment:TRUE with statistics requires UDP statistics with at most header filters",
        ));
    }
    Ok(())
}

/// Cross-option validation, in the order tshark reports it.
pub(super) fn check(o: &Options, compat: Compat) -> Result<(), CliError> {
    check_session(o)?;
    o.ox_log.check(o).map_err(bad)?;
    if o.follow.is_some()
        && (!o.quiet
            || !o.stats.is_empty()
            || o.format.is_some()
            || o.destination.is_some()
            || o.display_filter.is_some())
    {
        return Err(unsupported("follow requires standalone -q output"));
    }
    check_defrag_with_stats(o)?;
    let fmt = o.format.as_deref();
    if o.index_offset.is_some() && !matches!(fmt, Some("json" | "ek" | "jsonraw")) {
        return Err(bad("--index-offset requires -T json, -T jsonraw or -T ek"));
    }
    let wants_fields = matches!(fmt, Some("fields" | "ek" | "json" | "pdml"));
    if !o.fields.is_empty() && !wants_fields {
        return Err(bad(
            "Output fields were specified with \"-e\", but \"-Tek, -Tfields, -Tjson or -Tpdml\" was not specified.",
        ));
    }
    if fmt == Some("fields") && o.fields.is_empty() {
        return Err(bad(
            "\"-Tfields\" was specified, but no fields were specified with \"-e\".",
        ));
    }
    let invalid: Vec<&str> = o
        .fields
        .iter()
        .map(String::as_str)
        .filter(|f| field_spec(f, compat).is_none())
        .collect();
    if !invalid.is_empty() && wants_fields {
        return Err(bad(format!(
            "Some fields aren't valid or aren't supported yet:\n\t{}",
            invalid.join("\n\t")
        )));
    }
    if !o.comments.is_empty() {
        if o.destination.is_none() {
            return Err(bad(
                "Capture comments were specified, but you aren't writing a capture file.",
            ));
        }
        if !matches!(o.capture_format.as_deref(), None | Some("pcapng")) {
            return Err(bad("--capture-comment requires pcapng output"));
        }
    }
    if o.decoding.udp_ports.is_some()
        && !matches!(fmt, Some("fields" | "json" | "ek" | "jsonraw" | "pdml"))
    {
        return Err(unsupported(
            "UDP dissector controls currently require -T fields, json, jsonraw, ek or pdml",
        ));
    }
    check_destination(o, fmt)?;
    match fmt {
        Some("psml") if !o.color && o.stats.is_empty() => {}
        Some("text" | "tabs") if o.hex.is_some() || !o.color => {}
        Some("fields" | "jsonraw") => {}
        Some("pdml") if !o.fields.is_empty() && o.stats.is_empty() => {}
        Some("pdml") => {
            return Err(unsupported(
                "PDML currently requires selected -e fields without statistics",
            ));
        }
        Some("json" | "ek") if !o.fields.is_empty() => {}
        Some("json" | "ek") => return Err(unsupported("JSON and EK currently require -e fields")),
        None if o.quiet || o.destination.is_some() => {}
        Some("text" | "tabs" | "psml") if o.color => {
            return Err(unsupported(
                "the list of packets has no colors yet: --color needs -x or -T fields, json or ek",
            ));
        }
        Some(other) => {
            return Err(unsupported(format!(
                "output format -T {other} is not supported yet"
            )));
        }
        None => return Err(unsupported("this combination of options has no output yet")),
    }
    if let Some(live) = &o.live {
        return check_live(o, live, compat);
    }
    if o.input.is_none() {
        return Err(unsupported(
            "no input: read a capture with -r <file> (-r - for stdin), or capture with -i <interface> (-D lists them)",
        ));
    }
    Ok(())
}
