//! Ordered output-layer validation after parsing and before hex validation.

use super::{CliError, Options, bad, field_spec, unsupported};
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
