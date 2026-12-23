//! First pass for stateless selected fields. Keep only one bit per physical
//! record and rewind the same file handle, including for compressed input.
use crate::{Reader, args::Options, filter};
use oxishark_filter::Filter;
use std::{fs::File, io::Seek, process::ExitCode};

#[derive(Default)]
pub(super) struct Selection(Vec<u64>);

impl Selection {
    fn push(&mut self, number: u64, keep: bool) -> Result<(), ExitCode> {
        let bit = (number - 1) % 64;
        if bit == 0 {
            if self.0.len() >= 2_097_152 || self.0.try_reserve(1).is_err() {
                eprintln!("oxishark: two-pass selection exceeds memory budget");
                return Err(ExitCode::from(2));
            }
            self.0.push(0);
        }
        if let Some(word) = self.0.last_mut() {
            *word |= u64::from(keep) << bit;
        }
        Ok(())
    }

    pub(super) fn contains(&self, number: u64) -> bool {
        let index = number - 1;
        usize::try_from(index / 64)
            .ok()
            .and_then(|i| self.0.get(i))
            .is_some_and(|word| word & (1 << (index % 64)) != 0)
    }
}

fn validate(o: &Options, read: Option<&Filter>, display: Option<&Filter>) -> Result<(), ExitCode> {
    if !matches!(o.format.as_deref(), Some("fields" | "json" | "ek"))
        || o.destination.is_some()
        || o.hex.is_some()
        || o.capture_dns
        || o.capture_names
        || o.udp_ports.is_some()
        || crate::needs_flows(o)
        || o.fields
            .iter()
            .filter_map(|f| crate::args::field_spec(f, crate::compat()))
            .any(|s| {
                matches!(s.name, "frame" | "ssdp" | "tcp" | "http")
                    || oxishark_core::depends_on_flows(s.name)
            })
        || read.into_iter().chain(display).any(|f| f.needs().flows)
    {
        eprintln!(
            "oxishark: -2 currently requires selected fields in fields, json or ek without flow tracking"
        );
        return Err(ExitCode::from(2));
    }
    Ok(())
}

pub(super) fn scan(
    o: &Options,
    path: &str,
    display: Option<&Filter>,
) -> Result<(Reader, Selection), ExitCode> {
    let read = filter::compile(o.read_filter.as_deref())?;
    validate(o, read.as_ref(), display)?;
    if path == "-" || !std::path::Path::new(path).is_file() {
        eprintln!("oxishark: -2 requires a regular file for random access");
        return Err(ExitCode::from(
            if crate::compat() == oxishark_core::Compat::V40 {
                2
            } else {
                3
            },
        ));
    }
    let failure = |e: std::io::Error| {
        eprintln!("oxishark: {}", crate::read_error(path, &e));
        ExitCode::from(3)
    };
    let mut file = File::open(path).map_err(failure)?;
    let open = |src: File| crate::opened(path, crate::decode_capture(path, true, Box::new(src)));
    let mut reader = open(file.try_clone().map_err(failure)?)?;
    let mut keep = Selection::default();
    let mut fields = oxishark_core::Fields::default();
    let plan = oxishark_core::dissect::FieldPlan::default();
    // The read filter sees reassembled IP datagrams, like the display filter of a single pass.
    let mut flows = crate::new_flows(o, oxishark_core::Limits::default());
    let mut times = crate::time_fields::Times::selected(
        &[],
        crate::compat(),
        read.as_ref().is_some_and(crate::time_fields::needed),
    );
    let mut accepted = 0;
    while accepted < o.count.map_or(u64::MAX, u64::from) {
        let Some((mut fr, info)) = reader.next_record().map_err(failure)? else {
            break;
        };
        let physical = fr.number;
        fr.number = accepted + 1;
        if read.is_some() {
            plan.extract_record(&fr, crate::compat(), &mut fields, false, None, Some(&info));
            if let Some(note) = flows.defrag(&fr, &fields) {
                note.apply(&mut fields);
            }
            info.add_fields(&mut fields);
            info.add_packet_fields(&mut fields);
            if let Some(clock) = &mut times {
                clock.observe(&fr, info.precision.is_some(), true);
                clock.add_fields(&mut fields);
            }
        }
        let pass = filter::passes(&fr, read.as_ref(), &fields, o);
        if let Some(clock) = &mut times {
            if pass {
                clock.accept();
            } else {
                clock.reject_candidate();
            }
        }
        keep.push(physical, pass)?;
        accepted += u64::from(pass);
    }
    drop(reader);
    file.rewind().map_err(failure)?;
    Ok((open(file)?, keep))
}
