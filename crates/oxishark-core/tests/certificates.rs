//! A note that leaves the fields of certificates for later (`FieldPlan::certificates_later`) shows the
//! same as one that holds them.

#![allow(clippy::unwrap_used)]

use oxishark_core::dissect::FieldPlan;
use oxishark_core::{Compat, Fields, Flows, Limits, Note, Prefs, read_capture};

const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../corpus/synthetic/");

fn flows(plan: FieldPlan) -> Flows {
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    flows.set_plan(plan);
    flows
}

fn apply(note: Option<&Note>, mut f: Fields) -> Vec<(&'static str, String)> {
    if let Some(note) = note {
        note.apply(&mut f);
    }
    f.0
}

/// Compares the two kinds of notes on every frame. Returns the fields of certificates seen, and how
/// many versions of certificates the notes of either kind hold.
fn compare(capture: &[u8], compat: Compat) -> (usize, [usize; 2]) {
    let frames = read_capture(capture).unwrap();
    let mut whole = flows(FieldPlan::default());
    let mut later = flows(FieldPlan::certificates_later());
    let (mut count, mut held) = (0, [0; 2]);
    let some = FieldPlan::new(["x509sat.uTF8String", "tls.handshake.type"].into_iter());
    for fr in &frames.frames {
        let fields = |plan: &FieldPlan| {
            let mut f = Fields::default();
            plan.extract(fr, compat, &mut f, false);
            f
        };
        let all = fields(&FieldPlan::default());
        let notes = [whole.annotate(fr, &all), later.annotate(fr, &all)];
        for (n, note) in held.iter_mut().zip(&notes) {
            *n += format!("{note:?}").matches("x509af.version").count();
        }
        let [a, b] = notes.each_ref().map(Option::as_ref);
        let shown = apply(a, all.clone());
        let other = apply(b, all);
        let differs = other.iter().zip(&shown).find(|(a, b)| a != b);
        let what = (differs, other.len(), shown.len());
        assert!(other == shown, "frame {} {compat:?} {what:?}", fr.number);
        assert_eq!(apply(a, fields(&some)), apply(b, fields(&some)));
        count += shown.iter().filter(|f| f.0.starts_with("x509")).count();
    }
    (count, held)
}

#[test]
fn a_note_without_certificates_shows_the_same() {
    for compat in [Compat::V42, Compat::V44, Compat::V46] {
        let mut total = 0;
        for name in [
            "tls_x509_bad.pcap",
            "tls_ocsp.pcap",
            "tlsf_12_ocsp.pcap",
            "tlsf_12_clientcert.pcap",
            "tlsf_12_fragments.pcap",
        ] {
            let capture = std::fs::read(format!("{CORPUS}{name}")).unwrap();
            total += compare(&capture, compat).0;
        }
        assert!(total > 1000, "{total}");
        let capture = std::fs::read(format!("{CORPUS}tls_x509.pcap")).unwrap();
        let (count, [whole, later]) = compare(&capture, compat);
        assert!(count > 3000, "{count}");
        assert_eq!((whole, later), (97, 0));
    }
}

/// Damaged certificates, whose elements may go on behind their ends.
#[test]
fn the_same_when_certificates_are_damaged() {
    let mut seed = 7u32;
    let mut next = move || {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 8) as usize
    };
    let mut total = 0;
    for name in ["tls_x509.pcap", "tls_x509_bad.pcap", "tls_ocsp.pcap"] {
        let whole = std::fs::read(format!("{CORPUS}{name}")).unwrap();
        // The payloads: behind the global header, the record header and those of the protocols.
        let mut at = 24;
        let mut payloads = Vec::new();
        while let Some(len) = whole.get(at + 8..at + 12) {
            let len = u32::from_le_bytes(len.try_into().unwrap()) as usize;
            payloads.push((at + 16 + 60, at + 16 + len));
            at += 16 + len;
        }
        for _ in 0..12 {
            let mut d = whole.clone();
            for &(from, to) in payloads.iter().filter(|p| p.1 > p.0) {
                for _ in 0..next() % 3 {
                    *d.get_mut(from + next() % (to - from)).unwrap() = next().to_le_bytes()[0];
                }
            }
            for compat in [Compat::V42, Compat::V46] {
                total += compare(&d, compat).0;
            }
        }
    }
    assert!(total > 70_000, "{total}");
}

#[test]
fn handshake_types_match_without_ocsp_or_certificate_fields() {
    fn types<'a>(fields: &'a [(&'static str, String)]) -> Vec<&'a str> {
        fields
            .iter()
            .filter(|(name, _)| *name == "tls.handshake.type")
            .map(|(_, value)| value.as_str())
            .collect()
    }
    let only_type = FieldPlan::new(["tls.handshake.type"].into_iter());
    let all = FieldPlan::default();
    for compat in [Compat::V42, Compat::V44, Compat::V46] {
        for name in [
            "tls_ocsp.pcap",
            "tlsf_12_ocsp.pcap",
            "tls_x509.pcap",
            "tls_x509_bad.pcap",
        ] {
            let capture = std::fs::read(format!("{CORPUS}{name}")).unwrap();
            let frames = read_capture(&capture).unwrap();
            let mut f_only = flows(only_type.clone());
            let mut f_all = flows(all.clone());
            for fr in &frames.frames {
                let mut a = Fields::default();
                let mut b = Fields::default();
                only_type.extract(fr, compat, &mut a, false);
                all.extract(fr, compat, &mut b, false);
                let got = apply(f_only.annotate(fr, &a).as_ref(), a);
                let want = apply(f_all.annotate(fr, &b).as_ref(), b);
                let (got_t, want_t) = (types(&got), types(&want));
                assert_eq!(got_t, want_t, "{name} frame {} {compat:?}", fr.number);
                if name == "tls_ocsp.pcap" && matches!(fr.number, 41 | 65) {
                    assert_eq!(
                        got_t,
                        vec!["2", "22"],
                        "{name} frame {} {compat:?}",
                        fr.number
                    );
                }
            }
        }
    }
}
