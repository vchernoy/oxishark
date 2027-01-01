//! Selected-field PDML. The date in its first line is in UTC; the packets have the local time.
use crate::args::Options;
use crate::output::{Selector, occurrences, put, put_number, selected};
use oxishark_core::{Fields, Frame};
use std::io::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

/// Writes `text` as tshark does in PDML and PSML. Everything between two characters that need an
/// escape is copied at once: a copy for each character makes the musl build four times slower.
pub(crate) fn attribute(out: &mut Vec<u8>, text: &str) {
    let mut rest = text;
    while let Some(at) = rest.find(is_special) {
        let (plain, tail) = rest.split_at(at);
        put(out, plain.as_bytes());
        let mut tail = tail.chars();
        match tail.next() {
            Some('&') => out.extend(b"&amp;"),
            Some('<') => out.extend(b"&lt;"),
            Some('>') => out.extend(b"&gt;"),
            Some('"') => out.extend(b"&quot;"),
            Some('\'') => out.extend(b"&#x27;"),
            // No XML reader takes these two. tshark writes them as they are.
            Some('\u{fffe}' | '\u{ffff}') => out.extend("\u{fffd}".as_bytes()),
            Some(control) => {
                let _ = write!(out, "\\x{:x}", u32::from(control));
            }
            None => {}
        }
        rest = tail.as_str();
    }
    put(out, rest.as_bytes());
}

/// Whether tshark escapes a character. Tabs and line ends stay as they are.
fn is_special(ch: char) -> bool {
    match ch {
        '\t' | '\n' | '\r' => false,
        '&' | '<' | '>' | '"' | '\'' | '\u{7f}' | '\u{fffe}' | '\u{ffff}' => true,
        _ => ch < ' ',
    }
}

fn stamp(seconds: u64, nanos: u32) -> String {
    let (year, month, day, _) = crate::calendar::parts(seconds, 0);
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let name = months
        .get(usize::try_from(month - 1).unwrap_or_default())
        .copied()
        .unwrap_or_default();
    format!(
        "{name} {day:2}, {year:04} {:02}:{:02}:{:02}.{nanos:09} UTC",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

pub(crate) fn start(out: &mut Vec<u8>, path: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let _ = write!(
        out,
        r#"<?xml version="1.0" encoding="utf-8"?>
<pdml version="0" creator="oxishark/{}" time="{}" capture_file=""#,
        env!("CARGO_PKG_VERSION"),
        stamp(now.as_secs(), now.subsec_nanos())
    );
    attribute(out, path);
    out.extend(b"\">\n");
}

// The current selected-field format is already a small tree: a geninfo
// protocol, its metadata fields, and the selected top-level fields. Keep the
// element grammar independent of the dissection data. Future producers can
// supply nested fields and verified offsets without writing XML themselves.
#[derive(Clone, Copy)]
enum Tag {
    Protocol,
    Field,
}

impl Tag {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Protocol => b"proto",
            Self::Field => b"field",
        }
    }
}

enum Attr<'a> {
    Text(&'static str, &'a str),
    Decimal(&'static str, u64),
    Hex(&'static str, u64),
    Epoch(&'static str, u64, u32),
}

impl Attr<'_> {
    fn write(&self, out: &mut Vec<u8>) {
        let name = match self {
            Self::Text(name, _)
            | Self::Decimal(name, _)
            | Self::Hex(name, _)
            | Self::Epoch(name, _, _) => name,
        };
        out.push(b' ');
        put(out, name.as_bytes());
        out.extend(b"=\"");
        match self {
            Self::Text(_, value) => attribute(out, value),
            Self::Decimal(_, value) => put_number(out, *value, 0, b' '),
            Self::Hex(_, value) => {
                let _ = write!(out, "{value:x}");
            }
            Self::Epoch(_, seconds, nanos) => {
                // tshark keeps the seconds in a signed 32-bit number here (#1428): from 2038 on the
                // value is negative, and the fraction stays positive.
                let wrapped = i32::from_ne_bytes((*seconds as u32).to_ne_bytes());
                if wrapped < 0 {
                    out.push(b'-');
                }
                put_number(out, wrapped.unsigned_abs().into(), 0, b' ');
                out.push(b'.');
                put_number(out, (*nanos).into(), 9, b'0');
            }
        }
        out.push(b'"');
    }
}

// Writes one element at a time to the existing row buffer. Element and
// attribute names are supplied by trusted producers; all text values are
// escaped. A branch's closure scopes its children, so closing tags and
// indentation cannot get out of sync. No intermediate XML tree is allocated.
struct TreeWriter<'a> {
    out: &'a mut Vec<u8>,
    depth: usize,
}

impl TreeWriter<'_> {
    fn indent(&mut self) {
        for _ in 0..self.depth {
            self.out.extend(b"  ");
        }
    }

    fn open(&mut self, tag: Tag, attrs: &[Attr<'_>]) {
        self.indent();
        self.out.push(b'<');
        self.out.extend(tag.bytes());
        for attr in attrs {
            attr.write(self.out);
        }
    }

    fn leaf(&mut self, tag: Tag, attrs: &[Attr<'_>]) {
        self.open(tag, attrs);
        self.out.extend(b"/>\n");
    }

    fn branch(&mut self, tag: Tag, attrs: &[Attr<'_>], children: impl FnOnce(&mut Self)) {
        self.open(tag, attrs);
        self.out.extend(b">\n");
        self.depth += 1;
        children(self);
        self.depth -= 1;
        self.indent();
        self.out.extend(b"</");
        self.out.extend(tag.bytes());
        self.out.extend(b">\n");
    }

    fn general_information(&mut self, fr: &Frame<'_>, time: &str) {
        let size = fr.data.len() as u64;
        self.branch(
            Tag::Protocol,
            &[
                Attr::Text("name", "geninfo"),
                Attr::Decimal("pos", 0),
                Attr::Text("showname", "General information"),
                Attr::Decimal("size", size),
            ],
            |tree| {
                for (key, label, value) in [
                    ("num", "Number", fr.number),
                    ("len", "Frame Length", u64::from(fr.orig_len)),
                    ("caplen", "Captured Length", size),
                ] {
                    tree.leaf(
                        Tag::Field,
                        &[
                            Attr::Text("name", key),
                            Attr::Decimal("pos", 0),
                            Attr::Decimal("show", value),
                            Attr::Text("showname", label),
                            Attr::Hex("value", value),
                            Attr::Decimal("size", size),
                        ],
                    );
                }
                tree.leaf(
                    Tag::Field,
                    &[
                        Attr::Text("name", "timestamp"),
                        Attr::Decimal("pos", 0),
                        Attr::Text("show", time),
                        Attr::Text("showname", "Captured Time"),
                        Attr::Epoch("value", fr.ts_sec, fr.ts_nsec),
                        Attr::Decimal("size", size),
                    ],
                );
            },
        );
    }
}

pub(crate) fn packet(
    out: &mut Vec<u8>,
    (fr, time): (&Frame<'_>, &str),
    fields: &Fields,
    o: &Options,
    selectors: &[Selector<'_>],
) {
    out.extend(b"<packet>\n");
    let mut tree = TreeWriter { out, depth: 1 };
    tree.general_information(fr, time);
    for (name, values) in selected(fr, fields, selectors, o).flatten() {
        for value in occurrences(&values, o.occurrence) {
            tree.leaf(
                Tag::Field,
                &[Attr::Text("name", name), Attr::Text("value", value)],
            );
        }
    }
    tree.out.extend(b"</packet>\n\n\n");
}

#[test]
fn the_geninfo_seconds_wrap_like_a_signed_32_bit_number() {
    for (seconds, text) in [
        (2_147_483_647, "2147483647.000005000"),
        (2_147_483_648, "-2147483648.000005000"),
        (4_294_967_295, "-1.000005000"),
    ] {
        let mut out = Vec::new();
        Attr::Epoch("value", seconds, 5000).write(&mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(" value=\"{text}\"")
        );
    }
}

#[test]
fn general_information_preserves_selected_pdml_bytes() {
    let mut out = Vec::new();
    let frame = Frame {
        number: 26,
        ts_sec: 1_700_000_000,
        ts_nsec: 123_456_789,
        orig_len: 123,
        linktype: 1,
        data: &[0; 9],
    };
    TreeWriter {
        out: &mut out,
        depth: 1,
    }
    .general_information(&frame, "Nov 14, 2023 17:13:20.123456789 EST");
    assert_eq!(
        out,
        concat!(
            "  <proto name=\"geninfo\" pos=\"0\" showname=\"General information\" size=\"9\">\n",
            "    <field name=\"num\" pos=\"0\" show=\"26\" showname=\"Number\" ",
            "value=\"1a\" size=\"9\"/>\n",
            "    <field name=\"len\" pos=\"0\" show=\"123\" showname=\"Frame Length\" ",
            "value=\"7b\" size=\"9\"/>\n",
            "    <field name=\"caplen\" pos=\"0\" show=\"9\" showname=\"Captured Length\" ",
            "value=\"9\" size=\"9\"/>\n",
            "    <field name=\"timestamp\" pos=\"0\" show=\"Nov 14, 2023 17:13:20.123456789 EST\" ",
            "showname=\"Captured Time\" value=\"1700000000.123456789\" size=\"9\"/>\n",
            "  </proto>\n",
        )
        .as_bytes()
    );
}

#[test]
fn nested_elements_preserve_text_and_restore_sibling_depth() {
    let mut out = Vec::new();
    let mut tree = TreeWriter {
        out: &mut out,
        depth: 1,
    };
    // Synthetic writer test, not a DNS dissection or a full-tree output claim.
    tree.branch(
        Tag::Protocol,
        &[
            Attr::Text("name", "dns"),
            Attr::Decimal("pos", 42),
            Attr::Text("showname", "Domain Name System (query)"),
            Attr::Decimal("size", 31),
        ],
        |tree| {
            tree.branch(
                Tag::Field,
                &[
                    Attr::Text("name", "dns.flags"),
                    Attr::Decimal("pos", 44),
                    Attr::Decimal("size", 2),
                    Attr::Text("value", "0100"),
                ],
                |tree| {
                    tree.leaf(
                        Tag::Field,
                        &[
                            Attr::Text("name", "dns.flags.response"),
                            Attr::Text("show", "False"),
                            Attr::Text("hide", "yes"),
                            Attr::Text("value", "0"),
                            Attr::Text("unmaskedvalue", "0100"),
                        ],
                    );
                },
            );
            tree.leaf(
                Tag::Field,
                &[Attr::Text("name", ""), Attr::Text("show", "a&<\"\n\t\r\0")],
            );
        },
    );
    tree.leaf(
        Tag::Field,
        &[
            Attr::Text("name", "dns.qry.name"),
            Attr::Text("value", "alpha.example"),
        ],
    );
    assert_eq!(
        out,
        concat!(
            "  <proto name=\"dns\" pos=\"42\" showname=\"Domain Name System (query)\" ",
            "size=\"31\">\n",
            "    <field name=\"dns.flags\" pos=\"44\" size=\"2\" value=\"0100\">\n",
            "      <field name=\"dns.flags.response\" show=\"False\" hide=\"yes\" ",
            "value=\"0\" unmaskedvalue=\"0100\"/>\n",
            "    </field>\n",
            "    <field name=\"\" show=\"a&amp;&lt;&quot;\n\t\r\\x0\"/>\n",
            "  </proto>\n",
            "  <field name=\"dns.qry.name\" value=\"alpha.example\"/>\n",
        )
        .as_bytes()
    );
}

/// Compared with tshark for every character (#1506): `tools/oracle/xml_text.py`.
#[test]
fn attribute_text_has_the_escapes_of_tshark() {
    for (text, expected) in [
        ("", ""),
        ("plain text, α and \u{1f600}", "plain text, α and \u{1f600}"),
        (
            "<it's \"a\" & b>",
            "&lt;it&#x27;s &quot;a&quot; &amp; b&gt;",
        ),
        ("a\tb\nc\rd", "a\tb\nc\rd"),
        ("\u{1}\u{b}\u{1f}\u{7f}\u{80}", "\\x1\\xb\\x1f\\x7f\u{80}"),
        ("α\u{fffe}β\u{ffff}", "α\u{fffd}β\u{fffd}"),
    ] {
        let mut out = Vec::new();
        attribute(&mut out, text);
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }
}
