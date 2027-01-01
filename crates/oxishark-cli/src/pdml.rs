//! Selected-field PDML. Dates are rendered in UTC, independent of the host locale.
use crate::args::Options;
use crate::output::{Selector, occurrences, selected};
use oxishark_core::{Fields, Frame};
use std::io::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn attribute(out: &mut Vec<u8>, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.extend(b"&amp;"),
            '<' => out.extend(b"&lt;"),
            '>' => out.extend(b"&gt;"),
            '"' => out.extend(b"&quot;"),
            '\t' => out.extend(b"&#9;"),
            '\n' => out.extend(b"&#10;"),
            '\r' => out.extend(b"&#13;"),
            '\0'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => out.extend("�".as_bytes()),
            _ => out.extend(ch.encode_utf8(&mut [0; 4]).as_bytes()),
        }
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
        out.extend(name.as_bytes());
        out.extend(b"=\"");
        match self {
            Self::Text(_, value) => attribute(out, value),
            Self::Decimal(_, value) => {
                let _ = write!(out, "{value}");
            }
            Self::Hex(_, value) => {
                let _ = write!(out, "{value:x}");
            }
            Self::Epoch(_, seconds, nanos) => {
                // tshark keeps the seconds in a signed 32-bit number here (#1428): from 2038 on the
                // value is negative, and the fraction stays positive.
                let wrapped = i32::from_ne_bytes((*seconds as u32).to_ne_bytes());
                let _ = write!(out, "{wrapped}.{nanos:09}");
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

    fn general_information(&mut self, fr: &Frame<'_>) {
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
                        Attr::Text("show", &stamp(fr.ts_sec, fr.ts_nsec)),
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
    fr: &Frame<'_>,
    fields: &Fields,
    o: &Options,
    selectors: &[Selector<'_>],
) {
    out.extend(b"<packet>\n");
    let mut tree = TreeWriter { out, depth: 1 };
    tree.general_information(fr);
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
    .general_information(&frame);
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
            "    <field name=\"timestamp\" pos=\"0\" show=\"Nov 14, 2023 22:13:20.123456789 UTC\" ",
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
            "    <field name=\"\" show=\"a&amp;&lt;&quot;&#10;&#9;&#13;�\"/>\n",
            "  </proto>\n",
            "  <field name=\"dns.qry.name\" value=\"alpha.example\"/>\n",
        )
        .as_bytes()
    );
}

#[test]
fn xml_attribute() {
    let mut buf = Vec::new();
    attribute(&mut buf, "α\t\n\r<&>\"\0");
    assert_eq!(buf, "α&#9;&#10;&#13;&lt;&amp;&gt;&quot;�".as_bytes());
}
