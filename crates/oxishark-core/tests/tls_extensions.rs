//! Damaged and rare TLS extensions, the drafts of TLS 1.3 and the version in a JA4. The expectations
//! are what tshark 4.2.2, 4.4.19, 4.6.4 and 4.6.10 show for the same messages; see "TLS extensions
//! that do not fit" in `docs/tshark-behaviour.md`.

#![allow(clippy::expect_used, clippy::indexing_slicing)]

use oxishark_core::{Compat, Fields, Flows, Frame, Limits, Prefs};

const RELEASES: [Compat; 4] = [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46];

fn with_length(body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("a small body");
    [&len.to_be_bytes()[..], body].concat()
}

fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &with_length(body)].concat()
}

/// A hello: `between` is what stands between its random and its extensions.
fn hello(kind: u8, version: u16, between: &[u8], extensions: &[u8]) -> Vec<u8> {
    let body = [
        &version.to_be_bytes()[..],
        &[5; 32],
        between,
        &with_length(extensions),
    ]
    .concat();
    let len = u8::try_from(body.len()).expect("a small message");
    let message = [&[kind, 0, 0, len], &body[..]].concat();
    [&[22, 3, 3], &with_length(&message)[..]].concat()
}

fn client(extensions: &[u8]) -> Vec<u8> {
    hello(1, 0x0303, &[0, 0, 2, 0x13, 1, 1, 0], extensions)
}

/// The fields of one segment to or from port 443.
fn dissect(compat: Compat, server: bool, payload: &[u8]) -> Fields {
    let size = u16::try_from(40 + payload.len()).expect("a small segment");
    let mut d = vec![0x45, 0];
    d.extend(size.to_be_bytes());
    d.extend([0, 1, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    let ports: [u8; 4] = if server {
        [1, 0xbb, 0x9c, 0x41]
    } else {
        [0x9c, 0x41, 1, 0xbb]
    };
    d.extend(ports);
    d.extend([0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    d.extend(payload);
    let frame = Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 0,
        orig_len: u32::from(size),
        linktype: 101,
        data: &d,
    };
    Flows::new(Prefs::default(), Limits::default()).dissect(&frame, compat)
}

fn values(f: &Fields, name: &str) -> String {
    f.get_all(name).collect::<Vec<_>>().join(",")
}

#[test]
fn a_draft_of_tls_1_3_has_the_server_hello_of_its_time() {
    let share = extension(51, &[0, 0x1d, 0, 1, 7]);
    // No session id and no compression method up to draft 21.
    for (version, between, compression) in [
        (0x7f12, &[0x13, 1][..], ""),
        (0x7f15, &[0x13, 1], ""),
        (0x7f16, &[0, 0x13, 1, 0], "0"),
        (0xfb17, &[0, 0x13, 1, 0], "0"),
        (0xfb1a, &[0, 0x13, 1, 0], "0"),
    ] {
        for compat in RELEASES {
            let f = dissect(compat, true, &hello(2, version, between, &share));
            let why = format!("{version:#x} {compat:?}");
            assert_eq!(values(&f, "tls.handshake.ciphersuite"), "0x1301", "{why}");
            assert_eq!(
                values(&f, "tls.handshake.comp_method"),
                compression,
                "{why}"
            );
            let group = "tls.handshake.extensions_key_share_group";
            assert_eq!(values(&f, group), "29", "{why}");
            assert!(!f.fieldless_protocol("_ws.malformed"), "{why}");
        }
    }
}

#[test]
fn a_damaged_list_ends_with_its_own_length() {
    // The extension behind the damaged one is read in each case.
    let next = extension(23, &[]);
    for (kind, body, name, want, malformed) in [
        // A name of five bytes in a list of three.
        (
            16,
            &[0, 3, 5, b'h', b'2'][..],
            "tls.handshake.extensions_alpn_str_len",
            "5",
            true,
        ),
        // A list of three formats in an extension of two bytes goes on behind it.
        (
            11,
            &[3, 0, 1],
            "tls.handshake.extensions_ec_point_format",
            "0,1,0",
            true,
        ),
        // The list of timestamps ends with the extension, not with its length.
        (18, &[0, 1, 0, 0], "tls.sct.sct_length", "", false),
        (
            27,
            &[1, 0, 2],
            "tls.compress_certificate.algorithm",
            "2",
            false,
        ),
        // An authority without a name.
        (47, &[0, 2, 0, 0], "tls.handshake.dname_len", "0", true),
        (
            43,
            &[3, 3, 4, 3],
            "tls.handshake.extensions.supported_version",
            "0x0304",
            false,
        ),
    ] {
        for compat in RELEASES {
            let f = dissect(
                compat,
                false,
                &client(&[extension(kind, body), next.clone()].concat()),
            );
            let types = values(&f, "tls.handshake.extension.type");
            assert_eq!(types, format!("{kind},23"), "{compat:?}");
            assert_eq!(values(&f, name), want, "{kind} {compat:?}");
            let marked = f.fieldless_protocol("_ws.malformed");
            assert_eq!(marked, malformed, "{kind} {compat:?}");
        }
    }
}

/// The second `ClientHello` behind a `HelloRetryRequest` has no key: the first one still counts.
#[test]
fn an_empty_key_of_an_encrypted_client_hello_is_shown() {
    let ech = extension(0xfe0d, &[0, 0, 1, 0, 1, 7, 0, 0, 0, 2, 9, 9]);
    for compat in RELEASES {
        let f = dissect(compat, false, &client(&ech));
        assert_eq!(f.get("tls.ech.enc"), Some("<MISSING>"), "{compat:?}");
        assert_eq!(f.get("tls.ech.payload"), Some("0909"), "{compat:?}");
    }
}

/// The encrypted server name of an early draft has fields only in a `ClientHello`.
#[test]
fn an_encrypted_server_name_is_shown_for_a_client() {
    let esni = [
        &[0x13, 1, 0, 0x1d, 0, 2, b'k', b'k'][..],
        &[0, 1, 0xd1, 0, 2, 0xe1, 0xe2],
    ]
    .concat();
    let extension = extension(65486, &esni);
    for compat in RELEASES {
        let f = dissect(compat, false, &client(&extension));
        assert_eq!(f.get("tls.esni.record_digest"), Some("d1"), "{compat:?}");
        assert_eq!(f.get("tls.esni.encrypted_sni"), Some("e1e2"), "{compat:?}");
        let server = hello(2, 0x0303, &[0, 0xc0, 0x2f, 0], &extension);
        let f = dissect(compat, true, &server);
        assert_eq!(values(&f, "tls.handshake.extension.type"), "65486");
        assert_eq!(f.get("tls.esni.suite"), None, "{compat:?}");
    }
}

#[test]
fn a_ja4_names_the_highest_offered_version() {
    for (version, old, new) in [
        (0x0304_u16, "t13", "t13"),
        (0x0002, "ts2", "ts2"),
        (0x0100, "ts1", "ts1"),
        (0x0200, "t00", "t00"),
        // DTLS, from 4.4 on.
        (0xfeff, "t00", "td1"),
        (0xfefd, "t00", "td2"),
        (0xfefc, "t00", "td3"),
        // An offer of 0 does not count: the version of the message stays.
        (0, "t12", "t12"),
    ] {
        let [hi, lo] = version.to_be_bytes();
        for compat in RELEASES {
            let f = dissect(compat, false, &client(&extension(43, &[2, hi, lo])));
            let want = if compat == Compat::V42 { old } else { new };
            let ja4 = f.get("tls.handshake.ja4").expect("a JA4");
            assert!(ja4.starts_with(want), "{version:#x} {compat:?}: {ja4}");
        }
    }
}

/// The hello counts as TLS 1.3 when no time is read from its random.
#[test]
fn the_chosen_version_does_not_depend_on_the_length_of_the_list() {
    let chosen = extension(43, &[3, 4]);
    let time = "tls.handshake.random_time";
    for (version, want) in [
        (0x0303, [true; 4]),
        (0x0302, [false; 4]),
        (0xfeff, [false; 4]),
        (0xfefd, [false, true, true, true]),
    ] {
        for (compat, v13) in RELEASES.into_iter().zip(want) {
            let mut data = hello(2, version, &[0, 0x13, 1, 0], &chosen);
            for list in [6, 0, 9] {
                let at = data.len() - chosen.len() - 1;
                data[at] = list;
                let f = dissect(compat, true, &data);
                let why = format!("{version:#x} {list} {compat:?}");
                assert_eq!(f.get(time).is_none(), v13, "{why}");
                let legacy = f.get("tls.handshake.legacy_version").is_some();
                assert_eq!(legacy, v13 && compat != Compat::V42, "{why}");
            }
        }
    }
}

#[test]
fn an_extension_that_ends_behind_its_message_is_no_offer() {
    let offer = extension(43, &[2, 3, 4]);
    for compat in RELEASES {
        for (version, extra, want) in [(0x0303, 0, true), (0x0303, 1, false), (0x0301, 0, false)] {
            let mut body = offer.clone();
            body[3] += extra;
            let data = hello(1, version, &[0, 0, 2, 0x13, 1, 1, 0], &body);
            let f = dissect(compat, false, &data);
            let legacy = f.get("tls.handshake.legacy_version").is_some();
            let why = format!("{version:#x} {extra} {compat:?}");
            assert_eq!(legacy, want && compat != Compat::V42, "{why}");
        }
    }
}
