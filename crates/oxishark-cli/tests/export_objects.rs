//! `--export-objects http,<dir>`: the files written match what tshark 4.2.2 writes (names and
//! bytes, recorded in `tests/data/export_objects.txt` by `tools/oracle/export_objects.py
//! --write-expected`), and nothing is written outside the directory.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_possible_truncation
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// A fresh directory under the system's temporary directory.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxishark-eo-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn export(capture: &Path, out: &Path) -> (Option<i32>, String) {
    let r = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", "4.2")
        .arg("-r")
        .arg(capture)
        .arg("-q")
        .arg("--export-objects")
        .arg(format!("http,{}", out.display()))
        .output()
        .unwrap();
    (
        r.status.code(),
        String::from_utf8_lossy(&r.stderr).into_owned(),
    )
}

/// SHA-256 (FIPS 180-4), to compare with the recorded digests without a dependency.
fn sha256(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes(word.try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for (a, b) in h.iter_mut().zip(v) {
            *a = a.wrapping_add(b);
        }
    }
    h.iter().fold(String::new(), |mut out, x| {
        use std::fmt::Write as _;
        let _ = write!(out, "{x:08x}");
        out
    })
}

/// A file name as the manifest writes it: bytes outside `!`..`~` (and `\`) as `\xNN`.
fn escape(name: &[u8]) -> String {
    name.iter()
        .map(|&b| {
            if (0x21..=0x7e).contains(&b) && b != b'\\' {
                char::from(b).to_string()
            } else {
                format!("\\x{b:02x}")
            }
        })
        .collect()
}

fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<Vec<u8>> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .map(|e| e.unwrap().file_name().into_encoded_bytes())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
        .iter()
        .map(|n| {
            let path = dir.join(unsafe_free_name(n));
            format!("{}  {}", sha256(&fs::read(path).unwrap()), escape(n))
        })
        .collect()
}

#[cfg(unix)]
fn unsafe_free_name(n: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(n))
}

#[cfg(not(unix))]
fn unsafe_free_name(n: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(n).into_owned())
}

/// The recorded captures and their files.
fn expected() -> Vec<(String, Vec<String>)> {
    let text = fs::read_to_string(format!(
        "{ROOT}/crates/oxishark-cli/tests/data/export_objects.txt"
    ))
    .unwrap();
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        if let Some(capture) = line.strip_prefix("== ") {
            out.push((capture.to_owned(), Vec::new()));
        } else if let Some((_, files)) = out.last_mut() {
            files.push(line.to_owned());
        }
    }
    out
}

/// The recorded files as this system can hold them. They were recorded on Linux. The usual macOS file
/// system refuses names that are not UTF-8 (the program reports it), and takes names that differ
/// only in case for the same one, so the later file gets a number like any second file of a name.
#[cfg(unix)]
fn on_this_system(want: Vec<String>) -> Vec<String> {
    if !cfg!(target_os = "macos") {
        return want;
    }
    let mut seen = std::collections::HashSet::new();
    let mut files: Vec<(String, String)> = want
        .iter()
        .filter_map(|line| line.split_once("  "))
        .filter(|(_, name)| String::from_utf8(unescape(name)).is_ok())
        .map(|(hash, name)| {
            let free = seen.insert(name.to_lowercase());
            let number = if free { "" } else { "(1)" };
            (format!("{name}{number}"), hash.to_owned())
        })
        .collect();
    files.sort_by_key(|(name, _)| unescape(name));
    let line = |(name, hash)| format!("{hash}  {name}");
    files.into_iter().map(line).collect()
}

/// The bytes that `escape` wrote.
#[cfg(unix)]
fn unescape(name: &str) -> Vec<u8> {
    let mut parts = name.split("\\x");
    let mut out = parts.next().unwrap_or_default().as_bytes().to_vec();
    for part in parts {
        out.push(u8::from_str_radix(&part[..2], 16).unwrap());
        out.extend(part[2..].bytes());
    }
    out
}

#[cfg(unix)]
#[test]
fn files_match_tshark() {
    let cases = expected();
    assert!(cases.len() >= 10);
    for (i, (capture, want)) in cases.into_iter().enumerate() {
        let dir = scratch(&format!("match{i}"));
        let out = dir.join("objects");
        let (code, err) = export(&Path::new(ROOT).join(&capture), &out);
        assert_eq!(code, Some(0), "{capture}: {err}");
        assert_eq!(listing(&out), on_this_system(want), "{capture}");
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn directory_is_created_with_its_parents() {
    let dir = scratch("parents");
    let out = dir.join("a/b/c");
    let (code, _) = export(&Path::new(ROOT).join("web/examples/arp.pcap"), &out);
    assert_eq!(code, Some(0));
    assert!(out.is_dir());
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_file_in_the_way_is_reported() {
    let dir = scratch("file");
    let out = dir.join("plain");
    fs::write(&out, b"keep").unwrap();
    let (code, err) = export(&Path::new(ROOT).join("web/examples/small.pcap"), &out);
    // tshark says so and goes on with exit code 0.
    assert_eq!(code, Some(0));
    assert!(
        err.contains(&format!(
            "Failed to create export objects output directory \"{}\": Not a directory",
            out.display()
        )),
        "{err}"
    );
    assert_eq!(fs::read(&out).unwrap(), b"keep");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn files_already_there_are_kept_and_names_numbered() {
    let dir = scratch("existing");
    let out = dir.join("objects");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("index.html"), b"mine").unwrap();
    let (code, _) = export(&Path::new(ROOT).join("web/examples/small.pcap"), &out);
    assert_eq!(code, Some(0));
    assert_eq!(fs::read(out.join("index.html")).unwrap(), b"mine");
    assert!(out.join("index(1).html").is_file());
    // A second run numbers on.
    export(&Path::new(ROOT).join("web/examples/small.pcap"), &out);
    assert!(out.join("index(2).html").is_file());
    fs::remove_dir_all(&dir).unwrap();
}

/// URIs that name other directories (`../`, absolute paths, `..` itself) stay file names inside
/// the output directory, and a link already in it is never written through.
#[cfg(unix)]
#[test]
fn names_never_leave_the_directory() {
    let dir = scratch("escape");
    let out = dir.join("objects");
    fs::create_dir_all(&out).unwrap();
    // A link named like an object, pointing outside.
    let outside = dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(outside.join("passwd"), out.join("passwd")).unwrap();
    let capture = Path::new(ROOT).join("crates/oxishark-cli/tests/data/http_objects.pcap");
    let (code, err) = export(&capture, &out);
    assert_eq!(code, Some(0), "{err}");
    // Nothing next to the output directory or behind the link.
    let mut beside: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    beside.sort();
    assert_eq!(beside, ["objects", "outside"]);
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    for name in [
        "passwd(1)",
        ".(1).",
        "(1).",
        ".(2).",
        "%2a",
        "x%5cy.txt",
        "x%3ay.txt",
    ] {
        assert!(out.join(name).is_file(), "{name}");
    }
    for entry in fs::read_dir(&out).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_encoded_bytes();
        assert!(!name.contains(&b'/') && !name.contains(&b'\\'));
        if name != b"passwd" {
            assert!(entry.file_type().unwrap().is_file());
        }
    }
    fs::remove_dir_all(&dir).unwrap();
}

/// A capture of one client that sends these segments.
fn sent(path: &Path, segments: &[&[u8]], places: &[u32]) {
    let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    file.extend([0, 0, 4, 0, 1, 0, 0, 0]);
    for (n, (data, at)) in segments.iter().zip(places).enumerate() {
        let len = u16::try_from(data.len() + 40).unwrap();
        let mut p = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
        p.extend(len.to_be_bytes());
        p.extend([0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        p.extend([0x9c, 0x40, 0, 80]);
        p.extend((1000 + at).to_be_bytes());
        p.extend([0, 0, 0, 1, 0x50, 0x18, 0x10, 0, 0, 0, 0, 0]);
        p.extend(*data);
        let size = u32::try_from(p.len()).unwrap().to_le_bytes();
        let n = u32::try_from(n).unwrap();
        file.extend((n / 1000).to_le_bytes());
        file.extend((n % 1000 * 1000).to_le_bytes());
        file.extend(size);
        file.extend(size);
        file.extend(p);
    }
    fs::write(path, file).unwrap();
}

/// tshark numbers up to 999, and writes every later object of the name over that file (4.2.2, 4.4.7
/// and 4.6.4).
#[test]
fn the_last_number_is_used_again() {
    let dir = scratch("last");
    let posts: Vec<String> = (0..1005)
        .map(|n| format!("POST /a.txt HTTP/1.1\r\nContent-Length: 4\r\n\r\n{n:04}"))
        .chain(["POST /a.txt HTTP/1.1\r\nContent-Length: 1\r\n\r\nz".to_owned()])
        .collect();
    let mut at = 0;
    let places: Vec<u32> = posts
        .iter()
        .map(|p| {
            at += u32::try_from(p.len()).unwrap();
            at - u32::try_from(p.len()).unwrap()
        })
        .collect();
    let segments: Vec<&[u8]> = posts.iter().map(String::as_bytes).collect();
    let capture = dir.join("capture.pcap");
    sent(&capture, &segments, &places);
    let out = dir.join("objects");
    let (code, err) = export(&capture, &out);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 1000);
    assert_eq!(fs::read(out.join("a(998).txt")).unwrap(), b"0998");
    assert_eq!(fs::read(out.join("a(999).txt")).unwrap(), b"z");
    // A file that another run left is not written over (tshark does that).
    fs::remove_file(out.join("a(7).txt")).unwrap();
    let (code, err) = export(&capture, &out);
    assert_eq!(code, Some(0));
    assert!(err.contains("1005 HTTP objects were not written"), "{err}");
    assert_eq!(fs::read(out.join("a(7).txt")).unwrap(), b"0000");
    assert_eq!(fs::read(out.join("a(999).txt")).unwrap(), b"z");
    fs::remove_dir_all(&dir).unwrap();
}

/// Messages that are read anew with every segment are objects again each time, as in tshark. That
/// took minutes for a thousand bytes.
#[test]
fn messages_read_again_and_again() {
    let dir = scratch("again");
    let mut stream = b"POST /a HTTP/1.1\r\nContent-Length: 1\r\n\r\nx".repeat(380);
    let whole = u32::try_from(stream.len()).unwrap() + 5;
    stream.extend(b"POST /b HTTP/1.1\r\nX: ");
    stream.extend([b'y'; 150]);
    let part = |from: u32, to: u32| &stream[from as usize..to as usize];
    let mut segments = vec![part(0, 4), part(4, 8), part(4, 8), part(8, whole)];
    let mut places = vec![0, 4, 4, 8];
    for at in whole..u32::try_from(stream.len()).unwrap() {
        segments.push(part(at, at + 1));
        places.push(at);
    }
    let capture = dir.join("capture.pcap");
    sent(&capture, &segments, &places);
    let out = dir.join("objects");
    let start = std::time::Instant::now();
    let (code, err) = export(&capture, &out);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 1000);
    let took = start.elapsed().as_secs();
    assert!(took < 60, "{took} s"); // (0.1 s in a release build)
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn bad_arguments() {
    let run = |value: &str| {
        let r = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .args(["-r", "-", "-q", "--export-objects", value])
            .output()
            .unwrap();
        (
            r.status.code(),
            String::from_utf8_lossy(&r.stderr).into_owned(),
        )
    };
    let (code, err) = run("http");
    assert_eq!(code, Some(1));
    assert!(
        err.contains("are specified as: <protocol>,<destdir>"),
        "{err}"
    );
    assert!(err.contains("     ftp-data\n     http\n"), "{err}");
    let (code, _) = run("HTTP,x");
    assert_eq!(code, Some(1));
    let (code, err) = run("smb,x");
    assert_eq!(code, Some(2));
    assert!(err.contains("not supported yet"), "{err}");
    let r = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args([
            "-r",
            "-",
            "-q",
            "--export-objects=http,a",
            "--export-objects",
            "http,b",
        ])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r.stderr).contains("already specified protocol 'http'"));
}

#[test]
fn the_sha256_here_is_right() {
    assert_eq!(
        sha256(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256(&[b'a'; 1000]),
        "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
    );
}
