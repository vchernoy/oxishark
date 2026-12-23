//! `ssl.log`, `x509.log`, and the `service` column of `conn.log` for TLS, compared with Zeek 9.0.2's output
//! for the same captures (see `common`). The TLS captures under `tests/data/tls/` are real
//! handshakes recorded on the loopback interface by `tools/corpus/gen_tls.py` (TLS 1.0 to 1.3,
//! SNI, ALPN, resumption, `HelloRetryRequest`, client certificates, failed handshakes, segments
//! split, reordered and repeated, missed TCP handshake packets); `sweep_alert` is one handshake
//! per alert description from `tools/corpus/gen_tls_sweep.py`.

#![allow(clippy::panic, clippy::indexing_slicing)]

mod common;

const TLS: &[&str] = &[
    "tls12_client_cert.pcap",
    "tls12_resumption.pcap",
    "tls12_rsa_certs.pcap",
    "tls13_resumption_hrr.pcap",
    "tls13_sni_alpn.pcap",
    "tls_edge.pcap",
    "tls_failures.pcap",
    "tls_misc.pcap",
    "tls_old_versions.pcap",
    "tls_partial.pcap",
    "tls_reordered.pcap",
    "sweep_alert.pcap.gz",
    "x509_cases.pcap.gz",
];

/// The captures whose `x509.log` is kept; `x509_cases` holds the certificates of
/// `tools/corpus/gen_x509.py`.
const X509: &[&str] = &[
    "tls12_client_cert.pcap",
    "tls12_rsa_certs.pcap",
    "tls_edge.pcap",
    "tls_old_versions.pcap",
    "x509_cases.pcap.gz",
];

/// (reference name under `tests/data/`, capture path from the repository root).
fn cases() -> Vec<(String, String)> {
    let mut out = vec![(
        "web_examples_varied.pcap".to_string(),
        "web/examples/varied.pcap".to_string(),
    )];
    for name in TLS {
        out.push((
            format!("tls/{name}"),
            format!("crates/oxiwatch/tests/data/tls/{name}"),
        ));
    }
    out
}

#[test]
fn ssl_log_matches_zeek() {
    let cases = cases();
    let cases: Vec<(&str, &str)> = cases
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let key = ["id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "ts"];
    let checked = common::compare("ssl", &cases, &key, &[]);
    assert!(checked > 4000, "only {checked} cells compared");
}

#[test]
fn x509_log_matches_zeek() {
    let cases: Vec<(String, String)> = cases()
        .into_iter()
        .filter(|(name, _)| X509.iter().any(|x| name.ends_with(x)))
        .collect();
    let cases: Vec<(&str, &str)> = cases
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let key = ["ts", "fingerprint", "host_cert", "client_cert"];
    let checked = common::compare("x509", &cases, &key, &[]);
    assert!(checked > 3000, "only {checked} cells compared");
}

/// TLS 1.3 encrypts certificates, so there is no `x509.log`, in Zeek either.
#[test]
fn no_x509_log_for_tls13() {
    let logs = common::oxiwatch("crates/oxiwatch/tests/data/tls/tls13_sni_alpn.pcap");
    assert!(logs.contains_key("ssl"));
    assert!(!logs.contains_key("x509"));
}

#[test]
fn conn_service_matches_zeek() {
    let data = common::root().join("crates/oxiwatch/tests/data");
    let key = [
        "proto",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "ts",
    ];
    let mut ssl = 0;
    for (name, capture) in cases() {
        let reference = std::fs::read_to_string(data.join(format!("{name}.zeek-conn.log")))
            .unwrap_or_else(|e| panic!("{name}: no Zeek conn.log: {e}"));
        let zeek = common::rows(&reference, &key);
        let logs = common::oxiwatch(&capture);
        let ours = common::rows(logs.get("conn").map_or("", String::as_str), &key);
        for (k, z) in &zeek {
            let o = ours
                .get(k)
                .unwrap_or_else(|| panic!("{name}: no conn.log row {k}"));
            assert_eq!(o.get("service"), z.get("service"), "{name}: {k}: service");
            ssl += usize::from(z.get("service").map(String::as_str) == Some("ssl"));
        }
    }
    assert!(ssl > 280, "only {ssl} ssl connections");
}
