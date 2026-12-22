//! The little of X.509 (RFC 5280) that `ssl.log` needs: whether a certificate decodes, and the
//! host names in it (subject common names and `subjectAltName` DNS names) for `sni_matches_cert`.

/// One DER element: its tag and contents, and what follows it.
fn element(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = rest.get(..n)?;
        let len = bytes
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, rest.get(n..)?)
    };
    Some((tag, rest.get(..len)?, rest.get(len..)?))
}

/// The elements of a constructed value, in order (stops at the first malformed one).
fn children(mut data: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (tag, value, rest) = element(data)?;
        data = rest;
        Some((tag, value))
    })
}

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

/// Host names a certificate names.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Names {
    /// The subject's common names.
    pub(super) common: Vec<String>,
    /// The DNS names of the `subjectAltName` extension.
    pub(super) dns: Vec<String>,
}

/// Decodes a certificate's names; `None` when the bytes are not a certificate.
pub(super) fn names(der: &[u8]) -> Option<Names> {
    let (tag, cert, _) = element(der)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, tbs, _) = element(cert)?;
    if tag != SEQUENCE {
        return None;
    }
    let mut fields = children(tbs).peekable();
    // Optional explicit version, then serial, signature algorithm, issuer, validity, subject.
    if fields.peek().is_some_and(|(t, _)| *t == 0xa0) {
        fields.next();
    }
    let _serial = fields.next()?;
    let _signature = fields.next()?;
    let _issuer = fields.next()?;
    let _validity = fields.next()?;
    let (tag, subject) = fields.next()?;
    if tag != SEQUENCE {
        return None;
    }
    let mut out = Names::default();
    for (_, rdn) in children(subject).filter(|(t, _)| *t == SET) {
        for (_, attr) in children(rdn).filter(|(t, _)| *t == SEQUENCE) {
            let mut parts = children(attr);
            if let (Some((OID, oid)), Some((_, value))) = (parts.next(), parts.next()) {
                if oid == OID_CN {
                    out.common.push(String::from_utf8_lossy(value).into_owned());
                }
            }
        }
    }
    for (tag, value) in fields {
        if tag != 0xa3 {
            continue;
        }
        let Some((SEQUENCE, exts, _)) = element(value) else {
            continue;
        };
        for (_, ext) in children(exts).filter(|(t, _)| *t == SEQUENCE) {
            let mut parts = children(ext);
            let Some((OID, oid)) = parts.next() else {
                continue;
            };
            if oid != OID_SAN {
                continue;
            }
            let Some((_, octets)) = parts.find(|(t, _)| *t == 0x04) else {
                continue;
            };
            let Some((SEQUENCE, general, _)) = element(octets) else {
                continue;
            };
            for (t, name) in children(general) {
                if t == 0x82 {
                    out.dns.push(String::from_utf8_lossy(name).into_owned());
                }
            }
        }
    }
    Some(out)
}

/// Whether `pattern` from a certificate covers `host`: equal, or a wildcard `*` as the whole
/// left-most label standing for exactly one label (RFC 6125, section 6.4.3). Observed with Zeek
/// 9.0.2: the comparison is case-sensitive (`WWW.Example.com` does not match `www.example.com`).
fn covers(pattern: &str, host: &str) -> bool {
    if pattern == host {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    match host.split_once('.') {
        Some((label, rest)) => !label.is_empty() && suffix.contains('.') && rest == suffix,
        None => false,
    }
}

/// Whether the certificate names `host`: its DNS names when it has any, else its common names.
pub(super) fn matches(names: &Names, host: &str) -> bool {
    let list = if names.dns.is_empty() {
        &names.common
    } else {
        &names.dns
    };
    list.iter().any(|p| covers(p, host))
}

#[cfg(test)]
mod tests {
    use super::{Names, covers, matches};

    #[test]
    fn wildcards() {
        assert!(covers("example.com", "example.com"));
        assert!(!covers("example.com", "EXAMPLE.com"));
        assert!(covers("*.example.com", "www.example.com"));
        assert!(!covers("*.example.com", "example.com"));
        assert!(!covers("*.example.com", "a.b.example.com"));
        assert!(!covers("*.com", "example.com"));
        let n = Names {
            common: vec!["example.com".into()],
            dns: vec!["other.example".into()],
        };
        assert!(!matches(&n, "example.com"));
        assert!(matches(&n, "other.example"));
    }
}
