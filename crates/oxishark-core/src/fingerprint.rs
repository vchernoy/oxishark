//! Fingerprints of TLS hello messages that the caller has put together from its own stream, equal
//! to the packet fields `tls.handshake.ja3`, `tls.handshake.ja3s` and `tls.handshake.ja4`, and the
//! MD5 that JA3 and HASSH use.

use crate::dissect::{Compat, FieldPlan, hex_text};
use crate::tls::{Sink, State};
use crate::tls_handshake::Msg;
use std::sync::LazyLock;

/// JA3 and JA4 of a `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// The MD5 of the JA3 string.
    pub ja3: String,
    /// JA4, for TLS over TCP.
    pub ja4: String,
}

static CLIENT: LazyLock<FieldPlan> =
    LazyLock::new(|| FieldPlan::new(["tls.handshake.ja3", "tls.handshake.ja4"].into_iter()));
static SERVER: LazyLock<FieldPlan> =
    LazyLock::new(|| FieldPlan::new(std::iter::once("tls.handshake.ja3s")));

/// The fields of `plan` in a handshake message of type `ty`, whose header is not in `body`.
fn fields(ty: u8, body: &[u8], plan: &FieldPlan) -> Vec<(&'static str, String)> {
    let mut found = Vec::new();
    let (mut state, mut sink) = (State::default(), Sink::List(&mut found, plan));
    // A message that is cut short gives what could be read, as in a packet.
    let _ = Msg::new(body, &mut state, &mut sink, Compat::default()).message(ty, 0, body.len());
    found
}

fn take(found: &mut Vec<(&'static str, String)>, name: &str) -> Option<String> {
    let at = found.iter().position(|(n, _)| *n == name)?;
    Some(found.swap_remove(at).1)
}

/// The fingerprints of a `ClientHello` (the message after its type and length); `None` when it ends
/// before its lists do.
#[must_use]
pub fn client_hello(body: &[u8]) -> Option<Client> {
    let mut found = fields(1, body, &CLIENT);
    Some(Client {
        ja3: take(&mut found, "tls.handshake.ja3")?,
        ja4: take(&mut found, "tls.handshake.ja4")?,
    })
}

/// JA3S of a `ServerHello` (the message after its type and length).
#[must_use]
pub fn server_hello(body: &[u8]) -> Option<String> {
    take(&mut fields(2, body, &SERVER), "tls.handshake.ja3s")
}

/// The MD5 (RFC 1321) of `data` in lower-case hex.
#[must_use]
pub fn md5_hex(data: &[u8]) -> String {
    hex_text(&crate::tls_hash::md5(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_hellos() {
        // Version, random, no session id, one suite, no extensions.
        let mut server = vec![3, 3];
        server.extend([7; 32]);
        server.extend([0, 0x13, 0x01, 0]);
        let ja3s = md5_hex(b"771,4865,");
        assert_eq!(server_hello(&server), Some(ja3s));
        assert_eq!(server_hello(&server[..37]), None);
        let mut client = server[..35].to_vec();
        client.extend([0, 2, 0x13, 0x01, 1, 0]);
        let found = client_hello(&client).unwrap();
        assert_eq!(found.ja3, md5_hex(b"771,4865,,,"));
        assert_eq!(found.ja4, "t12i010000_0f2cb44170f4_000000000000");
        for n in 0..client.len() {
            assert_eq!(client_hello(&client[..n]), None, "{n}");
        }
    }
}
