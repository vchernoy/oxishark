//! The TLS handshake messages that are visible without keys (issue #567).
//!
//! Every message is read with a cursor over the whole data of the segment, not over the message:
//! tshark does the same, so a field whose length lies reads the bytes behind its message, adds an
//! expert item (`tls.malformed.*`), and only data that ends stops it ([`Cut`]). The rules come from
//! RFC 8446, 5246, 6066 and the other documents named below, and from the observed output of
//! tshark 4.2.2, 4.4.7 and 4.6.4 (`docs/tshark-behaviour.md`, "TLS handshake messages").

use crate::dissect::{Compat, Fields};
use crate::tls::{LATER, Sink, State, be16, be24, bytes, hex, utc};
use crate::tls_ja::{Hello, fingerprints};
use crate::x509::{Der, Structure, Tree};
use std::cell::Cell;

/// The data ended inside a field: nothing more of the segment is shown.
pub(crate) struct Cut;

type Read<T> = Result<T, Cut>;

/// The message an extension belongs to: the layout of some extensions depends on it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum In {
    ClientHello,
    ServerHello,
    HelloRetry,
    Encrypted,
    CertRequest,
    Certificate,
    Ticket,
}

/// How the key of a cipher suite is exchanged, as far as the messages that carry it differ.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kex {
    Ecdhe,
    /// The parameters of a signed (`true`) or anonymous DHE exchange.
    Dhe(bool),
    /// Fixed Diffie-Hellman: only the client's value.
    Dh,
    Rsa,
    Psk,
    PskRsa,
    PskDhe,
    PskEcdhe,
    /// The Chinese SM2 suites: a signature, and an encrypted secret.
    Sm2,
    Other,
}

/// Observed with one `ServerHello`, `ServerKeyExchange` and `ClientKeyExchange` per suite.
#[allow(clippy::too_many_lines)] // a table
fn kex(suite: u16) -> Kex {
    match suite {
        0xc001..=0xc019
        | 0xc023..=0xc032
        | 0xc072..=0xc079
        | 0xc086..=0xc08d
        | 0xc0ac..=0xc0af
        | 0xcca8
        | 0xcca9 => Kex::Ecdhe,
        0x0011..=0x0016
        | 0x0032
        | 0x0033
        | 0x0038
        | 0x0039
        | 0x0040
        | 0x0044
        | 0x0045
        | 0x0063
        | 0x0065..=0x0067
        | 0x006a
        | 0x006b
        | 0x0087
        | 0x0088
        | 0x0099
        | 0x009a
        | 0x009e
        | 0x009f
        | 0x00a2
        | 0x00a3
        | 0x00bd
        | 0x00be
        | 0x00c3
        | 0x00c4
        | 0xc07c
        | 0xc07d
        | 0xc080
        | 0xc081
        | 0xc09e
        | 0xc09f
        | 0xc0a2
        | 0xc0a3
        | 0xccaa => Kex::Dhe(true),
        0x0017..=0x001b
        | 0x0034
        | 0x003a
        | 0x0046
        | 0x006c
        | 0x006d
        | 0x0089
        | 0x009b
        | 0x00a6
        | 0x00a7
        | 0x00bf
        | 0x00c5
        | 0xc084
        | 0xc085 => Kex::Dhe(false),
        0x000b..=0x0010
        | 0x0030
        | 0x0031
        | 0x0036
        | 0x0037
        | 0x003e
        | 0x003f
        | 0x0042
        | 0x0043
        | 0x0068
        | 0x0069
        | 0x0085
        | 0x0086
        | 0x0097
        | 0x0098
        | 0x00a0
        | 0x00a1
        | 0x00a4
        | 0x00a5
        | 0x00bb
        | 0x00bc
        | 0x00c1
        | 0x00c2
        | 0xc07e
        | 0xc07f
        | 0xc082
        | 0xc083 => Kex::Dh,
        0x0001..=0x000a
        | 0x002f
        | 0x0035
        | 0x003b..=0x003d
        | 0x0041
        | 0x0060..=0x0062
        | 0x0064
        | 0x0084
        | 0x0096
        | 0x009c
        | 0x009d
        | 0x00ba
        | 0x00c0
        | 0xc07a
        | 0xc07b
        | 0xc09c
        | 0xc09d
        | 0xc0a0
        | 0xc0a1
        | 0xfefe
        | 0xfeff => Kex::Rsa,
        0x002c
        | 0x008a..=0x008d
        | 0x00a8
        | 0x00a9
        | 0x00ae..=0x00b1
        | 0xc064
        | 0xc065
        | 0xc08e
        | 0xc08f
        | 0xc094
        | 0xc095
        | 0xc0a4
        | 0xc0a5
        | 0xc0a8
        | 0xc0a9
        | 0xccab => Kex::Psk,
        0x002d
        | 0x008e..=0x0091
        | 0x00aa
        | 0x00ab
        | 0x00b2..=0x00b5
        | 0xc090
        | 0xc091
        | 0xc096
        | 0xc097
        | 0xc0a6
        | 0xc0a7
        | 0xc0aa
        | 0xc0ab
        | 0xccad => Kex::PskDhe,
        0x002e
        | 0x0092..=0x0095
        | 0x00ac
        | 0x00ad
        | 0x00b6..=0x00b9
        | 0xc092
        | 0xc093
        | 0xc098
        | 0xc099
        | 0xccae => Kex::PskRsa,
        0xc033..=0xc03b | 0xc09a | 0xc09b | 0xccac | 0xd001..=0xd003 | 0xd005 => Kex::PskEcdhe,
        0xe003 | 0xe013 | 0xe053 => Kex::Sm2,
        _ => Kex::Other,
    }
}

/// What the length of a list may be, and the bytes its length takes (1, 2 or 3).
#[derive(Clone, Copy)]
struct Bounds(usize, usize, usize);

/// A value with a length in front: `None` when there was no room for the length or the value was
/// cut, which ends the structure around it.
type Vector = Option<(usize, usize)>;

pub(crate) struct Msg<'d, 'o, 's> {
    d: &'d [u8],
    st: &'o mut State,
    out: &'o mut Sink<'s>,
    compat: Compat,
    /// What the fingerprints of a hello need, when one of them is asked for.
    hello: Option<Box<Hello>>,
    /// How far the data would have to go for the value at which the reading ended.
    reach: Cell<usize>,
}

impl<'d, 'o, 's> Msg<'d, 'o, 's> {
    pub(crate) fn new(
        d: &'d [u8],
        st: &'o mut State,
        out: &'o mut Sink<'s>,
        compat: Compat,
    ) -> Self {
        Self {
            d,
            st,
            out,
            compat,
            hello: None,
            reach: Cell::new(0),
        }
    }

    fn u8(&self, at: usize) -> Read<u8> {
        self.d.get(at).copied().ok_or_else(|| self.cut(at, 1))
    }

    fn u16(&self, at: usize) -> Read<u16> {
        be16(self.d, at).ok_or_else(|| self.cut(at, 2))
    }

    /// The reading ends at a value of `len` bytes. (tshark looks first whether its start is there.)
    fn cut(&self, at: usize, len: usize) -> Cut {
        let whole = at <= self.d.len();
        self.reach.set(if whole { at + len } else { at });
        Cut
    }

    fn u32(&self, at: usize) -> Read<u32> {
        let b = self.slice(at, 4)?;
        Ok(b.iter().fold(0, |n, &x| n << 8 | u32::from(x)))
    }

    fn slice(&self, at: usize, len: usize) -> Read<&'d [u8]> {
        let end = at.checked_add(len).ok_or(Cut)?;
        self.d.get(at..end).ok_or_else(|| self.cut(at, len))
    }

    /// Whether the capture holds a message of the key exchange or a ticket up to its `end`. 4.2 reads
    /// them only then, and leaves the ones alone that no `known` cipher suite explains; from 4.4 on
    /// it is the other way round.
    fn whole(&self, end: usize, known: bool) -> Read<()> {
        if end > self.d.len() && known == self.compat.is_40_or_42() {
            Err(Cut)
        } else {
            Ok(())
        }
    }

    /// An item without a value.
    fn node(&mut self, name: &'static str) {
        self.out.put(name, || "1".to_string());
    }

    fn put_u8(&mut self, name: &'static str, at: usize) -> Read<u8> {
        let v = self.u8(at)?;
        self.out.put(name, || v.to_string());
        Ok(v)
    }

    fn put_u16(&mut self, name: &'static str, at: usize) -> Read<u16> {
        let v = self.u16(at)?;
        self.out.put(name, || v.to_string());
        Ok(v)
    }

    fn put_u32(&mut self, name: &'static str, at: usize) -> Read<()> {
        let v = self.u32(at)?;
        self.out.put(name, || v.to_string());
        Ok(())
    }

    fn put_hex16(&mut self, name: &'static str, at: usize) -> Read<u16> {
        let v = self.u16(at)?;
        self.out.put(name, || format!("0x{v:04x}"));
        Ok(v)
    }

    fn put_bytes(&mut self, name: &'static str, at: usize, len: usize) -> Read<()> {
        let b = self.slice(at, len)?;
        self.out.put(name, || bytes(b));
        Ok(())
    }

    fn put_str(&mut self, name: &'static str, at: usize, len: usize) -> Read<()> {
        let b = self.slice(at, len)?;
        // (the text ends at the first zero)
        let b = b.split(|&c| c == 0).next().unwrap_or_default();
        self.out
            .put(name, || String::from_utf8_lossy(b).into_owned());
        Ok(())
    }

    /// Reads a length and checks it: a length out of its bounds, one past the end of the
    /// structure (`end`) and no room for the length itself each add an expert item. Returns where
    /// the value starts and ends, and nothing after the last two, which end the structure.
    fn vector(
        &mut self,
        name: &'static str,
        at: usize,
        end: usize,
        Bounds(width, min, max): Bounds,
    ) -> Read<Vector> {
        if end.saturating_sub(at) < width {
            self.too_small();
            return Ok(None);
        }
        let len = match width {
            1 => usize::from(self.u8(at)?),
            2 => usize::from(self.u16(at)?),
            _ => be24(self.d, at).ok_or(Cut)?,
        };
        self.out.put(name, || len.to_string());
        let start = at + width;
        if len < min || len > max {
            self.node("tls.malformed.vector_length");
        }
        if len > end - start {
            self.too_small();
            return Ok(None);
        }
        Ok(Some((start, start + len)))
    }

    /// The expert item for a vector that does not fit.
    fn too_small(&mut self) {
        self.out.malformed();
        self.node("tls.malformed.buffer_too_small");
    }

    /// The end of a structure: bytes left over, or read behind its end, add an expert item.
    fn finish(&mut self, at: usize, end: usize) {
        match at.cmp(&end) {
            std::cmp::Ordering::Less => self.node("tls.malformed.trailing_data"),
            std::cmp::Ordering::Greater => self.too_small(),
            std::cmp::Ordering::Equal => {}
        }
    }

    /// The body of a handshake message of a type tshark knows, from `at` to `end`.
    pub(crate) fn message(&mut self, ty: u8, at: usize, end: usize) -> Read<()> {
        match ty {
            1 => {
                // (4.6.10 does not read past the end of this message, earlier releases do)
                let all = self.d;
                if self.compat == Compat::V46 {
                    self.d = all.get(..end).unwrap_or(all);
                }
                let read = self.client_hello(at, end);
                self.d = all;
                read
            }
            2 => self.server_hello(at, end),
            4 => self.new_session_ticket(at, end),
            6 => self.old_hello_retry(at, end),
            8 => self.extension_list(at, end, In::Encrypted).map(|_| ()),
            11 => self.certificates(at, end),
            12 => self.server_key_exchange(at, end),
            13 => self.certificate_request(at, end),
            15 => self.certificate_verify(at, end),
            16 => self.client_key_exchange(at, end),
            20 => self.finished(at, end),
            21 => self.certificate_url(at),
            22 => self.certificate_status(at, end),
            24 => self
                .put_u8("tls.handshake.key_update.request_update", at)
                .map(|_| ()),
            25 => self.compressed_certificate(at, end),
            67 => self.next_protocol(at),
            _ => Ok(()),
        }
    }

    // ---- hellos

    fn client_hello(&mut self, start: usize, end: usize) -> Read<()> {
        let version = self.version(start, end, In::ClientHello)?;
        self.collect(version, &CLIENT_PRINTS);
        self.random(start + 2, false)?;
        let at = self.session_id(start + 34)?;
        let len = "tls.handshake.cipher_suites_length";
        let Some((s, e)) = self.vector(len, at, end, Bounds(2, 2, 0xffff))? else {
            return Ok(());
        };
        self.node("tls.handshake.ciphersuites");
        for i in 0..(e - s) / 2 {
            let suite = self.put_hex16("tls.handshake.ciphersuite", s + i * 2)?;
            if let Some(h) = &mut self.hello {
                h.ciphers.push(suite);
            }
        }
        self.finish(s + (e - s) / 2 * 2, e);
        let len = "tls.handshake.comp_methods_length";
        let Some((s, at)) = self.vector(len, e, end, Bounds(1, 1, 0xff))? else {
            return Ok(());
        };
        self.node("tls.handshake.comp_methods");
        for i in s..at {
            self.put_u8("tls.handshake.comp_method", i)?;
        }
        if at < end {
            self.extension_list(at, end, In::ClientHello)?;
        }
        self.fingerprints(false);
        Ok(())
    }

    fn server_hello(&mut self, start: usize, end: usize) -> Read<()> {
        let version = self.version(start, end, In::ServerHello)?;
        let seen = end.min(self.d.len());
        let body = self.d.get(start..seen).unwrap_or_default();
        let chosen = chosen_version(body).filter(|_| self.is_legacy(version, true));
        let chosen = chosen.unwrap_or(version);
        let draft = draft(chosen);
        let v13 = chosen == 0x0304 || draft.is_some();
        // (a message that ends right behind its version does not settle one)
        if start + 2 < end {
            self.st.set_version(v13, version);
        }
        self.random(start + 2, v13)?;
        let retry = v13 && self.d.get(start + 2..start + 34) == Some(&HELLO_RETRY[..]);
        // (without a session id and a compression method up to draft 21)
        let short = draft.is_some_and(|n| n < 22);
        let mut at = start + 34;
        if !short {
            at = self.session_id(at)?;
        }
        self.st.may_resume();
        let suite = self.put_hex16("tls.handshake.ciphersuite", at)?;
        at += 2;
        self.st.suite = suite;
        self.collect(version, &["tls.handshake.ja3s_full", "tls.handshake.ja3s"]);
        if let Some(h) = &mut self.hello {
            h.ciphers.push(suite);
        }
        if !short {
            self.put_u8("tls.handshake.comp_method", at)?;
            at += 1;
        }
        if at < end {
            let msg = if retry {
                In::HelloRetry
            } else {
                In::ServerHello
            };
            self.extension_list(at, end, msg)?;
        }
        self.fingerprints(true);
        Ok(())
    }

    /// The `HelloRetryRequest` of the TLS 1.3 drafts, a message of its own.
    fn old_hello_retry(&mut self, start: usize, end: usize) -> Read<()> {
        self.put_hex16("tls.handshake.version", start)?;
        self.put_hex16("tls.handshake.ciphersuite", start + 2)?;
        self.extension_list(start + 4, end, In::HelloRetry)?;
        Ok(())
    }

    /// Whether `supported_versions` has the version of a hello with this version of its own.
    fn is_legacy(&self, version: u16, server: bool) -> bool {
        version == 0x0303 || server && version == 0xfefd && !self.compat.is_40_or_42()
    }

    fn version(&mut self, start: usize, end: usize, msg: In) -> Read<u16> {
        let v = self.put_hex16("tls.handshake.version", start)?;
        if !self.compat.is_40_or_42() {
            let server = msg == In::ServerHello;
            let listed = find_versions(self.d, start, end, server)?.is_some();
            if listed && self.is_legacy(v, server) {
                self.node("tls.handshake.legacy_version");
            }
        }
        Ok(v)
    }

    /// The random of a hello: the whole value, and its time and the rest unless the connection is
    /// known to use TLS 1.3.
    fn random(&mut self, at: usize, v13: bool) -> Read<()> {
        self.put_bytes("tls.handshake.random", at, 32)?;
        if !(v13 || self.st.is_v13()) {
            let time = self.u32(at)?;
            let iso = self.compat.is_46();
            self.out
                .put("tls.handshake.random_time", || utc(i64::from(time), 0, iso));
            self.put_bytes("tls.handshake.random_bytes", at + 4, 28)?;
        }
        Ok(())
    }

    fn session_id(&mut self, at: usize) -> Read<usize> {
        let len = usize::from(self.put_u8("tls.handshake.session_id_length", at)?);
        let id = self.slice(at + 1, len)?;
        if len > 0 {
            self.out.put("tls.handshake.session_id", || hex(id));
        }
        Ok(at + 1 + len)
    }

    /// Starts collecting what JA3, JA3S and JA4 need if one of the `names` is asked for.
    fn collect(&mut self, version: u16, names: &[&str]) {
        if names.iter().any(|n| self.out.wants(n)) {
            self.hello = Some(Box::new(Hello {
                version,
                ..Hello::default()
            }));
        }
    }

    fn fingerprints(&mut self, server: bool) {
        if let Some(h) = self.hello.take() {
            for (name, value) in fingerprints(&h, server, self.compat.ja_level()) {
                self.out.put(name, || value);
            }
        }
    }

    /// The numbers of two bytes from `at` to `end`.
    fn numbers(&self, at: usize, end: usize) -> Vec<u16> {
        (0..end.saturating_sub(at) / 2)
            .filter_map(|i| be16(self.d, at + 2 * i))
            .collect()
    }

    // ---- extensions

    fn extension_list(&mut self, at: usize, end: usize, msg: In) -> Read<usize> {
        let bounds = Bounds(2, 0, 0xffff);
        let Some((mut at, end)) =
            self.vector("tls.handshake.extensions_length", at, end, bounds)?
        else {
            if let Some(h) = &mut self.hello {
                h.cut = true;
            }
            return Ok(end);
        };
        while end.saturating_sub(at) >= 4 {
            let (ty, len) = (self.u16(at)?, self.u16(at + 2)?);
            if self.compat.is_40_or_42() {
                // 4.2 makes the item of the whole extension first.
                self.slice(at, 4 + usize::from(len))?;
            } else {
                self.node("tls.handshake.extension");
            }
            self.put_u16("tls.handshake.extension.type", at)?;
            if let Some(h) = &mut self.hello {
                h.exts.push(ty);
            }
            let bounds = Bounds(2, 0, 0xffff);
            let Some((start, stop)) =
                self.vector("tls.handshake.extension.len", at + 2, end, bounds)?
            else {
                if let Some(h) = &mut self.hello {
                    h.cut = true;
                }
                return Ok(end);
            };
            if let Some(h) = self.hello.as_mut().filter(|_| ty == 0) {
                h.sni = true;
            }
            let at_end = self.extension(ty, start, stop, msg)?;
            self.finish(at_end, stop);
            at = stop;
        }
        self.finish(at, end);
        Ok(end)
    }

    /// The body of one extension. Returns where the fields end.
    #[allow(clippy::too_many_lines)]
    fn extension(&mut self, ty: u16, at: usize, end: usize, msg: In) -> Read<usize> {
        let client = msg == In::ClientHello;
        let answer = matches!(msg, In::ServerHello | In::Encrypted | In::Certificate);
        let asks = matches!(msg, In::ClientHello | In::CertRequest);
        match ty {
            0 if client => self.server_name(at, end),
            1 => {
                self.put_u8("tls.handshake.max_fragment_length", at)?;
                Ok(at + 1)
            }
            // 4.0 does not know token binding, session tickets and the encrypted hello.
            24 | 35 | 65037 if self.compat == Compat::V40 => self.unknown(at, end),
            3 if self.compat.is_46() => self.trusted_ca_keys(at, end),
            5 if client => self.status_request(at, end, false),
            5 if msg == In::Certificate => self.status_answer(at, end),
            17 if client => self.status_request_v2(at, end),
            9 | 19 | 20 if client => self.cert_types(at, end),
            9 | 19 | 20 if answer => {
                let t = self.u8(at)?;
                self.out
                    .put("tls.handshake.cert_type.type", || format!("0x{t:02x}"));
                Ok(at + 1)
            }
            10 => self.supported_groups(at, end),
            11 => self.point_formats(at),
            12 => {
                let len = "tls.handshake.extensions_srp_len";
                let Some((s, e)) = self.vector(len, at, end, Bounds(1, 1, 0xff))? else {
                    return Ok(end);
                };
                self.put_str("tls.handshake.extensions_srp_username", s, e - s)?;
                Ok(e)
            }
            13 => {
                let at_end = self.signature_algorithms(at, end)?;
                // (a list that does not fit is left out of JA4)
                if be16(self.d, at).is_some_and(|n| at + 2 + usize::from(n) <= end) {
                    let list = self.numbers(at + 2, at_end);
                    if let Some(h) = &mut self.hello {
                        h.sigalgs = list;
                    }
                }
                Ok(at_end)
            }
            50 => self.signature_algorithms(at, end),
            34 if client || asks && self.compat.is_46() => self.signature_algorithms(at, end),
            34 => self.delegated_credential(at, end),
            15 => {
                self.put_u8("tls.handshake.extension.heartbeat.mode", at)?;
                Ok(at + 1)
            }
            16 => self.alpn(at, end, msg),
            17513 if client => self.alps(at, end),
            17613 if client && self.compat.is_46() => self.alps(at, end),
            17613 if !self.compat.is_46() => self.unknown(at, end),
            18 if answer => self.timestamps(at, end),
            21 => {
                self.put_bytes("tls.handshake.extensions_padding_data", at, end - at)?;
                Ok(end)
            }
            24 if matches!(msg, In::ClientHello | In::ServerHello) => self.token_binding(at, end),
            27 if asks => self.compress_algorithms(at, end),
            28 => {
                self.put_u16("tls.record_size_limit", at)?;
                Ok(at + 2)
            }
            35 => {
                self.put_bytes("tls.handshake.extensions.session_ticket", at, end - at)?;
                Ok(end)
            }
            41 if client => self.offered_keys(at, end),
            41 if msg == In::ServerHello => {
                self.put_u16("tls.handshake.extensions.psk.identity.selected", at)?;
                Ok(at + 2)
            }
            42 if client => {
                self.st.set_v13();
                Ok(at)
            }
            42 if msg == In::Ticket => {
                self.put_u32("tls.early_data.max_early_data_size", at)?;
                Ok(at + 4)
            }
            43 if client => self.supported_versions(at, end),
            43 if matches!(msg, In::ServerHello | In::HelloRetry) => {
                self.put_hex16("tls.handshake.extensions.supported_version", at)?;
                Ok(at + 2)
            }
            44 => {
                let len = "tls.handshake.extensions.cookie_len";
                let Some((s, e)) = self.vector(len, at, end, Bounds(2, 1, 0xffff))? else {
                    return Ok(end);
                };
                self.put_bytes("tls.handshake.extensions.cookie", s, e - s)?;
                Ok(e)
            }
            45 => {
                let len = "tls.extension.psk_ke_modes_length";
                let Some((s, e)) = self.vector(len, at, end, Bounds(1, 1, 0xff))? else {
                    return Ok(end);
                };
                for i in s..e {
                    self.put_u8("tls.extension.psk_ke_mode", i)?;
                }
                Ok(e)
            }
            47 => self.names(at, end),
            48 => self.oid_filters(at, end),
            // (40 in the drafts)
            40 | 51 => self.key_share(at, end, msg),
            13172 => self.next_protocols(at, end),
            64768 if self.compat.is_46() => self.outer_extensions(at, end),
            65037 => self.encrypted_hello(at, end, msg),
            65281 => {
                let len = "tls.handshake.extensions_reneg_info_len";
                let Some((s, e)) = self.vector(len, at, end, Bounds(1, 0, 0xff))? else {
                    return Ok(end);
                };
                if e > s {
                    self.put_bytes("tls.handshake.extensions_reneg_info", s, e - s)?;
                }
                Ok(e)
            }
            65486 if client => self.encrypted_server_name(at, end),
            // Known by name, and with nothing to show in this message.
            0 | 5 | 9 | 14 | 17..=20 | 22..=24 | 27 | 41..=43 | 46 | 49 | 53 | 54 | 65486 => Ok(at),
            // (the settings of a server are not shown; QUIC's parameters, 57 and 65445, have fields
            // that are not read here)
            17513 | 17613 | 57 | 65445 => Ok(end),
            _ => self.unknown(at, end),
        }
    }

    /// An extension nobody reads, GREASE included: its bytes.
    fn unknown(&mut self, at: usize, end: usize) -> Read<usize> {
        self.put_bytes("tls.handshake.extension.data", at, end - at)?;
        Ok(end)
    }

    /// RFC 6066 `server_name`: a list of (type, length, name).
    fn server_name(&mut self, at: usize, end: usize) -> Read<usize> {
        if at == end {
            return Ok(at);
        }
        let len = "tls.handshake.extensions_server_name_list_len";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 1, 0xffff))? else {
            return Ok(end);
        };
        while at < stop {
            self.put_u8("tls.handshake.extensions_server_name_type", at)?;
            let len = "tls.handshake.extensions_server_name_len";
            let Some((s, e)) = self.vector(len, at + 1, stop, Bounds(2, 1, 0xffff))? else {
                return Ok(stop);
            };
            self.put_str("tls.handshake.extensions_server_name", s, e - s)?;
            at = e;
        }
        Ok(at)
    }

    /// RFC 6066 section 6: the authorities the client knows (shown from tshark 4.6).
    fn trusted_ca_keys(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.handshake.trusted_ca.keys_length";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 0, 0xffff))? else {
            return Ok(end);
        };
        if at < stop {
            self.node("tls.handshake.trusted_ca.keys");
        }
        while at < stop {
            self.node("tls.handshake.trusted_ca.key");
            let ty = self.put_u8("tls.handshake.trusted_ca.key_type", at)?;
            at += 1;
            match ty {
                1 | 3 => {
                    self.put_bytes("tls.handshake.trusted_ca.key_hash", at, 20)?;
                    at += 20;
                }
                2 => {
                    let len = "tls.handshake.trusted_ca.key_dname_len";
                    let Some((s, e)) = self.vector(len, at, stop, Bounds(2, 1, 0xffff))? else {
                        return Ok(stop);
                    };
                    self.authority("tls.handshake.trusted_ca.key_dname", s, e)?;
                    at = e;
                }
                _ => {}
            }
        }
        self.finish(at, stop);
        Ok(stop)
    }

    /// RFC 6066 section 8 and RFC 6961: a request for the status of the certificate.
    fn status_request(&mut self, at: usize, end: usize, second: bool) -> Read<usize> {
        let ty = self.put_u8("tls.handshake.extensions_status_request_type", at)?;
        let mut at = at + 1;
        if second {
            self.put_u16("tls.handshake.extensions_status_request_len", at)?;
            at += 2;
        }
        if !matches!(ty, 1 | 2) {
            return Ok(at);
        }
        for name in [
            "tls.handshake.extensions_status_request_responder_ids_len",
            "tls.handshake.extensions_status_request_exts_len",
        ] {
            let Some((s, e)) = self.vector(name, at, end, Bounds(2, 0, 0xffff))? else {
                return Ok(end);
            };
            if e > s {
                self.node("tls.handshake.status_request.undecoded");
            }
            at = e;
        }
        Ok(at)
    }

    fn status_request_v2(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.handshake.extensions_status_request_list_len";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 1, 0xffff))? else {
            return Ok(end);
        };
        while at < stop {
            at = self.status_request(at, stop, true)?;
        }
        Ok(at)
    }

    /// The certificate status of the server, in a message of its own or in an extension.
    fn status_answer(&mut self, at: usize, end: usize) -> Read<usize> {
        let ty = self.put_u8("tls.handshake.extensions_status_request_type", at)?;
        let mut at = at + 1;
        let stop = match ty {
            1 => return self.ocsp_response(at, end),
            2 => {
                let len = "tls.handshake.ocsp_response_list_len";
                let Some((s, e)) = self.vector(len, at, end, Bounds(3, 1, 0xff_ffff))? else {
                    return Ok(end);
                };
                at = s;
                e
            }
            _ => return Ok(at),
        };
        while at < stop {
            at = self.ocsp_response(at, stop)?;
        }
        Ok(at)
    }

    fn ocsp_response(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.handshake.ocsp_response_len";
        let Some((s, e)) = self.vector(len, at, end, Bounds(3, 1, 0xff_ffff))? else {
            return Ok(end);
        };
        self.tree(s, e, Structure::Response)?;
        Ok(e)
    }

    /// RFC 6091 and 7250: the certificate types a client takes.
    fn cert_types(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = usize::from(self.put_u8("tls.handshake.cert_type.types_len", at)?);
        let at = at + 1;
        if len > end.saturating_sub(at) {
            return Ok(end);
        }
        if len > 0 {
            self.node("tls.handshake.cert_type.types");
        }
        for i in at..at + len {
            let t = self.u8(i)?;
            self.out
                .put("tls.handshake.cert_type.type", || format!("0x{t:02x}"));
        }
        Ok(at + len)
    }

    /// Where some lists end: up to 4.6.9 with the extension, whatever the length of the list says.
    fn list_end(&self, stop: usize, extension: usize) -> usize {
        if self.compat == Compat::V46 {
            stop
        } else {
            extension
        }
    }

    /// RFC 8446 `supported_groups`.
    fn supported_groups(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.handshake.extensions_supported_groups_length";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 2, 0xffff))? else {
            return Ok(end);
        };
        self.node("tls.handshake.extensions_supported_groups");
        let last = self.list_end(stop, end);
        let groups = self.numbers(at, last);
        if let Some(h) = &mut self.hello {
            h.groups.push(groups);
        }
        while at + 2 <= last {
            self.put_hex16("tls.handshake.extensions_supported_group", at)?;
            at += 2;
        }
        self.finish(at, stop);
        Ok(stop)
    }

    /// RFC 8422 `ec_point_formats`.
    fn point_formats(&mut self, at: usize) -> Read<usize> {
        let len = "tls.handshake.extensions_ec_point_formats_length";
        // (the length is not compared with the size of the extension)
        let stop = at + 1 + usize::from(self.put_u8(len, at)?);
        self.node("tls.handshake.extensions_ec_point_formats");
        for i in at + 1..stop {
            self.put_u8("tls.handshake.extensions_ec_point_format", i)?;
        }
        let formats = self.slice(at + 1, stop - at - 1)?;
        if let Some(h) = &mut self.hello {
            h.formats.push(formats.to_vec());
        }
        Ok(stop)
    }

    /// A signature scheme: the value, then its hash and signature halves.
    fn signature_scheme(&mut self, at: usize) -> Read<()> {
        let (hash, sig) = (self.u8(at)?, self.u8(at + 1)?);
        self.out.put("tls.handshake.sig_hash_alg", || {
            format!("0x{hash:02x}{sig:02x}")
        });
        self.out
            .put("tls.handshake.sig_hash_hash", || hash.to_string());
        self.out
            .put("tls.handshake.sig_hash_sig", || sig.to_string());
        Ok(())
    }

    /// A list of signature schemes: an extension, or part of a `CertificateRequest`.
    fn signature_algorithms(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.handshake.sig_hash_alg_len";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 2, 0xffff))? else {
            return Ok(end);
        };
        self.node("tls.handshake.sig_hash_algs");
        while at + 2 <= stop {
            self.signature_scheme(at)?;
            at += 2;
        }
        self.finish(at, stop);
        Ok(stop)
    }

    /// RFC 9345: the credential of a server or client.
    fn delegated_credential(&mut self, at: usize, end: usize) -> Read<usize> {
        self.put_u32("tls.handshake.cred.valid_time", at)?;
        self.signature_scheme(at + 4)?;
        let len = "tls.handshake.cred.pubkey_len";
        let bounds = Bounds(3, 1, 0xff_ffff);
        let Some((s, e)) = self.vector(len, at + 6, end, bounds)? else {
            return Ok(end);
        };
        self.put_bytes("tls.handshake.cred.pubkey", s, e - s)?;
        self.signature_scheme(e)?;
        let len = "tls.handshake.cred.signature_len";
        let Some((s, e)) = self.vector(len, e + 2, end, Bounds(2, 1, 0xffff))? else {
            return Ok(end);
        };
        self.put_bytes("tls.handshake.cred.signature", s, e - s)?;
        Ok(e)
    }

    /// RFC 7301: a list of protocol names. A server names the one it chose.
    fn alpn(&mut self, at: usize, end: usize, msg: In) -> Read<usize> {
        let len = "tls.handshake.extensions_alpn_len";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 2, 0xffff))? else {
            return Ok(end);
        };
        self.node("tls.handshake.extensions_alpn_list");
        while at < stop {
            let len = "tls.handshake.extensions_alpn_str_len";
            let Some((s, e)) = self.vector(len, at, stop, Bounds(1, 1, 0xff))? else {
                return Ok(stop);
            };
            self.put_str("tls.handshake.extensions_alpn_str", s, e - s)?;
            let name = self.slice(s, e - s)?;
            if matches!(msg, In::ServerHello | In::Encrypted) {
                self.st.chose_protocol(name);
            }
            if let Some(h) = self.hello.as_mut().filter(|h| h.alpn.is_none()) {
                h.alpn = Some(name.to_vec());
            }
            at = e;
        }
        Ok(at)
    }

    /// The `application_settings` extension of a client: the protocols it has settings for.
    fn alps(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.handshake.extensions_alps_len";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 2, 0xffff))? else {
            return Ok(end);
        };
        self.node("tls.handshake.extensions_alps_alpn_list");
        while at < stop {
            let len = "tls.handshake.extensions_alps_alpn_str_len";
            let Some((s, e)) = self.vector(len, at, stop, Bounds(1, 1, 0xff))? else {
                return Ok(stop);
            };
            self.put_str("tls.handshake.extensions_alps_alpn_str", s, e - s)?;
            at = e;
        }
        Ok(at)
    }

    /// The protocols of a server that speaks Next Protocol Negotiation.
    fn next_protocols(&mut self, mut at: usize, end: usize) -> Read<usize> {
        while at < end {
            let len = "tls.handshake.extensions_npn_str_len";
            let Some((s, e)) = self.vector(len, at, end, Bounds(1, 1, 0xff))? else {
                return Ok(end);
            };
            self.put_str("tls.handshake.extensions_npn", s, e - s)?;
            at = e;
        }
        Ok(at)
    }

    /// RFC 6962: signed certificate timestamps.
    fn timestamps(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.sct.scts_length";
        let Some((mut at, _)) = self.vector(len, at, end, Bounds(2, 1, 0xffff))? else {
            return Ok(end);
        };
        // (up to the end of the extension, whatever the length of the list says)
        while at < end {
            let len = "tls.sct.sct_length";
            let Some((s, e)) = self.vector(len, at, end, Bounds(2, 1, 0xffff))? else {
                return Ok(end);
            };
            let past = self.timestamp(s, e)?;
            self.finish(past, e);
            at = e;
        }
        Ok(at)
    }

    fn timestamp(&mut self, at: usize, end: usize) -> Read<usize> {
        let version = self.put_u8("tls.sct.sct_version", at)?;
        if version != 0 {
            return Ok(at + 1);
        }
        self.put_bytes("tls.sct.sct_logid", at + 1, 32)?;
        let ms = u64::from(self.u32(at + 33)?) << 32 | u64::from(self.u32(at + 37)?);
        let iso = self.compat.is_46();
        self.out.put("tls.sct.sct_timestamp", || millis(ms, iso));
        let len = "tls.sct.sct_extensions_length";
        let Some((s, e)) = self.vector(len, at + 41, end, Bounds(2, 0, 0xffff))? else {
            return Ok(end);
        };
        if e > s {
            self.node("tls.sct.sct_extensions");
        }
        self.signature_scheme(e)?;
        let len = "tls.sct.sct_signature_length";
        let Some((s, e)) = self.vector(len, e + 2, end, Bounds(2, 0, 0xffff))? else {
            return Ok(end);
        };
        self.put_bytes("tls.sct.sct_signature", s, e - s)?;
        Ok(e)
    }

    /// RFC 8472 token binding: the version and the key parameters.
    fn token_binding(&mut self, at: usize, end: usize) -> Read<usize> {
        for (i, name) in [
            "tls.token_binding.version_major",
            "tls.token_binding.version_minor",
        ]
        .into_iter()
        .enumerate()
        {
            let v = self.u8(at + i)?;
            self.out.put(name, || format!("0x{v:02x}"));
        }
        let len = "tls.token_binding.key_parameters_length";
        let Some((at, stop)) = self.vector(len, at + 2, end, Bounds(1, 1, 0xff))? else {
            return Ok(end);
        };
        self.node("tls.token_binding.key_parameters");
        for i in at..stop {
            self.put_u8("tls.token_binding.key_parameter", i)?;
        }
        Ok(stop)
    }

    /// RFC 8879: the compression a peer can undo.
    fn compress_algorithms(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.compress_certificate.algorithms_length";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(1, 1, 254))? else {
            return Ok(end);
        };
        while at < stop {
            self.put_u16("tls.compress_certificate.algorithm", at)?;
            at += 2;
        }
        Ok(at)
    }

    /// RFC 8446 `supported_versions` of a client.
    fn supported_versions(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.handshake.extensions.supported_versions_len";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(1, 2, 254))? else {
            return Ok(end);
        };
        let versions = self.numbers(at, stop);
        if let Some(h) = &mut self.hello {
            h.versions = versions;
        }
        while at + 2 <= stop {
            self.put_hex16("tls.handshake.extensions.supported_version", at)?;
            at += 2;
        }
        self.finish(at, stop);
        Ok(stop)
    }

    /// RFC 8446 `pre_shared_key` of a client: identities and binders.
    fn offered_keys(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.handshake.extensions.psk.identities.length";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 7, 0xffff))? else {
            return Ok(end);
        };
        while at < stop {
            let len = "tls.handshake.extensions.psk.identity.identity_length";
            let Some((s, e)) = self.vector(len, at, stop, Bounds(2, 1, 0xffff))? else {
                return Ok(stop);
            };
            self.put_bytes("tls.handshake.extensions.psk.identity.identity", s, e - s)?;
            self.put_u32(
                "tls.handshake.extensions.psk.identity.obfuscated_ticket_age",
                e,
            )?;
            at = e + 4;
        }
        self.finish(at, stop);
        let len = "tls.handshake.extensions.psk.binders_len";
        let Some((mut at, stop)) = self.vector(len, stop, end, Bounds(2, 33, 0xffff))? else {
            return Ok(end);
        };
        self.node("tls.handshake.extensions.psk.binders");
        if !self.compat.is_46() {
            return Ok(stop);
        }
        while at < stop {
            self.node("tls.handshake.extensions.psk.binder");
            let len = "tls.handshake.extensions.psk.binder.binder_length";
            let Some((s, e)) = self.vector(len, at, stop, Bounds(1, 32, 0xff))? else {
                return Ok(stop);
            };
            self.put_bytes("tls.handshake.extensions.psk.binder.binder", s, e - s)?;
            at = e;
        }
        Ok(at)
    }

    /// RFC 8446 `key_share`: a list of entries in a `ClientHello`, one entry in a `ServerHello`,
    /// only the selected group in a `HelloRetryRequest`.
    fn key_share(&mut self, at: usize, end: usize, msg: In) -> Read<usize> {
        match msg {
            In::ClientHello | In::ServerHello if at >= end => Ok(end),
            In::ClientHello => {
                let len = "tls.handshake.extensions_key_share_client_length";
                let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 0, 0xffff))? else {
                    return Ok(end);
                };
                while at + 4 <= stop {
                    match self.share(at, stop)? {
                        Some(next) => at = next,
                        None => return Ok(stop),
                    }
                }
                self.finish(at, stop);
                Ok(stop)
            }
            In::ServerHello => Ok(self.share(at, end)?.unwrap_or(end)),
            In::HelloRetry => {
                self.put_u16("tls.handshake.extensions_key_share_selected_group", at)?;
                Ok(at + 2)
            }
            _ => Ok(at),
        }
    }

    fn share(&mut self, at: usize, end: usize) -> Read<Option<usize>> {
        if self.compat.is_40_or_42() {
            // (the group and the length are read before the group is shown)
            self.slice(at, 4)?;
        }
        self.put_u16("tls.handshake.extensions_key_share_group", at)?;
        let len = "tls.handshake.extensions_key_share_key_exchange_length";
        let Some((s, e)) = self.vector(len, at + 2, end, Bounds(2, 1, 0xffff))? else {
            return Ok(None);
        };
        self.put_bytes("tls.handshake.extensions_key_share_key_exchange", s, e - s)?;
        Ok(Some(e))
    }

    /// RFC 8446 `oid_filters`.
    fn oid_filters(&mut self, at: usize, end: usize) -> Read<usize> {
        // (the length has the name of another list's length in tshark)
        let len = "tls.extension.psk_ke_modes_length";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 0, 0xffff))? else {
            return Ok(end);
        };
        while at < stop {
            let len = "tls.extension.oid_filters.oid_length";
            let Some((_, e)) = self.vector(len, at, stop, Bounds(1, 1, 0xff))? else {
                return Ok(stop);
            };
            let len = "tls.extension.oid_filters.values_length";
            let Some((_, e)) = self.vector(len, e, stop, Bounds(2, 0, 0xffff))? else {
                return Ok(stop);
            };
            at = e;
        }
        Ok(at)
    }

    /// The `ech_outer_extensions` of an inner hello (shown from tshark 4.6). The types are read up
    /// to the end of the extension, whatever the length of the list says.
    fn outer_extensions(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.handshake.extensions_ech_outer_extensions_length";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(1, 2, 255))? else {
            return Ok(end);
        };
        self.node("tls.handshake.extensions_ech_outer_extensions");
        let last = self.list_end(stop, end);
        while at + 2 <= last {
            self.put_u16("tls.handshake.extension.type", at)?;
            at += 2;
        }
        self.finish(at, stop);
        Ok(stop)
    }

    /// `encrypted_client_hello`: the outer hello, the confirmation of a retry, or the
    /// configurations a server offers.
    fn encrypted_hello(&mut self, at: usize, end: usize, msg: In) -> Read<usize> {
        match msg {
            In::ClientHello => {
                if self.put_u8("tls.ech.client_hello_type", at)? != 0 {
                    return Ok(at + 1);
                }
                self.cipher_suite(at + 1)?;
                self.put_u8("tls.ech.config_id", at + 5)?;
                let len = usize::from(self.put_u16("tls.ech.enc_length", at + 6)?);
                let mut at = at + 8;
                self.put_bytes("tls.ech.enc", at, len)?;
                at += len;
                let len = usize::from(self.put_u16("tls.ech.payload_length", at)?);
                self.put_bytes("tls.ech.payload", at + 2, len)?;
                Ok(at + 2 + len)
            }
            In::HelloRetry => {
                self.put_bytes("tls.ech.confirmation", at, 8)?;
                Ok(at + 8)
            }
            In::Encrypted => {
                self.node("tls.ech.retry_configs");
                self.ech_configs(at, end)
            }
            _ => Ok(at),
        }
    }

    /// Encrypted SNI, the first drafts of what became ECH.
    fn encrypted_server_name(&mut self, at: usize, end: usize) -> Read<usize> {
        self.put_hex16("tls.esni.suite", at)?;
        let mut at = self.share(at + 2, end)?.unwrap_or(end);
        for (len, value) in [
            ("tls.esni.record_digest_length", "tls.esni.record_digest"),
            ("tls.esni.encrypted_sni_length", "tls.esni.encrypted_sni"),
        ] {
            let Some((s, e)) = self.vector(len, at, end, Bounds(2, 0, 0xffff))? else {
                return Ok(end);
            };
            if e > s {
                self.put_bytes(value, s, e - s)?;
            }
            at = e;
        }
        Ok(at)
    }

    fn cipher_suite(&mut self, at: usize) -> Read<()> {
        self.node("tls.ech.hpke.keyconfig.cipher_suite");
        self.put_u16("tls.ech.hpke.keyconfig.cipher_suite.kdf_id", at)?;
        self.put_u16("tls.ech.hpke.keyconfig.cipher_suite.aead_id", at + 2)?;
        Ok(())
    }

    /// A list of configurations (RFC 9849, section 4). The list has to fit in what holds it; the
    /// length of a configuration only tells where the next one starts.
    fn ech_configs(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.ech.echconfiglist_length";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 1, 0xffff))? else {
            return Ok(end);
        };
        let bounded = self.compat == Compat::V46;
        while at < stop {
            if self.out.full() {
                self.reach.set(usize::MAX);
                return Err(Cut);
            }
            self.u8(at)?;
            self.node("tls.ech.echconfig");
            let version = self.put_hex16("tls.ech.echconfig.version", at)?;
            let len = usize::from(self.put_u16("tls.ech.echconfig.length", at + 2)?);
            let next = at + 4 + len;
            if version == 0xfe0d {
                // (the vectors inside are checked against the configuration from 4.6.10 on)
                self.ech_config(at + 4, if bounded { next.min(end) } else { end })?;
            } else {
                self.node("tls.ech_echconfig_invalid_version");
            }
            at = next;
        }
        // The bytes behind the list that its last configuration claims are marked. Releases before
        // 4.6.10 want them all there, 4.2 before it marks them.
        let lost = at > stop && at > self.d.len() && !bounded;
        if !(lost && stop > self.d.len() && self.compat.is_40_or_42()) {
            self.finish(at, stop);
        }
        if lost {
            return Err(self.cut(stop, at - stop));
        }
        Ok(stop)
    }

    /// What a configuration holds. The public key and the name are read whatever the length of the
    /// configuration says, and a vector that does not fit takes the rest of it.
    fn ech_config(&mut self, at: usize, end: usize) -> Read<()> {
        self.u8(at)?;
        self.node("tls.ech.hpke.keyconfig");
        self.put_u8("tls.ech.hpke.keyconfig.config_id", at)?;
        self.put_u16("tls.ech.hpke.keyconfig.kem_id", at + 1)?;
        let len = usize::from(self.put_u16("tls.ech.hpke.keyconfig.public_key_length", at + 3)?);
        self.put_bytes("tls.ech.hpke.keyconfig.public_key", at + 5, len)?;
        let name = "tls.ech.hpke.keyconfig.cipher_suites_length";
        let suites = self.vector(name, at + 5 + len, end, Bounds(2, 4, 0xfffc))?;
        if let Some((mut s, e)) = suites {
            self.node("tls.ech.hpke.keyconfig.cipher_suites");
            while e - s >= 4 {
                self.cipher_suite(s)?;
                s += 4;
            }
            self.finish(s, e);
        }
        let at = suites.map_or(end, |(_, e)| e);
        self.put_u8("tls.ech.echconfigcontents.maximum_name_length", at)?;
        let name = "tls.ech.echconfigcontents.public_name_length";
        let len = usize::from(self.put_u8(name, at + 1)?);
        self.put_str("tls.ech.echconfigcontents.public_name", at + 2, len)?;
        let name = "tls.ech.echconfigcontents.extensions_length";
        if let Some((s, e)) = self.vector(name, at + 2 + len, end, Bounds(2, 0, 0xffff))? {
            if e > s {
                self.put_bytes("tls.ech.echconfigcontents.extensions", s, e - s)?;
            }
        }
        Ok(())
    }

    // ---- the other messages

    fn new_session_ticket(&mut self, start: usize, end: usize) -> Read<()> {
        self.whole(end, true)?;
        self.put_u32("tls.handshake.session_ticket_lifetime_hint", start)?;
        let mut at = start + 4;
        let v13 = self.st.is_v13();
        if v13 {
            self.put_u32("tls.handshake.session_ticket_age_add", at)?;
            let len = "tls.handshake.session_ticket_nonce_length";
            let Some((s, e)) = self.vector(len, at + 4, end, Bounds(1, 0, 0xff))? else {
                return Ok(());
            };
            if e > s {
                self.put_bytes("tls.handshake.session_ticket_nonce", s, e - s)?;
            }
            at = e;
        }
        let len = "tls.handshake.session_ticket_length";
        let Some((s, e)) = self.vector(len, at, end, Bounds(2, 0, 0xffff))? else {
            return Ok(());
        };
        self.put_bytes("tls.handshake.session_ticket", s, e - s)?;
        if v13 {
            self.extension_list(e, end, In::Ticket)?;
        }
        Ok(())
    }

    /// The Certificate message: the length and the DER bytes of every certificate, and in TLS 1.3
    /// the request context and the extensions of each.
    fn certificates(&mut self, start: usize, end: usize) -> Read<()> {
        let v13 = self.st.is_v13();
        let at = if v13 {
            match self.request_context(start, end)? {
                Some(at) => at,
                None => return Ok(()),
            }
        } else {
            start
        };
        let len = "tls.handshake.certificates_length";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(3, 0, 0xff_ffff))? else {
            return Ok(());
        };
        if at < stop {
            self.node("tls.handshake.certificates");
        }
        while at < stop {
            let len = "tls.handshake.certificate_length";
            let Some((s, e)) = self.vector(len, at, stop, Bounds(3, 1, 0xff_ffff))? else {
                return Ok(());
            };
            // The bytes are those of the DER element there, whatever the length before it says.
            let (der, whole) = Der::element(self.d, s, e, &mut self.st.over).ok_or(Cut)?;
            self.out
                .put("tls.handshake.certificate", || bytes(der.bytes()));
            if whole && self.reads_trees() {
                self.certificate(der)?;
            } else if whole {
                self.check(der, Structure::Certificate)?;
            }
            at = e;
            if v13 {
                at = self.extension_list(at, stop, In::Certificate)?;
            }
        }
        Ok(())
    }

    /// Whether the DER structures are read into the fields of certificates: only if one is asked for.
    fn reads_trees(&self) -> bool {
        !self.st.alone && self.out.wants_certificates()
    }

    /// Reads the DER element at the start of an entry from `at` to `end`, emitting its fields
    /// when requested or checking that it does not cut the frame short.
    fn tree(&mut self, at: usize, end: usize, what: Structure) -> Read<()> {
        let (der, whole) = Der::element(self.d, at, end, &mut self.st.over).ok_or(Cut)?;
        match whole {
            true if self.reads_trees() => self.show(der, what),
            true => self.check(der, what),
            false => Ok(()),
        }
    }

    /// Checks whether the DER structure can be read so later handshake messages stop in the same
    /// place regardless of which fields are requested.
    fn check(&mut self, der: Der<'_>, what: Structure) -> Read<()> {
        let mut nothing = Sink::Nothing;
        if Tree::new(&mut nothing, self.compat, timestamp_list).read(what, der) {
            Ok(())
        } else {
            Err(Cut)
        }
    }

    fn certificate(&mut self, der: Der<'_>) -> Read<()> {
        if self.out.reads_later() {
            // (the bytes behind it that a damaged one reaches would not be there later)
            let reach = Cell::new(0);
            let mut nothing = Sink::Nothing;
            let read = Tree::new(&mut nothing, self.compat, timestamp_list)
                .read(Structure::Certificate, der.watched(&reach));
            if der.holds(reach.get()) {
                self.out.put(LATER, String::new);
                return if read { Ok(()) } else { Err(Cut) };
            }
        }
        self.show(der, Structure::Certificate)
    }

    fn show(&mut self, der: Der<'_>, what: Structure) -> Read<()> {
        if Tree::new(self.out, self.compat, timestamp_list).read(what, der) {
            Ok(())
        } else {
            Err(Cut)
        }
    }

    fn request_context(&mut self, at: usize, end: usize) -> Read<Option<usize>> {
        let len = "tls.handshake.certificate_request_context_length";
        let Some((s, e)) = self.vector(len, at, end, Bounds(1, 0, 0xff))? else {
            return Ok(None);
        };
        if e > s {
            self.put_bytes("tls.handshake.certificate_request_context", s, e - s)?;
        }
        Ok(Some(e))
    }

    fn certificate_request(&mut self, start: usize, end: usize) -> Read<()> {
        if self.st.is_v13() {
            if let Some(at) = self.request_context(start, end)? {
                self.extension_list(at, end, In::CertRequest)?;
            }
            return Ok(());
        }
        let len = "tls.handshake.cert_types_count";
        let Some((s, mut at)) = self.vector(len, start, end, Bounds(1, 1, 0xff))? else {
            return Ok(());
        };
        self.node("tls.handshake.cert_types");
        for i in s..at {
            self.put_u8("tls.handshake.cert_type", i)?;
        }
        if self.st.signs_with_scheme() {
            at = self.signature_algorithms(at, end)?;
        }
        self.names(at, end)?;
        Ok(())
    }

    /// The distinguished names of certificate authorities.
    fn names(&mut self, at: usize, end: usize) -> Read<usize> {
        let len = "tls.handshake.dnames_len";
        let Some((mut at, stop)) = self.vector(len, at, end, Bounds(2, 0, 0xffff))? else {
            return Ok(end);
        };
        if at < stop {
            self.node("tls.handshake.dnames");
        }
        while at < stop {
            let len = "tls.handshake.dname_len";
            let Some((s, e)) = self.vector(len, at, stop, Bounds(2, 1, 0xffff))? else {
                return Ok(stop);
            };
            if e > self.d.len() {
                self.u16(s)?; // (the header of the name)
            }
            self.authority("tls.handshake.dname", s, e)?;
            at = e;
        }
        Ok(at)
    }

    /// The name of a certificate authority. An empty one is malformed, and what follows is read.
    fn authority(&mut self, name: &'static str, at: usize, end: usize) -> Read<()> {
        if at == end {
            self.out.malformed();
            return Ok(());
        }
        self.node(name);
        self.tree(at, end, Structure::Authority)
    }

    /// A length of `width` bytes and its value: a part of the key exchange messages. The end of
    /// the message is not looked at.
    fn part(
        &mut self,
        (len, value): (&'static str, &'static str),
        width: usize,
        at: usize,
    ) -> Read<usize> {
        let n = if width == 1 {
            usize::from(self.put_u8(len, at)?)
        } else {
            usize::from(self.put_u16(len, at)?)
        };
        self.put_bytes(value, at + width, n)?;
        Ok(at + width + n)
    }

    /// A signature with its length, which is checked.
    fn signed(
        &mut self,
        (len, value): (&'static str, &'static str),
        at: usize,
        end: usize,
    ) -> Read<()> {
        if let Some((s, e)) = self.vector(len, at, end, Bounds(2, 0, 0xffff))? {
            self.put_bytes(value, s, e - s)?;
        }
        Ok(())
    }

    fn signature(&mut self, at: usize, end: usize) -> Read<()> {
        let at = if self.st.signs_with_scheme() {
            self.signature_scheme(at)?;
            at + 2
        } else {
            at
        };
        let names = ("tls.handshake.sig_len", "tls.handshake.sig");
        self.signed(names, at, end)
    }

    /// RFC 8422: a named curve and the server's point.
    fn ecdhe_params(&mut self, at: usize, end: usize) -> Read<Option<usize>> {
        let ty = self.u8(at)?;
        self.out
            .put("tls.handshake.server_curve_type", || format!("0x{ty:02x}"));
        if ty != 3 {
            return Ok(None);
        }
        self.put_hex16("tls.handshake.server_named_curve", at + 1)?;
        // (from there on the reads go by the lengths alone, past the end of the message too)
        if at + 3 >= end {
            return Ok(None);
        }
        let names = (
            "tls.handshake.server_point_len",
            "tls.handshake.server_point",
        );
        self.part(names, 1, at + 3).map(Some)
    }

    /// Lengths and values one after the other, all of two length bytes.
    fn parts(&mut self, names: &[(&'static str, &'static str)], mut at: usize) -> Read<usize> {
        for &pair in names {
            at = self.part(pair, 2, at)?;
        }
        Ok(at)
    }

    fn dhe_params(&mut self, at: usize) -> Read<usize> {
        const NAMES: [(&str, &str); 3] = [
            ("tls.handshake.p_len", "tls.handshake.p"),
            ("tls.handshake.g_len", "tls.handshake.g"),
            ("tls.handshake.ys_len", "tls.handshake.ys"),
        ];
        self.parts(&NAMES, at)
    }

    /// The hint of a pre-shared key. 4.2 shows it only when nothing follows.
    fn psk_hint(&mut self, at: usize, end: usize) -> Read<Option<usize>> {
        if self.compat.is_40_or_42() && at + 2 + usize::from(self.u16(at)?) != end {
            return Ok(None);
        }
        self.whole(end, true)?;
        let names = ("tls.handshake.hint_len", "tls.handshake.hint");
        self.part(names, 2, at).map(Some)
    }

    fn server_key_exchange(&mut self, start: usize, end: usize) -> Read<()> {
        const RSA: [(&str, &str); 2] = [
            ("tls.handshake.modulus_len", "tls.handshake.modulus"),
            ("tls.handshake.exponent_len", "tls.handshake.exponent"),
        ];
        let old = self.compat.is_40_or_42();
        let kind = kex(self.st.suite);
        match kind {
            Kex::Ecdhe | Kex::Dhe(_) | Kex::Rsa | Kex::Sm2 => self.whole(end, true)?,
            Kex::Other => self.whole(end, false)?,
            _ => {}
        }
        match kind {
            Kex::Ecdhe => {
                if let Some(at) = self.ecdhe_params(start, end)? {
                    self.signature(at, end)?;
                }
            }
            Kex::Dhe(signed) => {
                let at = self.dhe_params(start)?;
                if signed {
                    self.signature(at, end)?;
                }
            }
            Kex::Rsa => {
                let at = self.parts(&RSA, start)?;
                self.signature(at, end)?;
            }
            Kex::Sm2 => self.signature(start, end)?,
            Kex::Psk | Kex::PskRsa => {
                self.psk_hint(start, end)?;
            }
            Kex::PskDhe if !old => {
                if let Some(at) = self.psk_hint(start, end)? {
                    self.dhe_params(at)?;
                }
            }
            Kex::PskEcdhe if !old => {
                if let Some(at) = self.psk_hint(start, end)? {
                    self.ecdhe_params(at, end)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn client_key_exchange(&mut self, start: usize, end: usize) -> Read<()> {
        let kind = kex(self.st.suite);
        self.whole(end, kind != Kex::Other)?;
        // 4.2 does not read the messages of the two mixed exchanges.
        if self.compat.is_40_or_42() && matches!(kind, Kex::PskDhe | Kex::PskEcdhe) {
            return Ok(());
        }
        let mut at = start;
        if matches!(kind, Kex::Psk | Kex::PskRsa | Kex::PskDhe | Kex::PskEcdhe) {
            let names = ("tls.handshake.identity_len", "tls.handshake.identity");
            at = self.part(names, 2, start)?;
        }
        match kind {
            Kex::Ecdhe | Kex::PskEcdhe => {
                let names = (
                    "tls.handshake.client_point_len",
                    "tls.handshake.client_point",
                );
                self.part(names, 1, at)?;
            }
            Kex::Dhe(_) | Kex::Dh | Kex::PskDhe => {
                self.part(("tls.handshake.yc_len", "tls.handshake.yc"), 2, at)?;
            }
            Kex::Rsa | Kex::PskRsa | Kex::Sm2 => {
                self.part(("tls.handshake.epms_len", "tls.handshake.epms"), 2, at)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn certificate_verify(&mut self, start: usize, end: usize) -> Read<()> {
        let mut at = start;
        if self.st.signs_with_scheme() || self.st.is_v13() {
            self.signature_scheme(at)?;
            at += 2;
        }
        let names = (
            "tls.handshake.client_cert_vrfy.sig_len",
            "tls.handshake.client_cert_vrfy.sig",
        );
        self.signed(names, at, end)
    }

    /// A Finished in the clear (no cipher was switched on before it).
    fn finished(&mut self, start: usize, end: usize) -> Read<()> {
        if self.compat.is_46() {
            self.put_bytes("tls.handshake.verify_data", start, end - start)
        } else {
            self.node("tls.handshake.verify_data");
            Ok(())
        }
    }

    /// RFC 6066 section 5.
    fn certificate_url(&mut self, start: usize) -> Read<()> {
        self.put_u8("tls.handshake.cert_url_type", start)?;
        let len = usize::from(self.put_u16("tls.handshake.cert_url.url_hash_len", start + 1)?);
        let mut at = start + 3;
        let stop = at + len;
        // (up to 4.6.9 the length counts entries and not bytes)
        let entries = self.compat != Compat::V46;
        let mut read = 0;
        while if entries { read < len } else { at < stop } {
            read += 1;
            let n = usize::from(self.u16(at)?);
            self.node("tls.handshake.cert_url.url_hash");
            self.put_u16("tls.handshake.cert_url.url_len", at)?;
            self.put_str("tls.handshake.cert_url.url", at + 2, n)?;
            at += 2 + n;
            self.u8(at)?;
            self.node("tls.handshake.cert_url.padding");
            self.put_bytes("tls.handshake.cert_url.sha1", at + 1, 20)?;
            at += 21;
        }
        Ok(())
    }

    fn certificate_status(&mut self, start: usize, end: usize) -> Read<()> {
        self.status_answer(start, end)?;
        Ok(())
    }

    /// RFC 8879.
    fn compressed_certificate(&mut self, start: usize, end: usize) -> Read<()> {
        self.put_u16("tls.compress_certificate.algorithm", start)?;
        let size = be24(self.d, start + 2).ok_or(Cut)?;
        self.out
            .put("tls.compress_certificate.uncompressed_length", || {
                size.to_string()
            });
        let len = "tls.compress_certificate.compressed_certificate_message.length";
        let bounds = Bounds(3, 1, 0xff_ffff);
        if let Some((s, e)) = self.vector(len, start + 5, end, bounds)? {
            let name = "tls.compress_certificate.compressed_certificate_message";
            self.put_bytes(name, s, e - s)?;
        }
        Ok(())
    }

    /// The protocol a client chose by Next Protocol Negotiation.
    fn next_protocol(&mut self, start: usize) -> Read<()> {
        let n = usize::from(self.put_u8("tls.handshake.npn_selected_protocol_len", start)?);
        self.put_str("tls.handshake.npn_selected_protocol", start + 1, n)?;
        let at = start + 1 + n;
        let n = usize::from(self.put_u8("tls.handshake.npn_padding_len", at)?);
        self.put_bytes("tls.handshake.npn_padding", at + 1, n)
    }
}

/// The fingerprints of a `ClientHello`.
const CLIENT_PRINTS: [&str; 4] = [
    "tls.handshake.ja3_full",
    "tls.handshake.ja3",
    "tls.handshake.ja4",
    "tls.handshake.ja4_r",
];

/// The fixed random of a `HelloRetryRequest` (RFC 8446 section 4.1.3).
const HELLO_RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The configurations of Encrypted Client Hello in the `ech` parameter of an HTTPS or SVCB record
/// (RFC 9848), which has `at` and `end` in the DNS message `d`: where they end.
pub(crate) fn ech_configs(d: &[u8], (at, end): (usize, usize), f: &mut Fields) -> Option<usize> {
    let (mut st, compat) = (State::default(), f.compat());
    let before = f.is_tls_malformed();
    // Nothing behind the value of the parameter is read, nor behind a message that ends first.
    let value = d.get(..end).unwrap_or(d);
    let mut out = Sink::Frame(f);
    let mut msg = Msg::new(value, &mut st, &mut out, compat);
    let next = msg.ech_configs(at, end).ok();
    let reach = msg.reach.get();
    if f.is_tls_malformed() && !before {
        // (a mark that stays with the fields when the message is put together from segments)
        f.forget_tls_malformed();
        f.malformed_item();
    }
    if next.is_none() {
        if reach > end && end <= f.12 {
            f.exception(false);
        } else {
            f.check((d.len(), f.12), reach);
        }
    }
    next
}

/// Reads the bytes of a certificate into its fields.
pub(crate) fn certificate(d: &[u8], compat: Compat, out: &mut Sink<'_>) {
    if let Some((der, _)) = Der::element(d, 0, d.len(), &mut 0) {
        Tree::new(out, compat, timestamp_list).read(Structure::Certificate, der);
    }
}

/// The signed certificate timestamps inside a certificate.
fn timestamp_list(d: &[u8], compat: Compat, out: &mut Sink<'_>) {
    let mut st = State::default();
    let _ = Msg::new(d, &mut st, out, compat).timestamps(0, d.len());
}

/// Milliseconds since 1970 (RFC 6962) as tshark prints an absolute time.
fn millis(ms: u64, iso: bool) -> String {
    #[allow(clippy::cast_possible_truncation)] // below 1000
    let rest = (ms % 1000) as u32;
    let secs = i64::try_from(ms / 1000).unwrap_or_default();
    let text = utc(secs, rest * 1_000_000, iso);
    match text.strip_suffix("+0000") {
        Some(t) => format!("{t}Z"),
        None => text,
    }
}

/// Where the value of the `supported_versions` extension of the hello from `start` to `end` is.
/// tshark looks for it before it shows the rest: a capture that ends on the way there ends the
/// dissection. A hello that has no room for the extension (six bytes) is not searched.
pub(crate) fn find_versions(
    d: &[u8],
    start: usize,
    end: usize,
    server: bool,
) -> Read<Option<usize>> {
    let u8 = |at: usize| d.get(at).map(|&n| usize::from(n)).ok_or(Cut);
    let u16 = |at: usize| be16(d, at).map(usize::from).ok_or(Cut);
    let mut at = start + 34;
    if start + 46 > end {
        return Ok(None);
    }
    at += 1 + u8(at)?;
    if server {
        at += 3;
    } else {
        if at + 2 > end {
            return Ok(None);
        }
        at += 2 + u16(at)?;
        if at >= end {
            return Ok(None);
        }
        at += 1 + u8(at)?;
    }
    if at + 8 > end {
        return Ok(None);
    }
    // The length of the list does not count here, only the end of the message.
    at += 2;
    while at + 6 <= end {
        let (ty, len) = (u16(at)?, u16(at + 2)?);
        let value = at + 4;
        at = value + len;
        if ty == 43 {
            return Ok((at <= end).then_some(value));
        }
    }
    Ok(None)
}

/// The version of the `supported_versions` extension of a `ServerHello` body.
fn chosen_version(b: &[u8]) -> Option<u16> {
    let value = find_versions(b, 0, b.len(), true).ok().flatten()?;
    let two_bytes = be16(b, value.checked_sub(2)?)? == 2;
    two_bytes.then(|| be16(b, value))?
}

/// The number of the TLS 1.3 draft with this version.
pub(crate) fn draft(version: u16) -> Option<u16> {
    match version {
        0x7f01..=0x7fff => Some(version & 0xff),
        0xfb17 => Some(23),
        0xfb1a => Some(26),
        _ => None,
    }
}
