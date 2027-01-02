//! Evaluation from a partial view of a frame (issue #94).
//!
//! A [`View`] knows some of a frame's dissector fields completely (every value of each of them,
//! or that it has none) and some of its protocol flags. [`eval`] runs the reference tests on
//! those fields and combines the answers with three-valued logic: a test whose fields the view
//! does not hold, or a protocol it does not know, is *unknown*, and a boolean operator returns an
//! answer only when the known operands settle it (`false and unknown` is false, `true or unknown`
//! is true). Whatever it answers is therefore what the reference evaluator answers on the whole
//! frame; `None` means "dissect the frame and ask the reference".

use crate::ast::Expr;
use crate::eval::{Frame, test};

/// What is known about one frame.
pub trait View {
    /// Does the view hold every value of the dissector field `name` (and so also know that the
    /// frame has none, if the frame's field list has no such name)?
    fn covers(&self, name: &str) -> bool;
    /// Whether protocol `name` (as the reference evaluator's [`crate::registry::protocol_present`]
    /// sees it) is present, if the view knows.
    fn protocol(&self, name: &str) -> Option<bool>;
}

pub(crate) fn references(e: &Expr, name: &str) -> bool {
    match e {
        Expr::Always | Expr::Proto(_) => false,
        Expr::Not(x) => references(x, name),
        Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => {
            references(a, name) || references(b, name)
        }
        Expr::Test(t) => {
            let mut found = false;
            t.each_field(&mut |d| found |= d.name == name);
            found
        }
    }
}

fn collect(e: &Expr, out: &mut Vec<&'static str>) {
    match e {
        Expr::Always | Expr::Proto(_) => {}
        Expr::Not(x) => collect(x, out),
        Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => {
            collect(a, out);
            collect(b, out);
        }
        Expr::Test(t) => {
            t.each_field(&mut |d| d.each_dependency(|n| out.push(n)));
        }
    }
}

/// Every field name the expression's tests read, sorted without repeats.
#[must_use]
pub fn field_names(e: &Expr) -> Vec<&'static str> {
    let mut out = Vec::new();
    collect(e, &mut out);
    out.sort_unstable();
    out.dedup();
    out
}

/// What dissecting a frame must produce for an expression to be decided on it (issue #35, lazy
/// dissection): see [`needs`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Needs {
    /// Dissector field names the tests read, sorted without repeats (protocol tests add the
    /// names their answer depends on beyond [`Needs::protocols`]).
    pub fields: Vec<&'static str>,
    /// Protocols tested by bare name: the frame must keep every field of each (`tcp` is true
    /// when the frame has a `tcp.*` field).
    pub protocols: Vec<&'static str>,
    /// Whether an answer can depend on the conversation table: it adds `tcp.stream`,
    /// `tcp.analysis.*` and the like, and takes `http.*` / `dns.*` away from segments that
    /// are retransmissions or parts of a reassembled message.
    pub flows: bool,
    /// The conversation table is needed only for the TCP flags that accurate ECN turns into a
    /// counter ([`oxishark_core::is_ecn_counter_field`]).
    pub only_ecn_counter: bool,
}

fn collect_needs(e: &Expr, out: &mut Needs) {
    match e {
        Expr::Always => {}
        Expr::Not(x) => collect_needs(x, out),
        Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => {
            collect_needs(a, out);
            collect_needs(b, out);
        }
        Expr::Proto(p) => match *p {
            // The certificate names match no frame, so nothing has to be dissected for them.
            "frame" | "x509af" | "x509ce" | "x509if" | "x509sat" | "pkix1explicit"
            | "pkix1implicit" | "pkcs-1" => {}
            // Counts `ip.version` against `ipv6.version`.
            "ip" => out.fields.extend(["ip.version", "ipv6.version"]),
            // The port tells which of the three protocols the `dns.*` fields are.
            "dns" | "mdns" | "llmnr" => {
                out.protocols.push("dns");
                out.fields.extend(["udp.srcport", "udp.dstport"]);
                out.flows = true;
            }
            "ssdp" | "http" => {
                out.protocols.push("http");
                out.fields.extend(["udp.srcport", "udp.dstport"]);
                out.flows = true;
            }
            "tls" => {
                out.protocols.push("tls");
                out.flows = true;
            }
            // The layers of the frame say whether the data is there (the conversations decide it).
            "data" => {
                out.protocols.push("data");
                out.fields.push("frame.protocols");
                out.flows = true;
            }
            // An extension header is a protocol of its own (`ipv6.fraghdr`) whose fields are
            // kept by name of the first part.
            "ipv6.hopopts" | "ipv6.routing" | "ipv6.fraghdr" | "ipv6.dstopts" => {
                out.protocols.push("ipv6");
            }
            other => out.protocols.push(other),
        },
        Expr::Test(t) => {
            t.each_field(&mut |d| d.each_dependency(|n| out.fields.push(n)));
        }
    }
}

/// The fields and protocols a frame must be dissected with for `e` to give the answer it gives
/// on the whole frame.
#[must_use]
pub fn needs(e: &Expr) -> Needs {
    let mut n = Needs::default();
    collect_needs(e, &mut n);
    n.fields.sort_unstable();
    n.fields.dedup();
    n.protocols.sort_unstable();
    n.protocols.dedup();
    let own = n.flows || n.protocols.iter().any(|p| p.starts_with("_ws."));
    let mut of_flows = n
        .fields
        .iter()
        .filter(|f| oxishark_core::depends_on_flows(f))
        .peekable();
    n.flows |= of_flows.peek().is_some();
    n.only_ecn_counter =
        !own && n.flows && of_flows.all(|f| oxishark_core::is_ecn_counter_field(f));
    // An exception (`_ws.short`, `_ws.malformed`) can come from a protocol that needs the
    // conversation table (DNS over TCP reassembled across segments).
    n.flows |= n.protocols.iter().any(|p| p.starts_with("_ws."));
    n
}

/// Three-valued evaluation of `e`; `fr.fields` must hold the fields the view covers (and may hold
/// others, which are ignored by the decision only if the view does not cover them).
#[must_use]
pub fn eval(e: &Expr, fr: &Frame<'_>, view: &impl View) -> Option<bool> {
    match e {
        Expr::Always => Some(true),
        Expr::Not(x) => eval(x, fr, view).map(|b| !b),
        Expr::And(a, b) => match (eval(a, fr, view), eval(b, fr, view)) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        },
        Expr::Or(a, b) => match (eval(a, fr, view), eval(b, fr, view)) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
        Expr::Xor(a, b) => Some(eval(a, fr, view)? != eval(b, fr, view)?),
        Expr::Proto(p) => view.protocol(p),
        Expr::Test(t) => {
            // (a view has no bytes)
            let mut known = !t.reads_frame();
            t.each_field(&mut |d| d.each_dependency(|n| known &= view.covers(n)));
            known.then(|| test(t, fr))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Filter;
    use oxishark_core::Fields;

    /// A view that covers the named fields and knows the named protocols' answers.
    struct V<'a>(&'a [&'a str], &'a [(&'a str, bool)]);
    impl View for V<'_> {
        fn covers(&self, name: &str) -> bool {
            self.0.contains(&name)
        }
        fn protocol(&self, name: &str) -> Option<bool> {
            self.1.iter().find(|(n, _)| *n == name).map(|(_, b)| *b)
        }
    }

    fn fields(pairs: &[(&'static str, &str)]) -> Fields {
        let mut f = Fields::default();
        f.0.extend(pairs.iter().map(|(n, v)| (*n, (*v).to_owned())));
        f
    }

    fn partial(expr: &str, f: &Fields, view: &V<'_>) -> Option<bool> {
        Filter::parse(expr).unwrap().matches_partial(1, f, view)
    }

    #[test]
    fn indexed_frame_sets_agree_with_the_reference() {
        let fields = Fields::default();
        let view = V(&[], &[]);
        let expr = "frame.number in {14..16, 3..9, 2, 6..7, 8..11, 2, 18..12, 16..17}";
        let f = Filter::parse(expr).unwrap();
        for n in 0..=20 {
            let frame = crate::empty_frame(n);
            let want = f.matches_reference(&frame, &fields);
            assert_eq!(f.matches_partial(n, &fields, &view), Some(want));
            assert_eq!(f.matches(&frame, &fields), want);
            assert_eq!(f.matches_enum(&frame, &fields), want);
        }
        assert_eq!(partial("tcp.port in {1..3}", &fields, &view), None);
        let second = partial("frame.number#2 in {1..3}", &fields, &view);
        assert_eq!(second, Some(false));
    }

    #[test]
    fn a_layer_is_known_if_its_start_is() {
        let f = fields(&[("ip.@", "20:4500"), ("ip.ttl", "64")]);
        let whole = V(&["ip.ttl", "ip.@"], &[]);
        assert_eq!(partial("ip.ttl#1 == 64", &f, &whole), Some(true));
        assert_eq!(partial("ip.ttl#2 == 64", &f, &whole), Some(false));
        assert_eq!(partial("ip.ttl#1 == 64", &f, &V(&["ip.ttl"], &[])), None);
    }

    #[test]
    fn the_bytes_of_a_frame_are_never_known() {
        let f = Fields::default();
        let v = V(&[], &[("tcp", true), ("udp", false)]);
        for test in ["frame contains \"a\"", "frame ~ \"a\"", "len(frame) < 9"] {
            assert_eq!(partial(test, &f, &v), None, "{test}");
            assert_eq!(partial(&format!("tcp and {test}"), &f, &v), None);
            assert_eq!(partial(&format!("udp and {test}"), &f, &v), Some(false));
        }
        for test in [
            "1 < len(frame[0:3]) < 9",
            "frame.number in {len(frame)..9}",
            "00:01 == frame[0:2]",
            "eth.src contains frame[0:2]",
            "frame not in {00:01}",
        ] {
            assert_eq!(partial(test, &f, &v), None, "{test}");
        }
    }

    #[test]
    fn names_of_a_filter() {
        let f = Filter::parse(
            "tcp.port == 80 and (ip.addr == 10.0.0.1 or not tcp.flags.syn) and frame.number > 3",
        )
        .unwrap();
        assert_eq!(
            f.field_names(),
            [
                "ip.dst",
                "ip.src",
                "tcp.dstport",
                "tcp.flags",
                "tcp.srcport"
            ]
        );
    }

    #[test]
    fn known_fields_decide_like_the_reference() {
        let f = fields(&[("tcp.srcport", "80"), ("tcp.dstport", "5000")]);
        let v = V(&["tcp.srcport", "tcp.dstport"], &[]);
        assert_eq!(partial("tcp.port == 80", &f, &v), Some(true));
        assert_eq!(partial("tcp.port == 81", &f, &v), Some(false));
        assert_eq!(partial("tcp.srcport != 80", &f, &v), Some(false));
        // Absent field of a covered name: false, `!=` included.
        assert_eq!(
            partial(
                "udp.port == 53",
                &f,
                &V(&["udp.srcport", "udp.dstport"], &[])
            ),
            Some(false)
        );
        assert_eq!(partial("frame.number == 1", &f, &V(&[], &[])), Some(true));
    }

    #[test]
    fn unknown_operands_settle_only_when_the_others_do() {
        let f = fields(&[("tcp.srcport", "80")]);
        let v = V(&["tcp.srcport"], &[("tcp", true), ("udp", false)]);
        // dns.qry.name is not covered: unknown.
        assert_eq!(partial("dns.qry.name contains \"a\"", &f, &v), None);
        assert_eq!(
            partial("udp and dns.qry.name contains \"a\"", &f, &v),
            Some(false)
        );
        assert_eq!(partial("tcp and dns.qry.name contains \"a\"", &f, &v), None);
        assert_eq!(
            partial("tcp or dns.qry.name contains \"a\"", &f, &v),
            Some(true)
        );
        assert_eq!(partial("udp or dns.qry.name contains \"a\"", &f, &v), None);
        assert_eq!(
            partial("not (udp and dns.qry.name contains \"a\")", &f, &v),
            Some(true)
        );
        assert_eq!(partial("tcp xor dns.qry.name contains \"a\"", &f, &v), None);
        assert_eq!(partial("tcp xor udp", &f, &v), Some(true));
        // A protocol the view does not know is unknown.
        assert_eq!(partial("http", &f, &v), None);
    }
}
