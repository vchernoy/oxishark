//! The messages a frame holds, for matching the responses with their requests: `Msg`, the URI of
//! a request as the fields have it (`Target`), and the memory the list takes (`msgs_size`).

use super::Fields;
use crate::dissect::bool_text;

/// A message the dissector read in a frame, in the order of the frame, for the conversation's
/// request matching: tshark 4.4 and later put the URI of the request a response answers on the
/// response (observed on 4.4.19, 4.6.4 and 4.6.10; 4.0 and 4.2 do not).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Msg {
    /// A request line, with what it asks for.
    /// `tracked`: a response can answer it (`NOTIFY` and its kin are not).
    Request { target: Target, tracked: bool },
    /// A status line. `shown`: its header section was read to the end, the only response that
    /// takes a request. `interim`: a 1xx code, which leaves the request for the next response.
    /// `at`: where the URI goes among the fields (the end of the message's).
    Response {
        interim: bool,
        shown: bool,
        at: usize,
    },
}

/// The URI of a request as the field has it, and its `http.request.full_uri` if the headers name a
/// host. Both are parts of one text, so that noting the second one costs no string of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Target {
    pub(super) text: String,
    /// Where the URI starts.
    uri: usize,
    /// Where the full URI ends, which starts the text.
    full: Option<usize>,
}

impl Target {
    pub(super) fn new(uri: String) -> Self {
        Self {
            text: uri,
            uri: 0,
            full: None,
        }
    }

    pub(crate) fn uri(&self) -> &str {
        self.text.get(self.uri..).unwrap_or_default()
    }

    pub(crate) fn full(&self) -> Option<&str> {
        self.full.and_then(|end| self.text.get(..end))
    }

    /// The fields of a response to the request.
    pub(crate) fn fields(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let full = self.full().map(|text| ("http.request.full_uri", text));
        std::iter::once(("http.request.uri", self.uri())).chain(full)
    }

    /// Whether the URI starts with a scheme that has a host behind it.
    pub(super) fn names_host(&self) -> bool {
        let starts = |scheme: &str| {
            self.uri()
                .get(..scheme.len())
                .is_some_and(|v| v.eq_ignore_ascii_case(scheme))
        };
        starts("http://") || starts("https://")
    }

    /// The URI is the full one.
    pub(super) fn is_full(&mut self) {
        self.full = Some(self.text.len());
    }

    /// The full URI is the one of `host`.
    pub(super) fn at_host(&mut self, host: &str) {
        const SCHEME: &str = "http://";
        let mut text = String::with_capacity(SCHEME.len() + host.len() + self.text.len());
        text.push_str(SCHEME);
        text.push_str(host);
        self.uri = text.len();
        text.push_str(&self.text);
        self.text = text;
        self.is_full();
    }

    /// The request comes in the place of `other`, whose full URI stays when it has none.
    pub(crate) fn in_place_of(self, other: &Self) -> Self {
        match other.full() {
            Some(full) if self.full.is_none() => Self {
                text: format!("{full}{}", self.uri()),
                uri: full.len(),
                full: Some(full.len()),
            },
            _ => self,
        }
    }

    /// Heap bytes it owns (the capacity).
    pub(crate) fn owned(&self) -> usize {
        self.text.capacity()
    }
}

impl Msg {
    /// Heap bytes the strings of the message own (their capacities).
    fn owned(&self) -> usize {
        match self {
            Self::Request { target, .. } => target.owned(),
            Self::Response { .. } => 0,
        }
    }
}

/// Memory a list of messages takes, for the table's accounting: the vector's capacity and what
/// the messages own (a `Response` owns nothing on the heap, by design).
pub(crate) fn msgs_size(msgs: &Vec<Msg>) -> usize {
    msgs.capacity() * size_of::<Msg>() + msgs.iter().map(Msg::owned).sum::<usize>()
}

/// Sets `http.request` or `http.response` once the headers are whole, and notes a status line.
pub(super) fn name_kind(
    f: &mut Fields,
    (request, response): (bool, bool),
    whole: bool,
    code: Option<u32>,
) {
    if whole {
        if response {
            f.set("http.response", bool_text(true, f.compat()));
        } else if request {
            f.set("http.request", bool_text(true, f.compat()));
        }
    }
    if response {
        note_response(f, code, whole);
    }
}

/// Notes a status line for the matching of responses with requests; the URI of the request goes
/// behind the fields of the message.
pub(super) fn note_response(f: &mut Fields, code: Option<u32>, shown: bool) {
    if f.tracks_uris() {
        let at = f.0.len();
        let interim = code.is_none_or(|c| c < 200);
        f.5.http.push(Msg::Response { interim, shown, at });
    }
}

impl Msg {
    /// The message with its fields `by` places further on.
    pub(crate) fn moved_by(mut self, by: usize) -> Self {
        if let Self::Response { at, .. } = &mut self {
            *at += by;
        }
        self
    }
}
