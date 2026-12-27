//! What the frames before it add to a frame: the [`Note`] that [`crate::Flows::annotate`] returns.
//!
//! A viewer keeps one note per frame, so its size is memory for every packet of the capture. Only
//! a TCP segment needs the wide [`Annotation`]; a UDP datagram, an echo reply and a matched DNS
//! message carry a few numbers, which [`Note::light`] gives as [`LightNote`]s of 24 bytes without
//! any heap block.

use crate::dissect::Fields;
use crate::flow::Annotation;
use crate::{dns_match, ipdefrag, stats::icmp, udpconv};

/// What one frame gets from the frames before it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // the wide variant is the common one, a box would cost a block per segment
pub enum Note {
    /// A TCP segment: what its conversation adds.
    Segment(Annotation),
    /// One small note: a UDP datagram, an echo reply.
    Light(LightNote),
    /// DNS messages of a frame that is not TCP, after what the UDP conversation adds.
    Dns(DnsNote),
    /// An IP fragment that took part in the defragmentation.
    Fragment(Box<Fragment>),
}

/// DNS messages matched with earlier ones, see [`Note::Dns`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsNote {
    udp: Option<udpconv::Note>,
    matches: Vec<dns_match::Match>,
}

/// An IP fragment, see [`Note::Fragment`]: what replaces everything above IP, and the UDP
/// conversation when the datagram is complete here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    defrag: ipdefrag::Note,
    udp: Option<udpconv::Note>,
    /// The request of an echo reply in the reassembled datagram.
    echo: Option<icmp::Reply>,
}

/// A note of a few numbers. [`LightNote::apply`] renders its fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LightNote(Light);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Light {
    Udp(udpconv::Note),
    Dns(dns_match::Match),
    Echo(icmp::Reply),
}

// One or two per UDP frame of an open capture in the browser (issue #804).
const _: () = assert!(size_of::<LightNote>() <= 24);

impl LightNote {
    /// Adds the fields to a frame's list.
    pub fn apply(&self, f: &mut Fields) {
        match &self.0 {
            Light::Udp(note) => note.apply(f),
            Light::Dns(note) => note.apply(f),
            Light::Echo(note) => note.apply(f),
        }
    }

    /// See [`Note::is_datagram`].
    #[must_use]
    pub fn is_datagram(&self) -> bool {
        !matches!(self.0, Light::Echo(_))
    }
}

impl Note {
    pub(crate) fn echo(reply: icmp::Reply) -> Self {
        Self::Light(LightNote(Light::Echo(reply)))
    }

    pub(crate) fn fragment(
        defrag: ipdefrag::Note,
        udp: Option<udpconv::Note>,
        echo: Option<icmp::Reply>,
    ) -> Self {
        Self::Fragment(Box::new(Fragment { defrag, udp, echo }))
    }

    pub(crate) fn datagram(udp: Option<udpconv::Note>, matches: Vec<dns_match::Match>) -> Self {
        match udp {
            Some(udp) if matches.is_empty() => Self::Light(LightNote(Light::Udp(udp))),
            _ => Self::Dns(DnsNote { udp, matches }),
        }
    }

    /// The note of a TCP segment.
    #[must_use]
    pub fn segment(&self) -> Option<&Annotation> {
        match self {
            Self::Segment(note) => Some(note),
            _ => None,
        }
    }

    /// The same note as one or two light ones, to apply in this order; `None` when it holds more.
    #[must_use]
    pub fn light(&self) -> Option<(LightNote, Option<LightNote>)> {
        match self {
            Self::Light(note) => Some((*note, None)),
            Self::Dns(DnsNote { udp, matches }) => match (udp, matches.as_slice()) {
                (Some(udp), [one]) => Some((
                    LightNote(Light::Udp(*udp)),
                    Some(LightNote(Light::Dns(*one))),
                )),
                (None, [one]) => Some((LightNote(Light::Dns(*one)), None)),
                _ => None,
            },
            Self::Segment(_) | Self::Fragment(_) => None,
        }
    }

    /// The note holds IP defragmentation, UDP conversation or DNS matching fields (no TCP or
    /// ICMP ones). The statistics taps leave it out: they keep their own handling of fragments.
    #[must_use]
    pub fn is_datagram(&self) -> bool {
        match self {
            Self::Segment(_) => false,
            Self::Light(note) => note.is_datagram(),
            Self::Dns(_) | Self::Fragment(_) => true,
        }
    }

    /// The frame carries an IP fragment that took part in the defragmentation: what the index
    /// holds about it is not what the statistics taps see.
    #[must_use]
    pub fn is_fragment(&self) -> bool {
        matches!(self, Self::Fragment(_))
    }

    /// For a frame that completes an IP datagram: the frames of its fragments.
    #[must_use]
    pub fn completed_fragments(&self) -> Vec<u32> {
        match self {
            Self::Fragment(note) if note.defrag.is_done() => note.defrag.pieces(),
            _ => Vec::new(),
        }
    }

    /// For an echo reply that found its request: the frame of the request (the first pass of
    /// `-2` remembers it for `icmp.resp_in`).
    #[must_use]
    pub fn answered_request(&self) -> Option<u32> {
        match self {
            Self::Light(LightNote(Light::Echo(reply))) => reply.answered_request(),
            Self::Fragment(note) => note.echo.as_ref().and_then(icmp::Reply::answered_request),
            _ => None,
        }
    }

    /// The note only hides the upper layers of a whole first fragment quoted in an ICMP error; the
    /// frame itself is no fragment.
    #[must_use]
    pub fn is_quote_cut(&self) -> bool {
        matches!(self, Self::Fragment(note) if note.defrag.is_quoted_only())
    }

    /// Adds the fields to a frame's list, each group where its protocol's fields end.
    pub fn apply(&self, f: &mut Fields) {
        match self {
            Self::Segment(note) => note.apply(f),
            Self::Light(note) => note.apply(f),
            Self::Dns(DnsNote { udp, matches }) => {
                if let Some(udp) = udp {
                    udp.apply(f);
                }
                for one in matches {
                    one.apply(f);
                }
            }
            Self::Fragment(note) => {
                note.defrag.apply(f);
                if let Some(udp) = &note.udp {
                    udp.apply(f);
                }
                if let Some(echo) = &note.echo {
                    echo.apply(f);
                }
            }
        }
    }
}
