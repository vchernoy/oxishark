//! The options that say how packets are decoded: `-d` and `-o` of tshark.
//!
//! The programs of the workspace share them from here, so that the same text means the same in each
//! of them, and is refused with the same words.

use crate::dissect::{UdpPorts, UdpProtocol};
use crate::flow::{Flows, Limits, Prefs};
use std::fmt;

/// Why the value of an option is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OptionError {
    /// The value is wrong.
    Invalid(String),
    /// tshark takes it, and it is not supported yet.
    Unsupported(String),
}

impl fmt::Display for OptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Invalid(message) | Self::Unsupported(message)) = self;
        f.write_str(message)
    }
}

impl std::error::Error for OptionError {}

/// `ip.defragment` and `ipv6.defragment` as they were given. Both are on by default; `None` tells the
/// default from an explicit setting, which not every kind of output can follow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Defrag {
    /// `ip.defragment`.
    pub v4: Option<bool>,
    /// `ipv6.defragment`.
    pub v6: Option<bool>,
}

/// How packets are decoded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decoding {
    /// The preferences of TCP (`-o`).
    pub prefs: Prefs,
    /// The preferences of IP (`-o`).
    pub defrag: Defrag,
    /// The rules of `-d`, and the protocols that are switched off. `None` without any.
    pub udp_ports: Option<UdpPorts>,
}

impl Decoding {
    /// The preferences that `-o` can set, with their values, in the order of tshark's report.
    #[must_use]
    pub fn preferences(&self) -> [(&'static str, bool); 5] {
        [
            ("ip.defragment", self.defrag.v4.unwrap_or(true)),
            ("ipv6.defragment", self.defrag.v6.unwrap_or(true)),
            ("tcp.desegment_tcp_streams", self.prefs.desegment),
            ("tcp.analyze_sequence_numbers", self.prefs.analyze),
            ("tcp.relative_sequence_numbers", self.prefs.relative),
        ]
    }

    /// `-o <name>:<value>`. The last value for each name wins.
    ///
    /// # Errors
    /// For a value without a colon, and for a name that is not one of [`Decoding::preferences`].
    pub fn set_preference(&mut self, arg: &str) -> Result<(), OptionError> {
        let Some((name, value)) = arg.split_once(':') else {
            return Err(OptionError::Invalid(format!("Invalid -o flag \"{arg}\"")));
        };
        // Only a case-insensitive TRUE enables supported Boolean preferences.
        // Leading spaces are ignored, trailing spaces are significant.
        let enabled = value
            .trim_start_matches([' ', '\t'])
            .eq_ignore_ascii_case("true");
        match name {
            "tcp.analyze_sequence_numbers" => self.prefs.analyze = enabled,
            "tcp.relative_sequence_numbers" => self.prefs.relative = enabled,
            "tcp.desegment_tcp_streams" => self.prefs.desegment = enabled,
            "ip.defragment" => self.defrag.v4 = Some(enabled),
            "ipv6.defragment" => self.defrag.v6 = Some(enabled),
            _ => {
                return Err(OptionError::Unsupported(format!(
                    "-o {arg}: supported Boolean preferences are {}",
                    self.preferences().map(|(name, _)| name).join(", ")
                )));
            }
        }
        Ok(())
    }

    /// `-d udp.port==<port>,<protocol>`, or a range of ports. A later rule replaces an earlier one
    /// on the ports of both.
    ///
    /// # Errors
    /// For ports that are none, and for another selector or protocol.
    pub fn decode_as(&mut self, arg: &str) -> Result<(), OptionError> {
        let invalid_rule = || {
            OptionError::Unsupported("supported Decode As rules: udp.port==N,dns, udp.port==N,mdns, udp.port==N,llmnr, udp.port==N,dhcp, udp.port==N,ntp, udp.port==N,ssdp, udp.port==N,vxlan or udp.port==N,data".into())
        };
        let (selector, protocol) = arg
            .strip_prefix("udp.port==")
            .and_then(|s| s.split_once(','))
            .ok_or_else(invalid_rule)?;
        let protocol = match protocol {
            "data" => UdpProtocol::Data,
            "dns" => UdpProtocol::Dns,
            "mdns" => UdpProtocol::Mdns,
            "dhcp" => UdpProtocol::Dhcp,
            "llmnr" => UdpProtocol::Llmnr,
            "ntp" => UdpProtocol::Ntp,
            "ssdp" => UdpProtocol::Ssdp,
            "vxlan" => UdpProtocol::Vxlan,
            _ => return Err(invalid_rule()),
        };
        let (start, end) = ports(selector)?;
        if let Some(ports) = &mut self.udp_ports {
            ports.bind(start, end, protocol);
        } else {
            self.udp_ports = Some(UdpPorts::binding(start, end, protocol));
        }
        Ok(())
    }

    /// The table of conversations for these preferences.
    #[must_use]
    pub fn flows(&self, limits: Limits) -> Flows {
        let mut flows = Flows::new(self.prefs, limits);
        flows.set_ip_defrag(self.defrag.v4 != Some(false));
        flows.set_ipv6_defrag(self.defrag.v6 != Some(false));
        flows
    }
}

/// `5000`, `5000-5010` or `5000:11` (a number of ports): the first and the last one.
fn ports(selector: &str) -> Result<(u16, u16), OptionError> {
    let bad = |message: &str| OptionError::Invalid(message.to_owned());
    let port = |s: &str| {
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad("expected a decimal UDP port"));
        }
        s.parse::<u16>().map_err(|_| bad("invalid UDP port"))
    };
    let invalid = || bad(&format!("Invalid selector numeric range {selector:?}"));
    let (start, end) = if let Some((a, b)) = selector.split_once('-') {
        (port(a)?, port(b)?)
    } else if let Some((a, n)) = selector.split_once(':') {
        let start = port(a)?;
        let last = n
            .parse::<u32>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| u16::try_from(n).ok())
            .and_then(|n| start.checked_add(n))
            .ok_or_else(invalid)?;
        (start, last)
    } else {
        let p = port(selector)?;
        (p, p)
    };
    if end < start {
        return Err(invalid());
    }
    Ok((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invalid(message: &str) -> Result<(), OptionError> {
        Err(OptionError::Invalid(message.into()))
    }

    #[test]
    fn preferences() {
        let mut d = Decoding::default();
        assert!(d.preferences().iter().all(|(_, on)| *on));
        for (name, _) in Decoding::default().preferences() {
            let value = |d: &Decoding| d.preferences().iter().find(|(n, _)| *n == name).copied();
            // Only TRUE switches on, in any case and behind spaces.
            for (text, on) in [("FALSE", false), (" \tTrue", true), ("1", false)] {
                assert_eq!(d.set_preference(&format!("{name}:{text}")), Ok(()));
                assert_eq!(value(&d), Some((name, on)), "{text}");
            }
        }
        // The default and a value that is the same can be told apart.
        assert_eq!(Decoding::default().defrag.v4, None);
        assert_eq!(d.defrag.v4, Some(false));
        assert_eq!(d.set_preference("x"), invalid("Invalid -o flag \"x\""));
        let e = d.set_preference("tcp.check:TRUE");
        assert!(
            matches!(e, Err(OptionError::Unsupported(m)) if m.starts_with("-o tcp.check:TRUE: "))
        );
    }

    #[test]
    fn decode_as() {
        assert_eq!(ports("5000"), Ok((5000, 5000)));
        assert_eq!(ports("5000-5010"), Ok((5000, 5010)));
        assert_eq!(ports("5000:11"), Ok((5000, 5010)));
        let mut d = Decoding::default();
        for (rule, message) in [
            ("udp.port==65536,dns", "invalid UDP port"),
            ("udp.port==+1,dns", "expected a decimal UDP port"),
            (
                "udp.port==9-3,dns",
                "Invalid selector numeric range \"9-3\"",
            ),
            (
                "udp.port==9:0,dns",
                "Invalid selector numeric range \"9:0\"",
            ),
            (
                "udp.port==65535:2,dns",
                "Invalid selector numeric range \"65535:2\"",
            ),
        ] {
            assert_eq!(d.decode_as(rule), invalid(message), "{rule}");
        }
        for rule in ["", "udp.port==53", "tcp.port==53,dns", "udp.port==53,http"] {
            assert!(
                matches!(d.decode_as(rule), Err(OptionError::Unsupported(_))),
                "{rule}"
            );
        }
        assert_eq!(d, Decoding::default());
        assert_eq!(d.decode_as("udp.port==53,ssdp"), Ok(()));
        assert!(d.udp_ports.as_ref().is_some_and(UdpPorts::has_ssdp));
    }
}
