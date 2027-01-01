//! First observed Ethernet hardware address per IPv4 address, before display filtering.
use oxishark_core::Frame;
use std::collections::HashMap;
use std::net::Ipv4Addr;

#[derive(Default)]
pub(crate) struct ArpHistory(HashMap<Ipv4Addr, [u8; 6]>);

fn unicast(mac: [u8; 6]) -> bool {
    mac != [0; 6] && mac.first().is_some_and(|b| b & 1 == 0)
}

fn endpoint(data: &[u8]) -> Option<(Ipv4Addr, [u8; 6])> {
    let ip: [u8; 4] = data.get(6..10)?.try_into().ok()?;
    Some((ip.into(), data.get(..6)?.try_into().ok()?))
}

impl ArpHistory {
    fn learn(&mut self, ip: Ipv4Addr, mac: [u8; 6], limit: usize) -> Result<Option<Ipv4Addr>, ()> {
        if ip.is_unspecified() || !unicast(mac) {
            return Ok(None);
        }
        if let Some(owner) = self.0.get(&ip) {
            return Ok((*owner != mac).then_some(ip));
        }
        if self.0.len() >= limit {
            return Err(());
        }
        self.0.insert(ip, mac);
        Ok(None)
    }

    pub(crate) fn observe(&mut self, fr: &Frame<'_>, limit: usize) -> Result<Option<Ipv4Addr>, ()> {
        // (behind one VLAN tag too)
        let tag = if fr.data.get(12..14) == Some(&[0x81, 0]) {
            4
        } else {
            0
        };
        let packet = fr.data.get(tag..).unwrap_or_default();
        // (the same operations count in a frame of type RARP)
        let kind = packet.get(12..14);
        if fr.linktype != 1
            || !matches!(kind, Some([8, 6] | [0x80, 0x35]))
            || packet.get(14..20) != Some(&[0, 1, 8, 0, 6, 4])
        {
            return Ok(None);
        }
        let (Some([0, op @ (1 | 2)]), Some((source, sender)), Some((target, recipient))) = (
            packet.get(20..22),
            packet.get(22..).and_then(endpoint),
            packet.get(32..).and_then(endpoint),
        ) else {
            return Ok(None);
        };
        let conflict = self.learn(source, sender, limit)?;
        // Ordinary replies check the target last, replacing even a sender warning.
        let other = source != target || !unicast(sender);
        if *op == 2 && other && !target.is_unspecified() && unicast(recipient) {
            return self.learn(target, recipient, limit);
        }
        Ok(conflict)
    }
}
