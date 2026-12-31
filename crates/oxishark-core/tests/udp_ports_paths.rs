//! The UDP Decode As policy types stay reachable under their original public paths.

use oxishark_core::dissect::{DnsPorts, UdpPorts, UdpProtocol};

#[test]
fn original_public_paths_resolve() {
    let mut ports: DnsPorts = UdpPorts::new(53, 53);
    ports.include(5300, 5301);
    ports.bind(123, 123, UdpProtocol::Ntp);
    ports.set_vxlan(false);
    ports.set_dhcp(false);
    ports.set_ntp(true);
    ports.set_ssdp(true);
    ports.set_mdns(true);
    ports.set_llmnr(true);
    ports.disable_dns_heuristic();
    assert!(!ports.has_ssdp());
    let other = UdpPorts::binding(1900, 1900, UdpProtocol::Ssdp);
    assert!(other.has_ssdp());
    assert_eq!(UdpProtocol::Data, UdpProtocol::Data);
    assert_ne!(ports, other);
    assert_eq!(UdpPorts::default(), UdpPorts::default());
}
