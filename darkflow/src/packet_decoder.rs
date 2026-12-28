use crate::packet_features::PacketFeatures;
use common::wire::{
    EthernetHeader, LinuxCookedHeader, VlanTag, ETHER_TYPE_IPV4, ETHER_TYPE_IPV6,
    ETHER_TYPE_VLAN,
};
use common::ip_protocol;
use log::{debug, error};
use zerocopy::FromBytes;

/// Decode one capture record with the same Ethernet/SLL/VLAN policy as
/// RustiFlow's offline PCAP reader. The second value is the IPv4+TCP header
/// span used only by the native-byte adapters; it never affects flow parsing.
pub(crate) fn decode_frame_with_metadata(
    data: &[u8],
    timestamp_us: i64,
    capture_tcp_payload: bool,
) -> Option<(PacketFeatures, u8)> {
    let Ok((ethernet, ethernet_payload)) = EthernetHeader::ref_from_prefix(data) else {
        error!("Error parsing packet...");
        return None;
    };
    let (mut ether_type, mut payload) = match ethernet.ether_type.get() {
        kind @ (ETHER_TYPE_IPV4 | ETHER_TYPE_IPV6 | ETHER_TYPE_VLAN) => (kind, ethernet_payload),
        _ => {
            let Ok((cooked, payload)) = LinuxCookedHeader::ref_from_prefix(data) else {
                debug!("Packet too short for Linux cooked capture header");
                return None;
            };
            (cooked.protocol.get(), payload)
        }
    };
    if ether_type == ETHER_TYPE_VLAN {
        let Ok((tag, inner)) = VlanTag::ref_from_prefix(payload) else {
            debug!("VLAN packet too short to contain inner EtherType");
            return None;
        };
        ether_type = tag.ether_type.get();
        payload = inner;
    }

    match ether_type {
        ETHER_TYPE_IPV4 => {
            let ip_header = usize::from(*payload.first()? & 0x0f) * 4;
            let features =
                PacketFeatures::from_ipv4_packet(payload, timestamp_us, capture_tcp_payload)?;
            let header = if features.protocol == ip_protocol::TCP
                && ip_header >= 20
                && features.ip_flags & 1 == 0
                && (20..=60).contains(&features.header_length)
                && ip_header + usize::from(features.header_length)
                    <= usize::from(features.length)
                && usize::from(features.length) <= payload.len()
            {
                (ip_header + usize::from(features.header_length)) as u8
            } else {
                0
            };
            Some((features, header))
        }
        ETHER_TYPE_IPV6 => {
            PacketFeatures::from_ipv6_packet(payload, timestamp_us, capture_tcp_payload)
                .map(|features| (features, 0))
        }
        _ => {
            debug!("Unsupported EtherType: {ether_type:#06x}");
            None
        }
    }
}

#[inline]
pub(crate) fn decode_frame(
    data: &[u8],
    timestamp_us: i64,
    capture_tcp_payload: bool,
) -> Option<PacketFeatures> {
    decode_frame_with_metadata(data, timestamp_us, capture_tcp_payload).map(|(features, _)| features)
}
