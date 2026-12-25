use std::net::IpAddr;

use crate::packet_features::{PacketFeatures, ACK_FLAG, SYN_FLAG};
use common::ip_protocol;

use super::{
    basic_flow::BasicFlow,
    features::{packet_sequence::PacketSequence, util::FlowFeature},
    flow::Flow,
    row::{fields, Record},
    util::FlowExpireCause,
};

/// Represents the multi-flow behavior of Tor.
#[derive(Clone)]
pub struct Darkflow {
    /// Choose here for an existing flow type or leave the basic flow.
    pub basic_flow: BasicFlow,
    /// The additional features.
    pub packet_seq: PacketSequence,
    handshake: TcpHandshake,
}

/// Lightweight handshake identity, retained independently of the feature prefix.
/// Direction is relative to the caller's stable orientation.
#[derive(Clone, Default)]
pub(crate) struct TcpHandshake {
    seen: bool,
    initiator: Option<(bool, u32)>,
    syn_payload: u32,
    inferred: bool,
    responder: Option<(bool, u32)>,
}

impl TcpHandshake {
    pub(crate) fn starts_new(&self, packet: &PacketFeatures, fwd: bool) -> bool {
        if !self.seen {
            return false;
        }
        if bare_syn(packet) {
            return match self.initiator {
                Some((direction, seq)) if direction == fwd => {
                    if self.inferred {
                        seq.wrapping_sub(packet.sequence_number) > u32::from(packet.data_length)
                    } else {
                        seq != packet.sequence_number
                    }
                }
                _ => true,
            };
        }
        if syn_ack(packet) {
            let acked = packet.sequence_number_ack.wrapping_sub(1);
            let matches = self.initiator.is_some_and(|(direction, seq)| {
                direction != fwd && acked.wrapping_sub(seq) <= self.syn_payload
            });
            return !matches
                || self
                    .responder
                    .is_some_and(|old| old != (fwd, packet.sequence_number));
        }
        false
    }

    pub(crate) fn observe(&mut self, packet: &PacketFeatures, fwd: bool) {
        if !self.seen {
            self.seen = true;
            if bare_syn(packet) {
                self.initiator = Some((fwd, packet.sequence_number));
                self.syn_payload = u32::from(packet.data_length);
            } else if syn_ack(packet) {
                self.initiator = Some((!fwd, packet.sequence_number_ack.wrapping_sub(1)));
                self.inferred = true;
            }
        } else if bare_syn(packet) && self.inferred && !self.starts_new(packet, fwd) {
            self.initiator = Some((fwd, packet.sequence_number));
            self.syn_payload = u32::from(packet.data_length);
            self.inferred = false;
        } else if bare_syn(packet) && self.initiator == Some((fwd, packet.sequence_number)) {
            self.syn_payload = self.syn_payload.max(u32::from(packet.data_length));
        }
        if syn_ack(packet) {
            self.responder = Some((fwd, packet.sequence_number));
        }
    }
}

impl Darkflow {
    /// Track the entire flow but optionally retain only its feature prefix.
    /// The CLI always retains every packet; the offline cache can cap storage.
    pub(crate) fn update_prefix(
        &mut self,
        packet: &PacketFeatures,
        fwd: bool,
        retain: bool,
    ) -> bool {
        self.handshake.observe(packet, fwd);
        let last_timestamp_us = self.basic_flow.last_timestamp_us;
        let terminated = self.basic_flow.update_flow(packet, fwd);
        if retain {
            self.packet_seq.update(packet, fwd, last_timestamp_us);
        }
        terminated
    }
}

fn bare_syn(packet: &PacketFeatures) -> bool {
    packet.protocol == ip_protocol::TCP && packet.has_flag(SYN_FLAG) && !packet.has_flag(ACK_FLAG)
}

fn syn_ack(packet: &PacketFeatures) -> bool {
    packet.protocol == ip_protocol::TCP && packet.has_flag(SYN_FLAG) && packet.has_flag(ACK_FLAG)
}

impl Flow for Darkflow {
    fn new(
        flow_key: impl Into<Option<String>>,
        ipv4_source: IpAddr,
        port_source: u16,
        ipv4_destination: IpAddr,
        port_destination: u16,
        protocol: u8,
        timestamp_us: i64,
    ) -> Self {
        Darkflow {
            basic_flow: BasicFlow::new(
                flow_key,
                ipv4_source,
                port_source,
                ipv4_destination,
                port_destination,
                protocol,
                timestamp_us,
            ),
            // The initialization of the additional features.
            packet_seq: PacketSequence::new(),
            handshake: TcpHandshake::default(),
        }
    }

    fn update_flow(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        self.update_prefix(packet, fwd, true)
    }

    fn starts_new_instance(&self, packet: &PacketFeatures, fwd: bool) -> bool {
        self.handshake.starts_new(packet, fwd)
    }

    fn close_flow(&mut self, timestamp_us: i64, cause: FlowExpireCause) {
        self.basic_flow.close_flow(timestamp_us, cause);

        // The close of the customized darkflow.
        self.packet_seq.close(timestamp_us, cause);
    }

    fn write_fields(&self, output: &mut impl Record) {
        self.basic_flow.write_flow_id(output);
        fields!(
            output,
            self.basic_flow.ip_source,
            self.basic_flow.port_source,
            self.basic_flow.ip_destination,
            self.basic_flow.port_destination,
            self.basic_flow.protocol,
            self.basic_flow.get_first_timestamp(),
            self.basic_flow.get_flow_duration_usec(),
        );
        self.packet_seq.write_fields(output);
    }

    fn get_features() -> String {
        // The features of the customized darkflow.
        format!(
            "flow_key,ip_source,port_source,ip_destination,port_destination,\
            protocol,first_timestamp,flow_duration_usec,{}",
            PacketSequence::headers()
        )
    }

    fn write_clean_fields(&self, output: &mut impl Record) {
        self.packet_seq.write_fields(output);
    }

    fn get_features_without_contamination() -> String {
        // The features of the customized darkflow without contaminant features.
        PacketSequence::headers()
    }

    fn get_first_timestamp_us(&self) -> i64 {
        self.basic_flow.first_timestamp_us
    }

    fn is_expired(
        &self,
        timestamp_us: i64,
        active_timeout: u64,
        idle_timeout: u64,
    ) -> (bool, FlowExpireCause) {
        self.basic_flow
            .is_expired(timestamp_us, active_timeout, idle_timeout)
    }

    #[cfg(feature = "experiment-deadline-index")]
    fn expiration_deadline_us(&self, active_timeout: u64, idle_timeout: u64) -> Option<i64> {
        self.basic_flow
            .expiration_deadline_us(active_timeout, idle_timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        flows::lexnet_flow::Lexnetflow,
        packet_features::{ACK_FLAG, RST_FLAG, SYN_FLAG},
    };
    use common::ip_protocol;
    use std::net::Ipv4Addr;

    fn fields(row: &str) -> Vec<String> {
        csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(row.as_bytes())
            .records()
            .next()
            .unwrap()
            .unwrap()
            .iter()
            .map(str::to_owned)
            .collect()
    }

    fn sequence_flow<T: Flow>() -> T {
        let src = Ipv4Addr::new(192, 0, 2, 1).into();
        let dst = Ipv4Addr::new(192, 0, 2, 2).into();
        let mut flow = T::new(None::<String>, src, 12345, dst, 443, ip_protocol::TCP, 100);
        let first = PacketFeatures {
            protocol: ip_protocol::TCP,
            timestamp_us: 100,
            length: 60,
            window_size: 4096,
            flags: SYN_FLAG,
            ttl: 64,
            ip_flags: 2,
            ..Default::default()
        };
        assert!(!flow.update_flow(&first, true));
        let reset = PacketFeatures {
            protocol: ip_protocol::TCP,
            timestamp_us: 125,
            length: 40,
            window_size: 0,
            flags: ACK_FLAG | RST_FLAG,
            ttl: 55,
            ip_flags: 1,
            ..Default::default()
        };
        assert!(flow.update_flow(&reset, false));
        flow
    }

    #[test]
    fn distinguishes_tcp_generations_and_retransmitted_or_reordered_syn() {
        let src = Ipv4Addr::new(192, 0, 2, 1).into();
        let dst = Ipv4Addr::new(192, 0, 2, 2).into();
        let mut flow = Darkflow::new(None::<String>, src, 12345, dst, 443, ip_protocol::TCP, 100);
        let syn = PacketFeatures {
            protocol: ip_protocol::TCP,
            timestamp_us: 100,
            flags: SYN_FLAG,
            sequence_number: 1000,
            ..Default::default()
        };
        assert!(!flow.starts_new_instance(&syn, true));
        flow.update_prefix(&syn, true, false);
        assert!(!flow.starts_new_instance(&syn, true));
        assert!(flow.starts_new_instance(&syn, false));
        let other_syn = PacketFeatures {
            protocol: ip_protocol::TCP,
            timestamp_us: 100,
            flags: SYN_FLAG,
            sequence_number: 2000,
            ..Default::default()
        };
        assert!(flow.starts_new_instance(&other_syn, true));
        let syn_ack = PacketFeatures {
            flags: SYN_FLAG | ACK_FLAG,
            sequence_number: 3000,
            sequence_number_ack: 1001,
            protocol: ip_protocol::TCP,
            timestamp_us: 100,
            ..Default::default()
        };
        assert!(!flow.starts_new_instance(&syn_ack, false));
        flow.update_prefix(&syn_ack, false, false);
        assert!(!flow.starts_new_instance(&syn_ack, false));
        let changed_ack = PacketFeatures {
            protocol: ip_protocol::TCP,
            flags: SYN_FLAG | ACK_FLAG,
            sequence_number: 3000,
            sequence_number_ack: 2001,
            ..Default::default()
        };
        assert!(flow.starts_new_instance(&changed_ack, false));
        let changed_responder = PacketFeatures {
            protocol: ip_protocol::TCP,
            flags: SYN_FLAG | ACK_FLAG,
            sequence_number: 4000,
            sequence_number_ack: 1001,
            ..Default::default()
        };
        assert!(flow.starts_new_instance(&changed_responder, false));
        let mut reordered =
            Darkflow::new(None::<String>, src, 12345, dst, 443, ip_protocol::TCP, 100);
        reordered.update_prefix(&syn_ack, false, false);
        assert!(!reordered.starts_new_instance(&syn, true));
        assert!(reordered.starts_new_instance(&other_syn, true));
    }

    #[test]
    fn handshake_with_syn_payload_and_wrapped_ack_is_not_tuple_reuse() {
        let syn = PacketFeatures {
            protocol: ip_protocol::TCP,
            flags: SYN_FLAG,
            sequence_number: u32::MAX - 3,
            data_length: 8,
            ..Default::default()
        };
        let syn_ack = PacketFeatures {
            protocol: ip_protocol::TCP,
            flags: SYN_FLAG | ACK_FLAG,
            sequence_number: 123,
            sequence_number_ack: 5,
            ..Default::default()
        };
        let mut handshake = TcpHandshake::default();
        handshake.observe(&syn, true);
        assert!(!handshake.starts_new(&syn_ack, false));
        handshake.observe(&syn_ack, false);
        assert!(!handshake.starts_new(&syn, true));
        let mut reordered = TcpHandshake::default();
        reordered.observe(&syn_ack, false);
        assert!(!reordered.starts_new(&syn, true));
        reordered.observe(&syn, true);
        assert!(!reordered.starts_new(&syn_ack, false));
        let new_syn = PacketFeatures {
            sequence_number: 1000,
            ..syn
        };
        assert!(handshake.starts_new(&new_syn, true));
    }

    #[test]
    fn numeric_projection_matches_csv_and_prefix_preserves_lifetime() {
        let full = sequence_flow::<Darkflow>();
        let expected: Vec<f64> = fields(&full.dump_without_contamination())
            .iter()
            .flat_map(|column| column.trim_matches(|c| c == '[' || c == ']').split(','))
            .map(|value| value.parse::<f64>().unwrap())
            .collect();
        let bytes = full.packet_seq.f64_le_bytes();
        let (chunks, remainder) = bytes.as_chunks::<8>();
        assert!(remainder.is_empty());
        let actual: Vec<f64> = chunks.iter().copied().map(f64::from_le_bytes).collect();
        assert_eq!(actual, expected);

        let src = Ipv4Addr::new(192, 0, 2, 1).into();
        let dst = Ipv4Addr::new(192, 0, 2, 2).into();
        let mut prefix = Darkflow::new(None::<String>, src, 12345, dst, 443, ip_protocol::TCP, 100);
        assert!(!prefix.update_prefix(
            &PacketFeatures {
                protocol: ip_protocol::TCP,
                timestamp_us: 100,
                length: 60,
                window_size: 4096,
                flags: SYN_FLAG,
                ttl: 64,
                ip_flags: 2,
                ..Default::default()
            },
            true,
            true
        ));
        assert!(prefix.update_prefix(
            &PacketFeatures {
                protocol: ip_protocol::TCP,
                timestamp_us: 125,
                length: 40,
                flags: ACK_FLAG | RST_FLAG,
                ..Default::default()
            },
            false,
            false
        ));
        assert_eq!(prefix.basic_flow.last_timestamp_us, 125);
        assert_eq!(
            prefix.basic_flow.flow_expire_cause,
            FlowExpireCause::TcpReset
        );
        let (columns, remainder) = expected.as_chunks::<2>();
        assert!(remainder.is_empty());
        let expected_prefix: Vec<u8> = columns
            .iter()
            .flat_map(|column| column[0].to_le_bytes())
            .collect();
        assert_eq!(prefix.packet_seq.f64_le_bytes(), expected_prefix);
    }

    #[test]
    fn packet_sequences_keep_legacy_column_order_and_include_reset() {
        let flow = sequence_flow::<Darkflow>();
        let expected = [
            "[1,-1]", "[60,40]", "[0,25]", "[4096,0]", "[0,0]", "[1,0]", "[0,1]", "[0,0]", "[0,1]",
            "[0,0]", "[0,0]", "[0,0]", "[64,55]", "[1,0]", "[0,1]",
        ];
        let clean = fields(&flow.dump_without_contamination());
        assert_eq!(clean, expected);
        let full = fields(&flow.dump());
        assert_eq!(full.len(), 23);
        assert_eq!(full[0], "192.0.2.1:12345-192.0.2.2:443-6");
        assert_eq!(full[7], "25");
        assert_eq!(&full[8..], clean.as_slice());
        assert_eq!(Darkflow::get_features().split(',').count(), 23);
        assert_eq!(
            Darkflow::get_features_without_contamination()
                .split(',')
                .count(),
            15
        );

        let lexnet = sequence_flow::<Lexnetflow>();
        assert_eq!(
            fields(&lexnet.dump_without_contamination()).as_slice(),
            &expected[..2]
        );
        assert_eq!(fields(&lexnet.dump()).len(), 10);
        assert_eq!(Lexnetflow::get_features().split(',').count(), 10);
        assert_eq!(
            Lexnetflow::get_features_without_contamination()
                .split(',')
                .count(),
            2
        );
    }
}
