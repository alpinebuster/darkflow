//! Canonical Darkflow sequence feature order, shared with offline Python.
use crate::packet_features::{
    PacketFeatures, ACK_FLAG, CWR_FLAG, ECE_FLAG, FIN_FLAG, PSH_FLAG, RST_FLAG, SYN_FLAG, URG_FLAG,
};

pub(crate) const FEATURE_NAMES: [&str; 15] = [
    "pkt_dir_seq",
    "pkt_len_seq",
    "pkt_usec_seq",
    "tcp_window_seq",
    "fin_seq",
    "syn_seq",
    "rst_seq",
    "psh_seq",
    "ack_seq",
    "urg_seq",
    "cwr_seq",
    "ece_seq",
    "ttl_seq",
    "ip_df_seq",
    "ip_mf_seq",
];

/// Direction and relative time are supplied by the caller's flow policy.
pub(crate) fn sequence_row(packet: &PacketFeatures, fwd: bool, elapsed_us: i64) -> [i64; 15] {
    [
        if fwd { 1 } else { -1 },
        i64::from(packet.length),
        elapsed_us,
        i64::from(packet.window_size),
        packet.has_flag(FIN_FLAG) as i64,
        packet.has_flag(SYN_FLAG) as i64,
        packet.has_flag(RST_FLAG) as i64,
        packet.has_flag(PSH_FLAG) as i64,
        packet.has_flag(ACK_FLAG) as i64,
        packet.has_flag(URG_FLAG) as i64,
        packet.has_flag(CWR_FLAG) as i64,
        packet.has_flag(ECE_FLAG) as i64,
        i64::from(packet.ttl),
        i64::from((packet.ip_flags >> 1) & 1),
        i64::from(packet.ip_flags & 1),
    ]
}
