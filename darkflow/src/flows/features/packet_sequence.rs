use super::util::FlowFeature;
use crate::{
    flows::{
        row::{Record, Value},
        util::FlowExpireCause,
    },
    packet_features::{
        PacketFeatures, ACK_FLAG, CWR_FLAG, ECE_FLAG, FIN_FLAG, PSH_FLAG, RST_FLAG, SYN_FLAG,
        URG_FLAG,
    },
};

#[derive(Clone)]
pub struct PacketSequence {
    dirs: Vec<i32>, // Direction (+/-)
    lens: Vec<i32>,
    timestamps: Vec<i64>, // Relative time us
    first_ts: Option<i64>,

    // ===== TCP flags =====
    window: Vec<u16>,

    /*
    | Flag| Binary | Function / Purpose        | Common Usage / Scenario                                                  |
    | --- | ------ | ------------------------- | ------------------------------------------------------------------------ |
    | FIN | 0x01   | Close connection          | Very important, indicates flow end                                       |
    | SYN | 0x02   | Establish connection      | Very important, distinguishes new flows                                  |
    | RST | 0x04   | Reset connection          | Important, detects errors / failed connections                           |
    | PSH | 0x08   | Push data                 | Less common, indicates application layer data should be sent immediately |
    | ACK | 0x10   | Acknowledgment valid      | Extremely common, present in almost every packet                         |
    | URG | 0x20   | Urgent pointer            | Rarely used                                                              |
    | ECE | 0x40   | ECN Echo                  | Rarely used, network congestion flag                                     |
    | CWR | 0x80   | Congestion Window Reduced | Rarely used, usually with ECN                                            |
    */
    fin: Vec<u8>,
    syn: Vec<u8>,
    rst: Vec<u8>,
    psh: Vec<u8>,
    ack: Vec<u8>,
    urg: Vec<u8>, // Rarely used
    cwr: Vec<u8>, // Rarely used
    ece: Vec<u8>, // Rarely used

    // ===== IP =====
    ttl: Vec<u8>,
    ip_df: Vec<u8>,
    ip_mf: Vec<u8>,
}

impl PacketSequence {
    pub fn new() -> Self {
        Self {
            dirs: Vec::new(),
            lens: Vec::new(),
            timestamps: Vec::new(),
            first_ts: None,
            window: Vec::new(),
            fin: Vec::new(),
            syn: Vec::new(),
            rst: Vec::new(),
            psh: Vec::new(),
            ack: Vec::new(),
            urg: Vec::new(),
            cwr: Vec::new(),
            ece: Vec::new(),
            ttl: Vec::new(),
            ip_df: Vec::new(),
            ip_mf: Vec::new(),
        }
    }

    fn write_list<T: ToString>(output: &mut impl Record, values: &[T]) {
        let inner = values
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let sequence = format!("[{inner}]");
        output.append(Value::Sequence(&sequence));
    }
}

impl FlowFeature for PacketSequence {
    fn update(&mut self, packet: &PacketFeatures, fwd: bool, _last_ts: i64) {
        let ts = packet.timestamp_us;

        // Initialize the time of the first package
        let first = self.first_ts.get_or_insert(ts);

        self.dirs.push(if fwd { 1 } else { -1 });
        // Packet length
        self.lens.push(i32::from(packet.length));

        // Relative time
        self.timestamps.push(ts.saturating_sub(*first));

        // ===== TCP window =====
        self.window.push(packet.window_size);

        // ===== TCP flags =====
        self.fin.push(u8::from(packet.has_flag(FIN_FLAG)));
        self.syn.push(u8::from(packet.has_flag(SYN_FLAG)));
        self.rst.push(u8::from(packet.has_flag(RST_FLAG)));
        self.psh.push(u8::from(packet.has_flag(PSH_FLAG)));
        self.ack.push(u8::from(packet.has_flag(ACK_FLAG)));
        self.urg.push(u8::from(packet.has_flag(URG_FLAG)));
        self.cwr.push(u8::from(packet.has_flag(CWR_FLAG)));
        self.ece.push(u8::from(packet.has_flag(ECE_FLAG)));

        // ===== IP =====
        self.ttl.push(packet.ttl);
        self.ip_df.push((packet.ip_flags >> 1) & 1);
        self.ip_mf.push(packet.ip_flags & 1);
    }

    fn close(&mut self, _timestamp: i64, _cause: FlowExpireCause) {}

    fn write_fields(&self, output: &mut impl Record) {
        self.write_dir_len(output);
        Self::write_list(output, &self.timestamps);
        Self::write_list(output, &self.window);
        Self::write_list(output, &self.fin);
        Self::write_list(output, &self.syn);
        Self::write_list(output, &self.rst);
        Self::write_list(output, &self.psh);
        Self::write_list(output, &self.ack);
        Self::write_list(output, &self.urg);
        Self::write_list(output, &self.cwr);
        Self::write_list(output, &self.ece);
        Self::write_list(output, &self.ttl);
        Self::write_list(output, &self.ip_df);
        Self::write_list(output, &self.ip_mf);
    }

    fn headers() -> String
    where
        Self: Sized,
    {
        [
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
        ]
        .join(",")
    }
}

/// Used by Lexnetflow
impl PacketSequence {
    pub fn write_dir_len(&self, output: &mut impl Record) {
        Self::write_list(output, &self.dirs);
        Self::write_list(output, &self.lens);
    }

    pub fn headers_dir_len() -> String {
        "pkt_dir_seq,pkt_len_seq".to_string()
    }
}
