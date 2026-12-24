use super::util::FlowFeature;
use crate::{
    flows::{
        row::{Record, Value},
        util::FlowExpireCause,
    },
    packet_features::PacketFeatures,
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

    /// Numeric projection of the same columns written by `write_fields`.
    /// Used by the Python binding to avoid CSV and per-packet Python objects.
    #[allow(dead_code)]
    pub(crate) fn f64_le_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.dirs.len() * 15 * 8);
        macro_rules! column {
            ($values:expr) => {
                for &value in $values {
                    bytes.extend_from_slice(&(value as f64).to_le_bytes());
                }
            };
        }
        column!(&self.dirs);
        column!(&self.lens);
        column!(&self.timestamps);
        column!(&self.window);
        column!(&self.fin);
        column!(&self.syn);
        column!(&self.rst);
        column!(&self.psh);
        column!(&self.ack);
        column!(&self.urg);
        column!(&self.cwr);
        column!(&self.ece);
        column!(&self.ttl);
        column!(&self.ip_df);
        column!(&self.ip_mf);
        bytes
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

        let row = crate::sequence_fields::sequence_row(packet, fwd, ts.saturating_sub(*first));
        self.dirs.push(row[0] as i32);
        self.lens.push(row[1] as i32);
        self.timestamps.push(row[2]);
        self.window.push(row[3] as u16);
        self.fin.push(row[4] as u8);
        self.syn.push(row[5] as u8);
        self.rst.push(row[6] as u8);
        self.psh.push(row[7] as u8);
        self.ack.push(row[8] as u8);
        self.urg.push(row[9] as u8);
        self.cwr.push(row[10] as u8);
        self.ece.push(row[11] as u8);
        self.ttl.push(row[12] as u8);
        self.ip_df.push(row[13] as u8);
        self.ip_mf.push(row[14] as u8);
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
        crate::sequence_fields::FEATURE_NAMES.join(",")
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
