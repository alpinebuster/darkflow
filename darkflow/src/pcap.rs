use std::num::{NonZeroU64, NonZeroUsize};

use crate::capture_reader::CaptureReader;
use crate::flow_key::ShardSelector;
use crate::output::FlowSink;
use crate::Flow;
use crate::{
    flow_table::{finish_shard_workers, FlowTable},
    packet_features::PacketFeatures,
};
use anyhow::Context;
use common::wire::{
    EthernetHeader, LinuxCookedHeader, VlanTag, ETHER_TYPE_IPV4, ETHER_TYPE_IPV6, ETHER_TYPE_VLAN,
};
use log::{debug, error};
use tokio::{sync::mpsc, task::JoinSet};
use zerocopy::FromBytes;

#[cfg(test)]
pub async fn read_pcap_file<T>(
    path: &str,
    exporter: impl FlowSink<T>,
    num_threads: u8,
    active_timeout: u64,
    idle_timeout: u64,
    early_export: Option<NonZeroU64>,
    expiration_check_interval: u64,
) -> Result<(), anyhow::Error>
where
    T: Flow,
{
    let (capture, _) = CaptureReader::open(path)?;
    capture
        .process::<T>(
            exporter,
            num_threads,
            active_timeout,
            idle_timeout,
            early_export,
            expiration_check_interval,
        )
        .await
}

impl CaptureReader {
    pub async fn process<T: Flow>(
        mut self,
        exporter: impl FlowSink<T>,
        num_threads: u8,
        active_timeout: u64,
        idle_timeout: u64,
        early_export: Option<NonZeroU64>,
        expiration_check_interval: u64,
    ) -> anyhow::Result<()> {
        let shard_count = NonZeroUsize::new(usize::from(num_threads))
            .context("thread count must be at least 1")?;
        let path = self.path.clone();

        let (senders, workers) = spawn_shard_workers::<T>(
            num_threads,
            &exporter,
            active_timeout,
            idle_timeout,
            early_export,
            expiration_check_interval,
        );
        let dispatcher = ShardDispatcher::new(shard_count, senders);
        let read = dispatch_packets(
            &mut self,
            dispatcher,
            T::CAPTURE_TCP_PAYLOAD,
            (expiration_check_interval * 1_000_000) as i64,
            || exporter.is_closed(),
        )
        .await;
        drop(exporter);

        // Finalize the valid prefix before returning a read error.
        let processed = finish_shard_workers(workers).await?;
        let decoded = read.with_context(|| format!("stopped reading {path}"))?;
        anyhow::ensure!(
            processed == decoded,
            "offline capture decoded {decoded} packets but flow shards processed {processed}",
        );
        debug!("Finished reading the pcap file: {path:?}");
        Ok(())
    }
}

async fn dispatch_packets(
    capture: &mut CaptureReader,
    mut dispatcher: ShardDispatcher,
    capture_tcp_payload: bool,
    check_interval_us: i64,
    output_closed: impl Fn() -> bool,
) -> anyhow::Result<u64> {
    let mut decoded = 0;
    let mut next_check_time_us = None;
    let mut last_timestamp_us = None;
    let result = 'read: loop {
        anyhow::ensure!(!output_closed(), "output writer stopped");
        #[cfg(feature = "gpu-fold")]
        anyhow::ensure!(!crate::gpu::failed(), "GPU worker unavailable");

        let window = match capture.next_window() {
            Ok(Some(window)) => window,
            Ok(None) => break Ok(decoded),
            Err(error) => break Err(error),
        };
        for packet in window {
            let packet = match packet {
                Ok(packet) => packet,
                Err(error) => break 'read Err(error),
            };
            let timestamp_us = packet.timestamp_us;
            last_timestamp_us = Some(timestamp_us);
            if next_check_time_us.is_none_or(|next_check| timestamp_us >= next_check) {
                dispatcher.expire(timestamp_us).await?;
                next_check_time_us = Some(timestamp_us.saturating_add(check_interval_us));
            }

            if let Some(features) = decode_frame(packet.data, timestamp_us, capture_tcp_payload) {
                decoded += 1;
                if let Some(shard) = dispatcher.push(features) {
                    dispatcher.send_pending(shard).await?;
                }
            }
        }
    };

    if let Some(timestamp_us) = last_timestamp_us {
        dispatcher.expire(timestamp_us).await?;
        for sender in &dispatcher.senders {
            sender
                .send(ShardMessage::Finish(timestamp_us))
                .await
                .context("finishing offline shard")?;
        }
    }
    result
}

/// Locate the network header once, then decode Ethernet and Linux cooked
/// frames through the same IP parser, including single-tag VLAN captures.
pub(crate) fn decode_frame(
    data: &[u8],
    timestamp_us: i64,
    capture_tcp_payload: bool,
) -> Option<PacketFeatures> {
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
            PacketFeatures::from_ipv4_packet(payload, timestamp_us, capture_tcp_payload)
        }
        ETHER_TYPE_IPV6 => {
            PacketFeatures::from_ipv6_packet(payload, timestamp_us, capture_tcp_payload)
        }
        _ => {
            debug!("Unsupported EtherType: {ether_type:#06x}");
            None
        }
    }
}

/// Packets routed to a shard per channel send.
const SHARD_BATCH_SIZE: usize = 512;
/// Batches that may wait for a shard (about 10k packets).
const SHARD_QUEUE_CAPACITY: usize = 10_000 / SHARD_BATCH_SIZE;

enum ShardMessage {
    Packets(Vec<PacketFeatures>),
    Expire(i64),
    Finish(i64),
}

/// Routes packets and capture-clock sweeps in the same order to every shard.
struct ShardDispatcher {
    selector: ShardSelector,
    senders: Vec<mpsc::Sender<ShardMessage>>,
    pending: Vec<Vec<PacketFeatures>>,
}

impl ShardDispatcher {
    fn new(shard_count: NonZeroUsize, senders: Vec<mpsc::Sender<ShardMessage>>) -> Self {
        Self {
            selector: ShardSelector::new(shard_count),
            pending: senders
                .iter()
                .map(|_| Vec::with_capacity(SHARD_BATCH_SIZE))
                .collect(),
            senders,
        }
    }

    /// Only a full batch needs an asynchronous channel send.
    fn push(&mut self, packet_features: PacketFeatures) -> Option<usize> {
        let shard_index = self.selector.shard_index(&packet_features);
        let batch = &mut self.pending[shard_index];
        batch.push(packet_features);
        (batch.len() >= SHARD_BATCH_SIZE).then_some(shard_index)
    }

    /// Sends every partially filled batch.
    async fn flush(&mut self) -> anyhow::Result<()> {
        for shard_index in 0..self.pending.len() {
            if !self.pending[shard_index].is_empty() {
                self.send_pending(shard_index).await?;
            }
        }
        Ok(())
    }

    /// Flush packets before sending the same capture-clock sweep to every shard.
    async fn expire(&mut self, timestamp_us: i64) -> anyhow::Result<()> {
        self.flush().await?;
        for sender in &self.senders {
            sender
                .send(ShardMessage::Expire(timestamp_us))
                .await
                .context("expiring offline shard")?;
        }
        Ok(())
    }

    async fn send_pending(&mut self, shard_index: usize) -> anyhow::Result<()> {
        let batch = std::mem::replace(
            &mut self.pending[shard_index],
            Vec::with_capacity(SHARD_BATCH_SIZE),
        );
        self.senders[shard_index]
            .send(ShardMessage::Packets(batch))
            .await
            .with_context(|| format!("sending packets to offline shard {shard_index}"))
    }
}

/// Creates shard channels to FlowTables and spawns processing tasks for each shard.
fn spawn_shard_workers<T>(
    num_shards: u8,
    exporter: &impl FlowSink<T>,
    active_timeout: u64,
    idle_timeout: u64,
    early_export: Option<NonZeroU64>,
    expiration_check_interval: u64,
) -> (Vec<mpsc::Sender<ShardMessage>>, JoinSet<u64>)
where
    T: Flow,
{
    debug!("Creating {} sharded FlowTables...", num_shards);
    let mut workers = JoinSet::new();
    let mut shard_senders = Vec::with_capacity(num_shards as usize);
    for shard in 0..num_shards {
        let (tx, mut rx) = mpsc::channel::<ShardMessage>(SHARD_QUEUE_CAPACITY);
        let mut flow_table = FlowTable::new(
            active_timeout,
            idle_timeout,
            early_export,
            exporter.pcap_shard_output(usize::from(shard)),
            expiration_check_interval,
        );

        workers.spawn(async move {
            let mut processed = 0;
            while let Some(message) = rx.recv().await {
                match message {
                    ShardMessage::Packets(packets) => {
                        processed += packets.len() as u64;
                        flow_table.process_offline_batch(&packets).await;
                    }
                    ShardMessage::Expire(timestamp_us) => {
                        flow_table.export_expired_flows(timestamp_us).await;
                        if T::USES_CONNECTION_HISTORY {
                            flow_table.publish_offline_watermark(timestamp_us).await;
                        }
                    }
                    ShardMessage::Finish(timestamp_us) => {
                        flow_table.export_all_flows(timestamp_us).await;
                    }
                }
            }
            processed
        });
        shard_senders.push(tx);
    }
    debug!("Sharded FlowTables created");

    (shard_senders, workers)
}
