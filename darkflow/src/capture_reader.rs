//! Shared streaming PCAP/PCAPNG reader for the CLI and Python bindings.
//!
//! The CLI opens the permissive libpcap-compatible policy. The Python readers
//! request strict per-interface linktype/snaplen metadata; FlowReader alone may
//! discard a parser-classified incomplete final record.

use std::fs::File;

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, Utc};
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{
    create_reader, Block, OptionCode, PcapBlockOwned, PcapError, PcapNGOption,
};

#[cfg(all(
    feature = "io-uring-prefetch",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "pcap/prefetch.rs"]
mod prefetch;

/// Maximum capture length accepted by libpcap's Ethernet/SLL readers.
const MAXIMUM_SNAPLEN: u32 = 262_144;
const OBSOLETE_PACKET_BLOCK: u32 = 2;
/// Must fit a whole record, including the maximum accepted snaplen.
const READ_BUFFER_BYTES: usize = 1 << 20;

pub(crate) struct CapturedPacket<'a> {
    pub(crate) timestamp_us: i64,
    pub(crate) timestamp_ns: i128,
    pub(crate) linktype: i32,
    pub(crate) wirelen: u32,
    pub(crate) data: &'a [u8],
}

pub(crate) struct CaptureReader {
    pub(crate) path: String,
    blocks: Box<dyn PcapReaderIterator + Send>,
    cursor: usize,
    format: CaptureFormat,
    allow_truncated_tail: bool,
    truncated_tail_offset: Option<usize>,
}

enum CaptureFormat {
    Pcap {
        modified: bool,
        nanosecond: bool,
        big_endian: bool,
        snaplen: u32,
        linktype: i32,
    },
    PcapNg {
        big_endian: bool,
        interfaces: Vec<PcapNgInterface>,
        /// The first interface's snaplen spans sections in CLI mode.
        snaplen: Option<u32>,
        /// Strict mode uses each interface's own snaplen and exact ns time.
        strict: bool,
    },
}

struct PcapNgInterface {
    units_per_second: u64,
    offset_seconds: i64,
    linktype: i32,
    snaplen: u32,
}

impl CaptureReader {
    /// Open using the CLI's libpcap-compatible policy and retain a same-file
    /// handle so output configuration can reject overwriting the input.
    pub(crate) fn open(path: &str) -> anyhow::Result<(Self, same_file::Handle)> {
        let file = File::open(path).with_context(|| format!("cannot open {path}"))?;
        let input = same_file::Handle::from_file(file.try_clone()?)?;
        Ok((Self::from_file(path, file, false)?, input))
    }

    /// Open with strict metadata handling when requested. Strictness does not
    /// imply truncated-tail recovery; that is enabled explicitly by FlowReader.
    pub(crate) fn open_with_policy(path: &str, strict: bool) -> anyhow::Result<Self> {
        let file = File::open(path).with_context(|| format!("cannot open {path}"))?;
        Self::from_file(path, file, strict)
    }

    fn from_file(path: &str, file: File, strict: bool) -> anyhow::Result<Self> {
        #[cfg(all(
            feature = "io-uring-prefetch",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let file = prefetch::Reader::new(file);

        let mut blocks = create_reader(READ_BUFFER_BYTES, file)
            .map_err(|error| anyhow!("{path} is not a pcap or pcapng file: {error}"))?;
        let (len, format) = match blocks.next() {
            Ok((len, PcapBlockOwned::LegacyHeader(header))) => (
                len,
                CaptureFormat::Pcap {
                    modified: header.is_modified_format(),
                    nanosecond: header.is_nanosecond_precision(),
                    big_endian: header.is_bigendian(),
                    snaplen: effective_snaplen(header.snaplen),
                    linktype: header.network.0 & 0xffff,
                },
            ),
            Ok((len, PcapBlockOwned::NG(Block::SectionHeader(section)))) => (
                len,
                CaptureFormat::PcapNg {
                    big_endian: section.big_endian(),
                    interfaces: Vec::new(),
                    snaplen: None,
                    strict,
                },
            ),
            Ok((_, PcapBlockOwned::Legacy(_) | PcapBlockOwned::NG(_))) => {
                bail!("{path} does not start with a capture file header")
            }
            Err(error) => bail!("cannot read the header of {path}: {error}"),
        };
        blocks.consume(len);

        Ok(Self {
            path: path.to_owned(),
            blocks,
            cursor: 0,
            format,
            allow_truncated_tail: false,
            truncated_tail_offset: None,
        })
    }

    /// FlowReader may recover only a parser-classified incomplete final record.
    pub(crate) fn recover_truncated_tail(mut self) -> Self {
        self.allow_truncated_tail = true;
        self
    }

    pub(crate) fn truncated_tail_offset(&self) -> Option<usize> {
        self.truncated_tail_offset
    }

    /// Yield a window of packets borrowing the current parser buffer. A partly
    /// consumed window is safe to drop because `cursor` advances per record.
    pub(crate) fn next_window(
        &mut self,
    ) -> anyhow::Result<
        Option<impl Iterator<Item = anyhow::Result<CapturedPacket<'_>>> + '_>,
    > {
        loop {
            self.blocks
                .consume_noshift(std::mem::take(&mut self.cursor));
            let offset = self.blocks.consumed();
            let buffer_start = self.blocks.data().as_ptr() as usize;

            let (timestamp_us, timestamp_ns, linktype, wirelen, frame) =
                match self.blocks.next() {
                    Ok((len, block)) => {
                        self.cursor = len;
                        let Some(packet) = self.format.packet(block, offset)? else {
                            continue;
                        };
                        let start = (packet.data.as_ptr() as usize)
                            .checked_sub(buffer_start)
                            .expect("packet data lies in the read buffer");
                        let frame = start..start + packet.data.len();
                        (
                            packet.timestamp_us,
                            packet.timestamp_ns,
                            packet.linktype,
                            packet.wirelen,
                            frame,
                        )
                    }
                    Err(PcapError::Eof) => return Ok(None),
                    Err(PcapError::Incomplete(_)) => match self.blocks.refill() {
                        Ok(()) => continue,
                        Err(PcapError::Eof | PcapError::UnexpectedEof) => {
                            self.format
                                .check_truncated_record(self.blocks.data(), offset)?;
                            if self.allow_truncated_tail {
                                self.truncated_tail_offset = Some(offset);
                                return Ok(None);
                            }
                            bail!("incomplete record at offset {offset}");
                        }
                        Err(error) => bail!("read failed at offset {offset}: {error}"),
                    },
                    Err(PcapError::UnexpectedEof) => {
                        self.format
                            .check_truncated_record(self.blocks.data(), offset)?;
                        if self.allow_truncated_tail {
                            self.truncated_tail_offset = Some(offset);
                            return Ok(None);
                        }
                        bail!("incomplete record at offset {offset}");
                    }
                    Err(PcapError::BufferTooSmall) => {
                        bail!(
                            "corrupt record at offset {offset}: longer than {READ_BUFFER_BYTES} bytes"
                        )
                    }
                    Err(error) => bail!("corrupt record at offset {offset}: {error}"),
                };

            let buffer = self.blocks.data();
            assert_eq!(buffer.as_ptr() as usize, buffer_start);
            let first = CapturedPacket {
                timestamp_us,
                timestamp_ns,
                linktype,
                wirelen,
                data: &buffer[frame],
            };
            let format = &self.format;
            let cursor = &mut self.cursor;
            let tail = std::iter::from_fn(move || {
                let CaptureFormat::Pcap {
                    big_endian,
                    modified: false,
                    nanosecond,
                    snaplen,
                    linktype,
                } = *format
                else {
                    return format.next_enhanced(buffer, cursor, offset);
                };
                let bytes = &buffer[*cursor..];
                let (rest, record) = if big_endian {
                    pcap_parser::parse_pcap_frame_be(bytes)
                } else {
                    pcap_parser::parse_pcap_frame(bytes)
                }
                .ok()?;
                let record_offset = offset + *cursor;
                *cursor = buffer.len() - rest.len();
                Some(legacy_packet(
                    record,
                    nanosecond,
                    snaplen,
                    linktype,
                    record_offset,
                ))
            });
            return Ok(Some(std::iter::once(Ok(first)).chain(tail)));
        }
    }
}

#[inline]
fn legacy_packet(
    record: pcap_parser::LegacyPcapBlock<'_>,
    nanosecond: bool,
    snaplen: u32,
    linktype: i32,
    offset: usize,
) -> anyhow::Result<CapturedPacket<'_>> {
    check_legacy_caplen(record.caplen, offset)?;
    let fraction_limit = if nanosecond { 1_000_000_000 } else { 1_000_000 };
    if record.ts_usec >= fraction_limit {
        bail!("corrupt record at offset {offset}: timestamp fraction out of range");
    }
    let timestamp_us_fraction = if nanosecond {
        record.ts_usec / 1_000
    } else {
        record.ts_usec
    };
    Ok(CapturedPacket {
        timestamp_us: i64::from(record.ts_sec) * 1_000_000
            + i64::from(timestamp_us_fraction),
        timestamp_ns: i128::from(record.ts_sec) * 1_000_000_000
            + i128::from(record.ts_usec) * if nanosecond { 1 } else { 1_000 },
        linktype,
        wirelen: record.origlen,
        data: truncate_to_snaplen(record.data, snaplen),
    })
}

#[inline]
fn enhanced_packet<'a>(
    epb: pcap_parser::pcapng::EnhancedPacketBlock<'a>,
    interfaces: &[PcapNgInterface],
    snaplen: Option<u32>,
    strict: bool,
    offset: usize,
) -> anyhow::Result<CapturedPacket<'a>> {
    let interface = pcapng_interface(interfaces, epb.if_id, offset)?;
    let units = (u64::from(epb.ts_high) << 32) | u64::from(epb.ts_low);
    let timestamp_us = interface.timestamp_us(units, offset)?;
    Ok(CapturedPacket {
        timestamp_us,
        timestamp_ns: if strict {
            interface.timestamp_ns(units)
        } else {
            i128::from(timestamp_us) * 1_000
        },
        linktype: interface.linktype,
        wirelen: epb.origlen,
        data: truncate_to_snaplen(
            &epb.data[..epb.data.len().min(epb.caplen as usize)],
            if strict {
                interface.snaplen
            } else {
                snaplen.unwrap_or(MAXIMUM_SNAPLEN)
            },
        ),
    })
}

impl CaptureFormat {
    fn next_enhanced<'a>(
        &self,
        buffer: &'a [u8],
        cursor: &mut usize,
        offset: usize,
    ) -> Option<anyhow::Result<CapturedPacket<'a>>> {
        let Self::PcapNg {
            big_endian,
            ref interfaces,
            snaplen,
            strict,
        } = *self
        else {
            return None;
        };
        let bytes = &buffer[*cursor..];
        let (rest, epb) = if big_endian {
            pcap_parser::pcapng::parse_enhancedpacketblock_be(bytes)
        } else {
            pcap_parser::pcapng::parse_enhancedpacketblock_le(bytes)
        }
        .ok()?;
        let record_offset = offset + *cursor;
        *cursor = buffer.len() - rest.len();
        Some(enhanced_packet(
            epb,
            interfaces,
            snaplen,
            strict,
            record_offset,
        ))
    }

    fn packet<'a>(
        &mut self,
        block: PcapBlockOwned<'a>,
        offset: usize,
    ) -> anyhow::Result<Option<CapturedPacket<'a>>> {
        match (self, block) {
            (
                CaptureFormat::Pcap {
                    nanosecond,
                    snaplen,
                    linktype,
                    ..
                },
                PcapBlockOwned::Legacy(record),
            ) => legacy_packet(record, *nanosecond, *snaplen, *linktype, offset).map(Some),
            (
                CaptureFormat::PcapNg {
                    big_endian,
                    interfaces,
                    snaplen,
                    strict,
                },
                PcapBlockOwned::NG(block),
            ) => match block {
                Block::SectionHeader(section) => {
                    *big_endian = section.big_endian();
                    interfaces.clear();
                    if *strict {
                        *snaplen = None;
                    }
                    Ok(None)
                }
                Block::InterfaceDescription(idb) => {
                    let units_per_second = units_per_second(idb.if_tsresol).with_context(|| {
                        format!(
                            "corrupt interface at offset {offset}: invalid if_tsresol {}",
                            idb.if_tsresol
                        )
                    })?;
                    snaplen.get_or_insert(effective_snaplen(idb.snaplen));
                    interfaces.push(PcapNgInterface {
                        units_per_second,
                        offset_seconds: if_tsoffset(&idb.options, *big_endian),
                        linktype: idb.linktype.0,
                        snaplen: effective_snaplen(idb.snaplen),
                    });
                    Ok(None)
                }
                Block::EnhancedPacket(epb) => {
                    enhanced_packet(epb, interfaces, *snaplen, *strict, offset).map(Some)
                }
                // Simple Packet Blocks have no timestamp; use interface zero's offset.
                Block::SimplePacket(spb) => {
                    let interface = pcapng_interface(interfaces, 0, offset)?;
                    let timestamp_us = interface.timestamp_us(0, offset)?;
                    Ok(Some(CapturedPacket {
                        timestamp_us,
                        timestamp_ns: if *strict {
                            interface.timestamp_ns(0)
                        } else {
                            i128::from(timestamp_us) * 1_000
                        },
                        linktype: interface.linktype,
                        wirelen: spb.origlen,
                        data: truncate_to_snaplen(
                            &spb.data[..spb.data.len().min(spb.origlen as usize)],
                            if *strict {
                                interface.snaplen
                            } else {
                                snaplen.unwrap_or(MAXIMUM_SNAPLEN)
                            },
                        ),
                    }))
                }
                Block::NameResolution(_)
                | Block::InterfaceStatistics(_)
                | Block::SystemdJournalExport(_)
                | Block::DecryptionSecrets(_)
                | Block::ProcessInformation(_)
                | Block::Custom(_) => Ok(None),
                Block::Unknown(unknown) => {
                    // pcap-parser reads the block type as little-endian.
                    let block_type = if *big_endian {
                        unknown.block_type.swap_bytes()
                    } else {
                        unknown.block_type
                    };
                    if block_type == OBSOLETE_PACKET_BLOCK {
                        bail!("unsupported obsolete pcapng Packet Block at offset {offset}");
                    }
                    Ok(None)
                }
            },
            (_, PcapBlockOwned::LegacyHeader(_)) => {
                bail!("corrupt file: second pcap file header at offset {offset}")
            }
            (CaptureFormat::Pcap { .. }, PcapBlockOwned::NG(_))
            | (CaptureFormat::PcapNg { .. }, PcapBlockOwned::Legacy(_)) => {
                bail!("corrupt file: mixed pcap and pcapng records at offset {offset}")
            }
        }
    }

    /// Distinguish invalid lengths from an interrupted final record.
    fn check_truncated_record(&self, remaining: &[u8], offset: usize) -> anyhow::Result<()> {
        match self {
            CaptureFormat::Pcap { big_endian, .. } => {
                let Some(caplen) = remaining.get(8..12) else {
                    return Ok(());
                };
                let caplen = [caplen[0], caplen[1], caplen[2], caplen[3]];
                let caplen = if *big_endian {
                    u32::from_be_bytes(caplen)
                } else {
                    u32::from_le_bytes(caplen)
                };
                check_legacy_caplen(caplen, offset)
            }
            CaptureFormat::PcapNg { .. } => Ok(()),
        }
    }
}

impl PcapNgInterface {
    /// Apply offsets before scaling to avoid overflow and preserve sub-us time.
    fn timestamp_us(&self, units: u64, offset: usize) -> anyhow::Result<i64> {
        let (seconds, micros) = match self.units_per_second {
            1_000_000 => (units / 1_000_000, units % 1_000_000),
            1_000_000_000 => (units / 1_000_000_000, (units % 1_000_000_000) / 1_000),
            scale => {
                let fraction = u128::from(units % scale);
                let micros = fraction * 1_000_000 / u128::from(scale);
                (units / scale, micros as u64)
            }
        };
        let seconds = i64::try_from(seconds)
            .ok()
            .and_then(|seconds| seconds.checked_add(self.offset_seconds))
            .with_context(|| {
                format!("corrupt packet at offset {offset}: timestamp out of range")
            })?;
        if !(DateTime::<Utc>::MIN_UTC.timestamp()..=DateTime::<Utc>::MAX_UTC.timestamp())
            .contains(&seconds)
        {
            bail!("corrupt record at offset {offset}: timestamp out of range");
        }
        Ok(seconds * 1_000_000 + micros as i64)
    }

    fn timestamp_ns(&self, units: u64) -> i128 {
        let scale = u128::from(self.units_per_second);
        let seconds = i128::from(units / self.units_per_second)
            + i128::from(self.offset_seconds);
        let fraction_ns = (u128::from(units % self.units_per_second) * 1_000_000_000
            / scale) as i128;
        seconds * 1_000_000_000 + fraction_ns
    }
}

/// pcap-parser assumes little-endian offsets.
fn if_tsoffset(options: &[PcapNGOption], big_endian: bool) -> i64 {
    options
        .iter()
        .find(|option| option.code == OptionCode::IfTsoffset)
        .and_then(|option| option.value.get(..8))
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .map_or(0, |bytes| {
            if big_endian {
                i64::from_be_bytes(bytes)
            } else {
                i64::from_le_bytes(bytes)
            }
        })
}

/// pcap-parser rejects binary resolutions; support decimal and binary scales.
fn units_per_second(if_tsresol: u8) -> Option<u64> {
    let exponent = u32::from(if_tsresol & 0x7f);
    if if_tsresol & 0x80 == 0 {
        10_u64.checked_pow(exponent)
    } else {
        1_u64.checked_shl(exponent)
    }
}

fn pcapng_interface(
    interfaces: &[PcapNgInterface],
    interface_id: u32,
    offset: usize,
) -> anyhow::Result<&PcapNgInterface> {
    usize::try_from(interface_id)
        .ok()
        .and_then(|index| interfaces.get(index))
        .with_context(|| {
            format!("corrupt packet at offset {offset}: no interface with ID {interface_id}")
        })
}

fn check_legacy_caplen(caplen: u32, offset: usize) -> anyhow::Result<()> {
    if caplen > MAXIMUM_SNAPLEN {
        bail!(
            "corrupt record at offset {offset}: capture length {caplen} exceeds {MAXIMUM_SNAPLEN}"
        );
    }
    Ok(())
}

fn effective_snaplen(snaplen: u32) -> u32 {
    if snaplen == 0 || snaplen > MAXIMUM_SNAPLEN {
        MAXIMUM_SNAPLEN
    } else {
        snaplen
    }
}

fn truncate_to_snaplen(data: &[u8], snaplen: u32) -> &[u8] {
    &data[..data.len().min(snaplen as usize)]
}
