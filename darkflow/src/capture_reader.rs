//! Shared streaming capture framing for the CLI and offline Python binding.
use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, Utc};
use log::warn;
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{create_reader, Block, OptionCode, PcapBlockOwned, PcapError, PcapNGOption};
use std::fs::File;

#[cfg(all(
    feature = "io-uring-prefetch",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "pcap/prefetch.rs"]
mod prefetch;

/// libpcap's `MAXIMUM_SNAPLEN`: no Ethernet or Linux cooked capture record
/// may be longer, and files that declare no snapshot length get this one.
const MAXIMUM_SNAPLEN: u32 = 262_144;
/// pcapng block type of the Packet Block that Enhanced Packet Blocks replaced.
const OBSOLETE_PACKET_BLOCK: u32 = 2;
/// Streaming read buffer. Each record must fit in it whole, so it is
/// comfortably larger than `MAXIMUM_SNAPLEN` plus a record header.
const READ_BUFFER_BYTES: usize = 1 << 20;

/// One captured frame, with the timestamp libpcap would have reported at its
/// default microsecond precision.
pub(crate) struct CapturedPacket<'a> {
    pub(crate) timestamp_us: i64,
    pub(crate) timestamp_ns: i128,
    pub(crate) linktype: i32,
    pub(crate) wirelen: u32,
    pub(crate) data: &'a [u8],
}

/// Streams the packets of a classic pcap or pcapng file through a fixed-size
/// buffer, with the semantics of libpcap's `pcap_next_ex`: timestamps are
/// truncated to microseconds and frames are cut to the snapshot length.
///
/// The CLI warns on a truncated final record. Strict readers (the binding)
/// use each pcapng interface's snaplen and report truncated EOF as an error,
/// unless the native flow reader explicitly opts into recovering the prefix.
pub(crate) struct CaptureReader {
    blocks: Box<dyn PcapReaderIterator + Send>,
    /// Complete bytes in the current window. Commit them before the next
    /// refill so a returned packet can borrow the underlying buffer.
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
        /// Byte order of the current section.
        big_endian: bool,
        /// Interfaces of the current section, indexed by interface ID.
        interfaces: Vec<PcapNgInterface>,
        strict: bool,
        /// Snapshot length of the first interface in the file, which is what
        /// libpcap applies to every packet.
        snaplen: Option<u32>,
    },
}

struct PcapNgInterface {
    /// Timestamp units per second, from `if_tsresol`.
    units_per_second: u64,
    /// Seconds added to every timestamp, from `if_tsoffset`.
    offset_seconds: i64,
    linktype: i32,
    snaplen: u32,
}

impl CaptureReader {
    pub(crate) fn open(path: &str) -> anyhow::Result<Self> {
        Self::open_with_policy(path, false)
    }

    pub(crate) fn open_with_policy(path: &str, strict: bool) -> anyhow::Result<Self> {
        let file = File::open(path).with_context(|| format!("cannot open {path}"))?;
        #[cfg(all(
            feature = "io-uring-prefetch",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let file = prefetch::Reader::new(file);
        let mut blocks = create_reader(READ_BUFFER_BYTES, file)
            .map_err(|e| anyhow!("{path} is not a pcap or pcapng file: {e}"))?;
        // The legacy reader yields its file header as the first block, and a
        // pcapng file must start with a Section Header Block.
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
            Ok((len, PcapBlockOwned::NG(Block::SectionHeader(shb)))) => (
                len,
                CaptureFormat::PcapNg {
                    big_endian: shb.big_endian(),
                    interfaces: Vec::new(),
                    strict,
                    snaplen: None,
                },
            ),
            Ok((_, PcapBlockOwned::Legacy(_) | PcapBlockOwned::NG(_))) => {
                bail!("{path} does not start with a capture file header")
            }
            Err(e) => bail!("cannot read the header of {path}: {e}"),
        };
        blocks.consume(len);
        Ok(Self {
            blocks,
            cursor: 0,
            format,
            allow_truncated_tail: !strict,
            truncated_tail_offset: None,
        })
    }

    /// Recover only a parser-classified incomplete final record, while keeping
    /// strict timestamp and per-interface snaplen semantics for complete frames.
    #[allow(dead_code, reason = "Used by the offline Python binding, not the CLI")]
    pub(crate) fn recover_truncated_tail(mut self) -> Self {
        self.allow_truncated_tail = true;
        self
    }

    #[allow(dead_code, reason = "Used by the offline Python binding, not the CLI")]
    pub(crate) fn truncated_tail_offset(&self) -> Option<usize> {
        self.truncated_tail_offset
    }

    /// The streaming parser handles refills, incomplete records and the
    /// first frame. Borrow the same window for the following complete
    /// classic pcap records or pcapng enhanced packets. Stop before any
    /// change to a section or interface so the reader applies it in order.
    pub(crate) fn next_window(
        &mut self,
    ) -> anyhow::Result<Option<impl Iterator<Item = anyhow::Result<CapturedPacket<'_>>> + '_>> {
        loop {
            // Refill shifts only the incomplete tail. Shifting at half capacity
            // copies the unread half of the buffer on every full read.
            self.blocks
                .consume_noshift(std::mem::take(&mut self.cursor));
            let offset = self.blocks.consumed();
            let buffer_start = self.blocks.data().as_ptr() as usize;
            // The borrow `next` returns cannot leave the loop iteration, so a
            // packet's frame is recorded as a range of the read buffer and
            // borrowed again below. `next` parses the buffer without moving it.
            let (timestamp_us, timestamp_ns, linktype, wirelen, frame) = match self.blocks.next() {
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
                Err(PcapError::Incomplete(_)) => {
                    if let Err(e) = self.blocks.refill() {
                        bail!("read failed at offset {offset}: {e}");
                    }
                    continue;
                }
                Err(PcapError::UnexpectedEof) => {
                    self.format
                        .check_truncated_record(self.blocks.data(), offset)?;
                    if !self.allow_truncated_tail {
                        bail!("capture ends inside record at offset {offset}");
                    }
                    self.truncated_tail_offset = Some(offset);
                    warn!(
                        "Capture file ends inside the record at offset {offset}; ignoring that record"
                    );
                    return Ok(None);
                }
                Err(PcapError::BufferTooSmall) => {
                    bail!(
                        "corrupt record at offset {offset}: longer than {READ_BUFFER_BYTES} bytes"
                    )
                }
                Err(e) => bail!("corrupt record at offset {offset}: {e}"),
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
                // An incomplete frame must return to the streaming parser.
                // Keep its bytes intact so refill and errors follow one path.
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
    let ts_usec = if nanosecond {
        record.ts_usec / 1000
    } else {
        record.ts_usec
    };
    Ok(CapturedPacket {
        timestamp_us: i64::from(record.ts_sec) * 1_000_000 + i64::from(ts_usec),
        timestamp_ns: i128::from(record.ts_sec) * 1_000_000_000
            + i128::from(record.ts_usec) * if nanosecond { 1 } else { 1000 },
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
            i128::from(timestamp_us) * 1000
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
    /// Only walk complete enhanced packets. Every section, interface
    /// change or short read goes back through the streaming parser.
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

    /// Returns the packet a block carries, or updates the reader state for a
    /// block that carries none.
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
                Block::SectionHeader(shb) => {
                    *big_endian = shb.big_endian();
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
                // A Simple Packet Block belongs to interface 0 and carries no
                // timestamp; libpcap reports it at the interface offset.
                Block::SimplePacket(spb) => {
                    let interface = pcapng_interface(interfaces, 0, offset)?;
                    let timestamp_us = interface.timestamp_us(0, offset)?;
                    Ok(Some(CapturedPacket {
                        timestamp_us,
                        timestamp_ns: if *strict {
                            interface.timestamp_ns(0)
                        } else {
                            i128::from(timestamp_us) * 1000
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
                    // pcap-parser reads the type as little-endian.
                    let block_type = if *big_endian {
                        unknown.block_type.swap_bytes()
                    } else {
                        unknown.block_type
                    };
                    // libpcap still reads the obsolete Packet Block. Skipping
                    // it would drop packets silently.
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

    /// Fails if the record that runs past the end of the file was never a
    /// plausible record, so that corruption is not mistaken for a capture that
    /// was cut short while being written.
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
            // pcapng blocks carry their own length, which the parser has
            // already checked against the block structure.
            CaptureFormat::PcapNg { .. } => Ok(()),
        }
    }
}

impl PcapNgInterface {
    fn timestamp_ns(&self, units: u64) -> i128 {
        i128::from(units) * 1_000_000_000 / i128::from(self.units_per_second)
            + i128::from(self.offset_seconds) * 1_000_000_000
    }

    /// Convert interface ticks to epoch microseconds, truncating like libpcap.
    /// Split before applying the signed offset so it can bring large unsigned
    /// tick counts back into range.
    fn timestamp_us(&self, units: u64, offset: usize) -> anyhow::Result<i64> {
        let (seconds, micros) = match self.units_per_second {
            1_000_000 => (units / 1_000_000, units % 1_000_000),
            1_000_000_000 => (units / 1_000_000_000, (units % 1_000_000_000) / 1_000),
            scale => {
                // Other decimal and binary resolutions can overflow u64
                // during scaling. The result is always below one million.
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
        // Classic pcap seconds fit in u32. Only pcapng offsets and timestamp
        // units can place a packet outside the exporter's UTC date range.
        if !(DateTime::<Utc>::MIN_UTC.timestamp()..=DateTime::<Utc>::MAX_UTC.timestamp())
            .contains(&seconds)
        {
            bail!("corrupt record at offset {offset}: timestamp out of range");
        }
        // Chrono's entire supported range fits in i64 microseconds.
        Ok(seconds * 1_000_000 + micros as i64)
    }
}

/// Decodes `if_tsoffset` in the section's byte order. pcap-parser's own
/// decoder always reads it as little-endian.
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

/// Decodes `if_tsresol`: 10^n units per second, or 2^n when the top bit is
/// set. pcap-parser's own decoder rejects every binary resolution.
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

/// libpcap rejects a classic pcap record longer than `MAXIMUM_SNAPLEN` as
/// corrupt instead of reading it.
fn check_legacy_caplen(caplen: u32, offset: usize) -> anyhow::Result<()> {
    if caplen > MAXIMUM_SNAPLEN {
        bail!(
            "corrupt record at offset {offset}: capture length {caplen} exceeds {MAXIMUM_SNAPLEN}"
        );
    }
    Ok(())
}

/// libpcap treats a snapshot length of 0, or one above `MAXIMUM_SNAPLEN`, as
/// `MAXIMUM_SNAPLEN`.
fn effective_snaplen(snaplen: u32) -> u32 {
    if snaplen == 0 || snaplen > MAXIMUM_SNAPLEN {
        MAXIMUM_SNAPLEN
    } else {
        snaplen
    }
}

/// libpcap never returns more of a frame than the file's snapshot length.
fn truncate_to_snaplen(data: &[u8], snaplen: u32) -> &[u8] {
    &data[..data.len().min(snaplen as usize)]
}
