use std::time::SystemTime;

use kcp::{KCP_OVERHEAD, Kcp, get_conv, get_sn};
use thiserror::Error;
use tracing::{Level, info, instrument, span, trace, warn};

use crate::network::bytes_as_hex;

#[derive(Error, Debug)]
pub enum KcpError {
    #[error("kcp header must be at least {expected} bytes, but was {actual}")]
    HeaderTooShort { expected: usize, actual: usize },
    #[error("kcp client was not constructed")]
    ClientNotConstructed,
    #[error(
        "kcp packet does not belong to expected conversation (expected {expected}, was {actual})"
    )]
    PacketDoesNotBelongToConversation { expected: u32, actual: u32 },
    #[error(
        "segment at offset {offset} is too short (need at least {min_size} bytes, but only {remaining} bytes remain)"
    )]
    SegmentTooShort {
        offset: usize,
        min_size: usize,
        remaining: usize,
    },
    #[error(
        "segment content length {content_len} at offset {offset} exceeds remaining data (only {remaining} bytes remain)"
    )]
    ContentLengthExceedsData {
        offset: usize,
        content_len: usize,
        remaining: usize,
    },
    #[error("invalid segment header at offset {offset}")]
    InvalidSegmentHeader { offset: usize },
    #[error(transparent)]
    InnerKcpError(#[from] kcp::Error),
}

/// The command of a KCP segment that carries data
const KCP_CMD_PUSH: u8 = 81;

/// A sniffer joining a conversation whose first data segment is earlier than this still starts at
/// the beginning: the segments before are most likely only arriving out of order
const JOIN_FROM_START_BELOW: u32 = 64;

pub(crate) struct KcpSniffer {
    conv_id: u32,
    kcp: Kcp<Vec<u8>>,
    time_start: SystemTime,
    /// Whether this sniffer came in partway through the conversation and still has to find where
    /// a message starts
    joining: bool,
    /// Whether it joined partway through and skipped the start of the conversation
    skipped: bool,
}

impl KcpSniffer {
    #[instrument]
    pub(crate) fn new(conv_id: u32) -> Self {
        info!("new connection, created new kcp instance");

        KcpSniffer {
            conv_id,
            kcp: new_kcp(conv_id),
            time_start: SystemTime::now(),
            joining: false,
            skipped: false,
        }
    }

    /// A sniffer for a conversation that started before it did, so that segment 0 won't come.
    /// It waits for the end of a message and receives from the segment after it.
    pub(crate) fn joining(conv_id: u32) -> Self {
        KcpSniffer {
            joining: true,
            ..KcpSniffer::new(conv_id)
        }
    }

    /// Whether this sniffer joined partway through and skipped the start of the conversation
    pub(crate) fn skipped(&self) -> bool {
        self.skipped
    }

    #[instrument(skip_all, fields(conv_id = self.conv_id, len = segments.len()))]
    pub fn receive_segments(&mut self, segments: &[u8]) -> Result<Vec<Vec<u8>>, KcpError> {
        let conv_id = validate_kcp_segment(segments)?;

        if conv_id != self.conv_id {
            warn!(
                expected = self.conv_id,
                actual = conv_id,
                "packet did not belong to conversation"
            );
            return Err(KcpError::PacketDoesNotBelongToConversation {
                expected: self.conv_id,
                actual: conv_id,
            });
        }

        trace!("message data: {}", bytes_as_hex(segments));

        // game uses special format which adds 4 bytes at index 4,
        // reprocess to discard bytes 4..8 of every segment
        let segments = reformat_kcp_segments(segments)?;

        if self.joining {
            match join_point(&segments) {
                Join::Wait => return Ok(Vec::new()),
                Join::FromStart => {}
                Join::At(sn) => {
                    info!(sn, "joined a conversation under way");
                    self.kcp.skip_to(sn);
                    self.skipped = true;
                }
            }
            self.joining = false;
        }

        self.kcp.input(&segments)?;

        let mut recv = Vec::new();
        while let Ok(size) = self.kcp.peeksize() {
            let span = span!(Level::TRACE, "receiving", size);
            let _enter = span.enter();

            let mut bytes = vec![0; size];

            match self.kcp.recv(&mut bytes) {
                Ok(_size) => {
                    recv.push(bytes);
                }
                Err(e) => {
                    warn!(%e, "could not receive kcp bytes");
                    // error ignored
                }
            }
        }

        let _ = self.kcp.update(self.clock()); // error ignored

        Ok(recv)
    }

    #[inline]
    fn clock(&self) -> u32 {
        SystemTime::now()
            .duration_since(self.time_start)
            .expect("time went backwards")
            .as_millis() as u32
    }
}

/// Where a sniffer joining a conversation starts receiving
#[derive(Debug, PartialEq, Eq)]
enum Join {
    /// No message ends in these segments
    Wait,
    /// The conversation is young enough to receive from its first segment
    FromStart,
    /// From this segment on, the first after a message ends
    At(u32),
}

/// Finds where to start receiving in reformatted segments (see [`reformat_kcp_segments`])
fn join_point(segments: &[u8]) -> Join {
    let mut i = 0;
    let mut first = true;
    while i + KCP_OVERHEAD <= segments.len() {
        let segment = &segments[i..];
        let (cmd, frg, sn) = (segment[4], segment[5], get_sn(segment));
        let len = u32::from_le_bytes(segment[20..24].try_into().unwrap()) as usize;
        if cmd == KCP_CMD_PUSH {
            if first && sn < JOIN_FROM_START_BELOW {
                return Join::FromStart;
            }
            first = false;
            // Fragments count down, the last of a message is 0
            if frg == 0 {
                return Join::At(sn.wrapping_add(1));
            }
        }
        i += KCP_OVERHEAD + len;
    }
    Join::Wait
}

#[inline]
fn new_kcp(conv_id: u32) -> Kcp<Vec<u8>> {
    let mut kcp = Kcp::new(conv_id, Vec::new());
    kcp.set_wndsize(1024, 1024);
    kcp
}

pub(crate) fn validate_kcp_segment(payload: &[u8]) -> Result<u32, KcpError> {
    if payload.len() <= KCP_OVERHEAD {
        warn!(
            len = payload.len(),
            data = bytes_as_hex(payload),
            "kcp header was too short"
        );
        return Err(KcpError::HeaderTooShort {
            expected: KCP_OVERHEAD,
            actual: payload.len(),
        });
    }
    Ok(get_conv(payload))
}

// reformat to skip bytes 4..8
fn reformat_kcp_segments(data: &[u8]) -> Result<Vec<u8>, KcpError> {
    let span = span!(Level::TRACE, "split");
    let _enter = span.enter();

    let mut reformatted_bytes = Vec::new();

    trace!("before split: {}", bytes_as_hex(data));

    let mut i = 0;
    while i < data.len() {
        let remaining = data.len() - i;

        // Need at least 28 bytes for the header (conv_id[4] + skip[4] + remaining_header[20])
        if remaining < 28 {
            warn!(
                offset = i,
                remaining = remaining,
                "segment header too short"
            );
            return Err(KcpError::SegmentTooShort {
                offset: i,
                min_size: 28,
                remaining,
            });
        }

        let conv_id = &data[i..i + 4];

        let _ = &data[i + 4..i + 8]; // skip

        let remaining_header = &data[i + 8..i + 28];

        // Extract content length from bytes 24..28
        let content_len_bytes: [u8; 4] = data[i + 24..i + 28]
            .try_into()
            .map_err(|_| KcpError::InvalidSegmentHeader { offset: i })?;
        let content_len = u32::from_le_bytes(content_len_bytes) as usize;

        // Check if we have enough data for the content
        if remaining < 28 + content_len {
            warn!(
                offset = i,
                content_len = content_len,
                remaining = remaining,
                "segment content length exceeds remaining data"
            );
            return Err(KcpError::ContentLengthExceedsData {
                offset: i,
                content_len,
                remaining: remaining - 28,
            });
        }

        let content = &data[i + 28..i + 28 + content_len];

        for b in conv_id.iter().chain(remaining_header).chain(content) {
            reformatted_bytes.push(*b);
        }

        i += 28 + content_len;
    }

    trace!(" after split: {}", bytes_as_hex(&reformatted_bytes));

    Ok(reformatted_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reformatted segment: conv, cmd, frg, wnd, ts, sn, una, len, then `len` bytes
    fn segment(cmd: u8, frg: u8, sn: u32, len: u32) -> Vec<u8> {
        let mut bytes = 7u32.to_le_bytes().to_vec();
        bytes.extend([cmd, frg, 0, 0]);
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(sn.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(len.to_le_bytes());
        bytes.extend(std::iter::repeat_n(0, len as usize));
        bytes
    }

    const ACK: u8 = 82;

    #[test]
    fn a_join_starts_after_the_end_of_a_message() {
        let segments = [
            segment(ACK, 0, 9000, 0),
            segment(KCP_CMD_PUSH, 2, 5000, 10),
            segment(KCP_CMD_PUSH, 0, 5002, 3),
        ]
        .concat();
        assert_eq!(join_point(&segments), Join::At(5003));
    }

    #[test]
    fn a_join_waits_for_a_message_to_end() {
        let segments = [segment(KCP_CMD_PUSH, 3, 5000, 10), segment(ACK, 0, 1, 0)].concat();
        assert_eq!(join_point(&segments), Join::Wait);
        assert_eq!(join_point(&[]), Join::Wait);
    }

    #[test]
    fn a_young_conversation_is_joined_from_the_start() {
        assert_eq!(
            join_point(&segment(KCP_CMD_PUSH, 1, 3, 10)),
            Join::FromStart
        );
    }
}
