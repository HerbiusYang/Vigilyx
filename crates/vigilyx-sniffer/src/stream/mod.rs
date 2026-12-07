//! TCP StreamreassembleModule

//! Same1 TCP Connectionof datapacketreassemble CompletedataStream.
//! emailContent,due to emailContent TCP packet.

//! Performance optimizations:
//! - Use BTreeMap According toSequenceNumber (O(log n))
//! - AllocatebufferDistrict MemoryAllocate
//! - Set largeStreamsizePrevent memory exhaustion attacks

//! - Process TCP SequenceNumber (32bit Number 0xFFFFFFFF -> 0x00000000)
//! - Process,, datapacket

use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use rustc_hash::FxHasher;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::BuildHasherDefault;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, warn};

// TCP Sequence number comparison (Process)

/// TCP Sequence number comparison: a <b (Consider wrap-around)
///
/// TCP SequenceNumber 32 bit Number, From 0xFFFFFFFF 0x00000000.
/// Use Number value:if (a - b) of Numbervalue <0, a <b
#[inline(always)]
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// TCP Sequence number comparison: a <= b (Consider wrap-around)
#[inline(always)]
fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

/// TCP Sequence number comparison: a> b (Consider wrap-around)
#[inline(always)]
fn seq_gt(a: u32, b: u32) -> bool {
    seq_lt(b, a)
}

/// TCP Sequence number comparison: a>= b (Consider wrap-around)
#[inline(always)]
fn seq_ge(a: u32, b: u32) -> bool {
    a == b || seq_gt(a, b)
}

/// Maximum bytes retained by one half-stream. Larger bodies are deliberately truncated at
/// the capture layer instead of allowing a single slow connection to dominate memory.
const MAX_STREAM_SIZE: usize = 32 * 1024 * 1024;

/// SEC: Global memory budget for all TCP reassembly buffers (512 MB).
/// Prevents OOM when many large/slow streams accumulate simultaneously.
pub(crate) const GLOBAL_REASSEMBLY_BUDGET: u64 = 512 * 1024 * 1024;

/// largepacketCount (Stream packet metadata guard)
const MAX_PACKETS_PER_STREAM: usize = 50_000;

/// Streamtimeout duration (15minute)
const STREAM_TIMEOUT_SECS: u64 = 900;

/// large StreamCount
const MAX_ACTIVE_STREAMS: usize = 25_000;

type FxDashMap<K, V> = DashMap<K, V, BuildHasherDefault<FxHasher>>;

/// Shared byte quota used by every production half-stream. Reservation is atomic, so
/// concurrent session workers cannot collectively exceed the configured limit.
pub(crate) struct ReassemblyBudget {
    used: AtomicU64,
    limit: u64,
}

impl ReassemblyBudget {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            used: AtomicU64::new(0),
            limit,
        }
    }

    fn try_reserve(&self, bytes: usize) -> bool {
        let Ok(bytes) = u64::try_from(bytes) else {
            return false;
        };
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|next| *next <= self.limit)
            })
            .is_ok()
    }

    fn release(&self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let _ = self
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |used| {
                Some(used.saturating_sub(bytes))
            });
    }

    pub(crate) fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    pub(crate) fn limit(&self) -> u64 {
        self.limit
    }

    pub(crate) fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used())
    }
}

/// TCP Stream (4Yuan)
#[derive(Clone, Copy, Hash, Eq, PartialEq, Debug)]
pub struct StreamId {
    /// source IP (store)
    pub src_ip: u128,
    /// Target IP
    pub dst_ip: u128,
    /// sourcePort
    pub src_port: u16,
    /// TargetPort
    pub dst_port: u16,
}

impl StreamId {
    pub fn new(src_ip: u128, dst_ip: u128, src_port: u16, dst_port: u16) -> Self {
        Self {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
        }
    }

    /// Get Stream ID (Used for tracing)
    pub fn reverse(&self) -> Self {
        Self {
            src_ip: self.dst_ip,
            dst_ip: self.src_ip,
            src_port: self.dst_port,
            dst_port: self.src_port,
        }
    }
}

/// TCP dataSegment
#[derive(Clone)]
pub struct TcpSegment {
    /// SequenceNumber
    pub seq: u32,
    /// data
    pub data: Bytes,
    /// whether FIN packet
    pub is_fin: bool,
    /// whether RST packet
    pub is_rst: bool,
    /// Receivetimestamp
    pub timestamp: Instant,
}

#[derive(Clone, Debug, Default)]
pub struct TcpPendingSegmentsDiag {
    pub waiting_for_seq: Option<u32>,
    pub pending_segments: usize,
    pub pending_bytes: usize,
    pub first_pending_seq: Option<u32>,
    pub first_pending_len: usize,
    pub first_gap_bytes: usize,
    pub last_pending_seq: Option<u32>,
    pub last_pending_end_seq: Option<u32>,
    pub last_pending_len: usize,
}

impl fmt::Display for TcpPendingSegmentsDiag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.pending_segments == 0 {
            return match self.waiting_for_seq {
                Some(waiting_for_seq) => {
                    write!(f, "no pending segments; waiting_for_seq={waiting_for_seq}")
                }
                None => write!(f, "no pending segments"),
            };
        }

        write!(
            f,
            "waiting_for_seq={:?} first_pending_seq={:?} gap_before_first_pending_bytes={} first_pending_len={} pending_segments={} pending_bytes={} last_pending_seq={:?} last_pending_end_seq={:?} last_pending_len={}",
            self.waiting_for_seq,
            self.first_pending_seq,
            self.first_gap_bytes,
            self.first_pending_len,
            self.pending_segments,
            self.pending_bytes,
            self.last_pending_seq,
            self.last_pending_end_seq,
            self.last_pending_len
        )
    }
}

/// Single-direction TCP stream
pub struct TcpHalfStream {
    /// Segments ordered by sequence number
    segments: BTreeMap<u32, TcpSegment>,
    /// Earliest sequence number in the current reassembly window
    first_seq: Option<u32>,
    /// Next expected sequence number (end of reassembled data)
    next_seq: Option<u32>,
    /// Sequence number of the first byte in `reassembled`
    reassembled_start_seq: Option<u32>,
    /// Bytes before this sequence have already been consumed at an SMTP boundary.
    retired_before: Option<u32>,
    /// Reassembled contiguous data
    reassembled: BytesMut,
    /// Bytes charged for pending/reassembled data and any consumed prefix
    /// still held by the application parser.
    pub total_bytes: usize,
    /// Packet count
    packet_count: usize,
    /// Last activity timestamp
    last_activity: Instant,
    /// Whether stream is closed (FIN/RST received)
    is_closed: bool,
    /// Cumulative bytes prepended to reassembled buffer (for offset adjustment by caller)
    pub prepend_shift: usize,
    /// FIX #4: Number of bytes skipped due to gap tolerance (stream is not fully intact)
    pub gap_bytes_skipped: usize,
    /// Shared production-wide memory quota.
    budget: Arc<ReassemblyBudget>,
}

impl TcpHalfStream {
    pub fn new() -> Self {
        Self::with_budget(Arc::new(ReassemblyBudget::new(GLOBAL_REASSEMBLY_BUDGET)))
    }

    pub(crate) fn with_budget(budget: Arc<ReassemblyBudget>) -> Self {
        Self {
            segments: BTreeMap::new(),
            first_seq: None,
            next_seq: None,
            reassembled_start_seq: None,
            retired_before: None,
            reassembled: BytesMut::new(),
            total_bytes: 0,
            packet_count: 0,
            last_activity: Instant::now(),
            is_closed: false,
            prepend_shift: 0,
            gap_bytes_skipped: 0,
            budget,
        }
    }

    fn reserve_bytes(&mut self, bytes: usize) -> Result<(), StreamError> {
        if bytes == 0 {
            return Ok(());
        }
        if self
            .total_bytes
            .checked_add(bytes)
            .is_none_or(|total| total > MAX_STREAM_SIZE)
        {
            warn!(
                current = self.total_bytes,
                requested = bytes,
                limit = MAX_STREAM_SIZE,
                "TCP half-stream size limit exceeded"
            );
            return Err(StreamError::MaxSizeExceeded);
        }
        if !self.budget.try_reserve(bytes) {
            warn!(
                used = self.budget.used(),
                requested = bytes,
                limit = self.budget.limit,
                "TCP reassembly global budget exceeded"
            );
            return Err(StreamError::GlobalBudgetExceeded);
        }
        self.total_bytes += bytes;
        Ok(())
    }

    /// Visit buffered segments before a sequence number, nearest first across wraparound.
    fn pending_before(&self, start: u32) -> impl Iterator<Item = (&u32, &TcpSegment)> {
        self.segments
            .range(..start)
            .rev()
            .chain(self.segments.range(start..).rev())
            .take_while(move |&(&seq, _)| seq_lt(seq, start))
    }

    /// Join a prefix only after its bytes reach the existing stream. A newly
    /// arrived bridge can unlock earlier segments that were waiting behind a gap.
    fn prepend_contiguous(
        &mut self,
        old_start: u32,
        seq: u32,
        prefix: &[u8],
        new_tail_len: usize,
    ) -> Result<(), StreamError> {
        let mut start = seq;
        for (&pending_seq, pending) in self.pending_before(old_start) {
            let end = pending_seq.wrapping_add(pending.data.len() as u32);
            if seq_lt(pending_seq, start) && seq_ge(end, start) {
                start = pending_seq;
            }
        }
        let prefix_len = old_start.wrapping_sub(start) as usize;
        let mut buffered_len = 0;
        let covered: Vec<_> = self
            .pending_before(old_start)
            .take_while(|&(&pending_seq, _)| seq_ge(pending_seq, start))
            .map(|(&pending_seq, pending)| {
                buffered_len += pending.data.len();
                pending_seq
            })
            .collect();
        // Queued bytes already hold a reservation. Charge only the net growth
        // for both edges, before changing the assembled stream or removing keys.
        let retained_len = prefix_len + new_tail_len;
        self.reserve_bytes(retained_len.saturating_sub(buffered_len))?;
        let mut merged = BytesMut::with_capacity(retained_len + self.reassembled.len());
        merged.resize(prefix_len - prefix.len(), 0);
        merged.extend_from_slice(prefix);
        for key in covered {
            let pending = self.segments.remove(&key).expect("queued prefix exists");
            let offset = key.wrapping_sub(start) as usize;
            let end = (offset + pending.data.len()).min(prefix_len);
            merged[offset..end].copy_from_slice(&pending.data[..end - offset]);
        }
        merged.extend_from_slice(&self.reassembled);
        self.reassembled = merged;
        self.reassembled_start_seq = Some(start);
        self.prepend_shift += prefix_len;
        let duplicate_bytes = buffered_len.saturating_sub(retained_len);
        if duplicate_bytes != 0 {
            self.total_bytes -= duplicate_bytes;
            self.budget.release(duplicate_bytes);
        }
        Ok(())
    }

    /// AdddataSegment
    pub fn add_segment(&mut self, mut segment: TcpSegment) -> Result<(), StreamError> {
        if self.packet_count >= MAX_PACKETS_PER_STREAM {
            warn!(
                "TCP Stream超出packet数limit: {} >= {}",
                self.packet_count, MAX_PACKETS_PER_STREAM
            );
            return Err(StreamError::MaxpacketsExceeded);
        }

        self.last_activity = segment.timestamp;
        // FIX #5: Don't increment packet_count yet - wait until after dedup checks
        // to avoid retransmits/ACKs exhausting MAX_PACKETS_PER_STREAM prematurely.

        // Process FIN/RST
        if segment.is_fin || segment.is_rst {
            debug!(
                "TCP StreamCloseSignal: FIN={} RST={} seq={}",
                segment.is_fin, segment.is_rst, segment.seq
            );
            self.is_closed = true;
        }

        // datapacket (if ACK) hops
        if segment.data.is_empty() {
            return Ok(());
        }

        if let Some(floor) = self.retired_before
            && seq_lt(segment.seq, floor)
        {
            let retired = floor.wrapping_sub(segment.seq) as usize;
            if retired >= segment.data.len() {
                return Ok(());
            }
            segment.seq = floor;
            segment.data = segment.data.slice(retired..);
        }

        // SegmentofEndSequenceNumber
        let seg_start = segment.seq;
        let seg_end = seg_start.wrapping_add(segment.data.len() as u32);

        // Publish a new earliest sequence only after retaining its bytes. A
        // rejected reservation must not create a fictitious pending prefix.
        let first_seq = self
            .first_seq
            .filter(|&first| !seq_lt(seg_start, first))
            .unwrap_or(seg_start);
        let next_seq = self.next_seq.unwrap_or(first_seq);

        // Use ofSequence number comparison (Process)
        // only When Segment first_seq first hops (of data, StreamStartfirst)
        if seq_le(seg_end, first_seq) {
            debug!(
                "hops完全旧ofpacket: seg=[{}, {}), first_seq={}",
                seg_start, seg_end, first_seq
            );
            return Ok(());
        }

        // A retransmit can span both ends of the bytes already assembled.
        // Keep previously observed overlapping bytes and retain each new edge.
        let earlier = self
            .reassembled_start_seq
            .filter(|&start| !self.reassembled.is_empty() && seq_lt(seg_start, start));
        // A disconnected prefix stays in the same pending map as out-of-order
        // tails. It must not shift the parser's offset across missing bytes.
        let disconnected = earlier.is_some_and(|start| seq_lt(seg_end, start));
        let prefix = earlier.filter(|_| !disconnected);
        let skip = if !disconnected && !self.reassembled.is_empty() && seq_lt(seg_start, next_seq) {
            (next_seq.wrapping_sub(seg_start) as usize).min(segment.data.len())
        } else {
            0
        };
        if skip == segment.data.len() && prefix.is_none() {
            return Ok(());
        }

        let effective_start = seg_start.wrapping_add(skip as u32);
        let effective_data = segment.data.slice(skip..);
        let existing_len = self
            .segments
            .get(&effective_start)
            .map_or(0, |existing| existing.data.len());
        let new_tail_len = effective_data.len().saturating_sub(existing_len);

        // Reserve both edges atomically so a budget failure cannot publish a
        // prefix while losing the suffix of the same observed segment.
        if let Some(old_start) = prefix {
            let prefix_len = old_start.wrapping_sub(seg_start) as usize;
            self.prepend_contiguous(
                old_start,
                seg_start,
                &segment.data[..prefix_len],
                new_tail_len,
            )?;
        } else {
            self.reserve_bytes(new_tail_len)?;
        }
        self.first_seq = Some(first_seq);
        if new_tail_len == 0 {
            return Ok(());
        }
        self.packet_count += 1;

        // UseValiddataCreateNewSegment
        let effective_segment = TcpSegment {
            seq: effective_start,
            data: effective_data,
            is_fin: segment.is_fin,
            is_rst: segment.is_rst,
            timestamp: segment.timestamp,
        };

        // path: Segment Connect Add reassembled,hops BTreeMap
        // Item: 1) Segment equalsPeriod of 1SequenceNumber 2) not WaitProcessof Segment
        // 3) already Start reassemble (reassembled)
        // packet BTreeMap path,due to whether ofSegment
        let seg_len = effective_segment.data.len();
        if effective_start == next_seq && self.segments.is_empty() && !self.reassembled.is_empty() {
            self.reassembled.extend_from_slice(&effective_segment.data);
            self.next_seq = Some(effective_start.wrapping_add(seg_len as u32));
            debug!(
                "TCP 快速RoadPath: seq={} len={} next_seq={:?}",
                effective_start, seg_len, self.next_seq
            );
            return Ok(());
        }

        // Slow path: out-of-order -> BTreeMap cache
        self.segments.insert(effective_start, effective_segment);

        // Eagerly try to reassemble after inserting - critical for SMTP where
        // server responses (354) must be reassembled promptly. Without this,
        // gaps in the BTreeMap stall reassembly until get_data(), which may
        // never be called for the server stream direction.
        self.try_reassemble(false);

        debug!(
            "TCP segment added (slow path): pending_segments={} first_seq={:?} next_seq={:?}",
            self.segments.len(),
            self.first_seq,
            self.next_seq
        );

        Ok(())
    }

    /// reassemblecontiguousofdataSegment
    ///
    /// 1. From expected_seq StartlookupcontiguousofSegment
    /// 2. Process ofpacket (BTreeMap)
    /// 3. Process TCP SequenceNumber
    fn try_reassemble(&mut self, allow_gap_skip: bool) {
        // if not Startreassemble,From first_seq Start
        // if already Start,From next_seq
        let start_seq = if self.reassembled.is_empty() {
            self.first_seq
        } else {
            self.next_seq
        };

        let Some(mut expected_seq) = start_seq else {
            return;
        };

        // Track start point for first reassembly
        if self.reassembled.is_empty() {
            self.next_seq = Some(expected_seq);
            self.reassembled_start_seq = Some(expected_seq);
        }

        let assembled_start = self.reassembled_start_seq.unwrap_or(expected_seq);
        let mut duplicate_bytes = 0;
        let mut iterations = 0;
        const MAX_ITERATIONS: usize = 10000;

        while !self.segments.is_empty() {
            iterations += 1;
            if iterations > MAX_ITERATIONS {
                warn!("TCP reassembleIteratecount多，MediumBreak/Judge");
                break;
            }

            if let Some(segment) = self.segments.remove(&expected_seq) {
                self.reassembled.extend_from_slice(&segment.data);
                expected_seq = expected_seq.wrapping_add(segment.data.len() as u32);
                continue;
            }

            // A shorter, fully covered retransmit may hide a longer one that
            // still extends the tail. Consume each covered predecessor once,
            // retaining segments before the assembled start for late prepends.
            let preceding = self
                .pending_before(expected_seq)
                .next()
                .map(|(&seq, _)| seq);
            if let Some(seq) = preceding.filter(|&seq| seq_ge(seq, assembled_start)) {
                let segment = self.segments.remove(&seq).expect("pending segment exists");
                let overlap = (expected_seq.wrapping_sub(seq) as usize).min(segment.data.len());
                duplicate_bytes += overlap;
                let tail = &segment.data[overlap..];
                self.reassembled.extend_from_slice(tail);
                expected_seq = expected_seq.wrapping_add(tail.len() as u32);
                continue;
            }

            // Only a final flush may skip missing bytes, and only after all
            // contiguous coverage has been consumed, including overlapping tails.
            if allow_gap_skip {
                let next = self
                    .segments
                    .range(expected_seq..)
                    .next()
                    .or_else(|| self.segments.first_key_value());
                if let Some((&seq, _)) = next {
                    let gap = seq.wrapping_sub(expected_seq) as usize;
                    if (1..=1500).contains(&gap) {
                        self.gap_bytes_skipped += gap;
                        expected_seq = seq;
                        continue;
                    }
                }
            }
            break;
        }

        if duplicate_bytes != 0 {
            self.total_bytes -= duplicate_bytes;
            self.budget.release(duplicate_bytes);
        }
        self.next_seq = Some(expected_seq);
    }

    /// Get reassembled length without triggering reassembly
    pub fn reassembled_len(&self) -> usize {
        self.reassembled.len()
    }

    /// Mid-message retirement needs a known start. A midstream capture may
    /// still receive older bytes to prepend until its first completed transaction.
    pub(crate) fn has_large_anchored_window(&self, initial_data_seq: Option<u32>) -> bool {
        (self.reassembled.len() >= MAX_STREAM_SIZE / 8
            || self.packet_count >= MAX_PACKETS_PER_STREAM / 2)
            && self.first_seq.is_some()
            && self.first_seq == self.retired_before.or(initial_data_seq)
            && self.gap_bytes_skipped == 0
    }

    /// Out-of-order data and its packet quota stay charged until the gap closes.
    /// Drop the TCP copy but keep charging any prefix still owned by the parser.
    pub(crate) fn retire_processed(&mut self, processed_offset: &mut usize, parser_bytes: usize) {
        if self.total_bytes == 0
            || parser_bytes > self.total_bytes
            || *processed_offset != self.reassembled.len()
            || self.prepend_shift != 0
            || !self.segments.is_empty()
        {
            return;
        }
        self.retired_before = self.next_seq;
        self.first_seq = self.next_seq;
        self.reassembled_start_seq = self.next_seq;
        self.reassembled = BytesMut::new();
        self.budget.release(self.total_bytes - parser_bytes);
        self.total_bytes = parser_bytes;
        self.packet_count = 0;
        *processed_offset = 0;
    }

    /// Number of pending (not yet reassembled) segments
    pub fn pending_segments(&self) -> usize {
        self.segments.len()
    }

    pub(super) fn has_capture_gap(&self) -> bool {
        self.gap_bytes_skipped != 0 || self.has_pending_prefix()
    }

    pub(super) fn has_pending_prefix(&self) -> bool {
        self.first_seq != self.reassembled_start_seq
    }

    pub fn pending_segments_diag(&self) -> TcpPendingSegmentsDiag {
        let waiting_for_seq = self.next_seq.or(self.first_seq);
        let pending_segments = self.segments.len();
        let pending_bytes = self
            .segments
            .values()
            .map(|segment| segment.data.len())
            .sum();

        let Some((&first_pending_seq, first_pending_segment)) = self.segments.first_key_value()
        else {
            return TcpPendingSegmentsDiag {
                waiting_for_seq,
                pending_segments,
                pending_bytes,
                ..Default::default()
            };
        };
        let (&last_pending_seq, last_pending_segment) = self
            .segments
            .last_key_value()
            .expect("first_key_value returned Some, so last_key_value must also exist");

        let first_gap_bytes = waiting_for_seq
            .filter(|waiting| seq_gt(first_pending_seq, *waiting))
            .map(|waiting| first_pending_seq.wrapping_sub(waiting) as usize)
            .unwrap_or(0);

        TcpPendingSegmentsDiag {
            waiting_for_seq,
            pending_segments,
            pending_bytes,
            first_pending_seq: Some(first_pending_seq),
            first_pending_len: first_pending_segment.data.len(),
            first_gap_bytes,
            last_pending_seq: Some(last_pending_seq),
            last_pending_end_seq: Some(
                last_pending_seq.wrapping_add(last_pending_segment.data.len() as u32),
            ),
            last_pending_len: last_pending_segment.data.len(),
        }
    }

    /// First sequence number
    pub fn first_seq(&self) -> Option<u32> {
        self.first_seq
    }

    /// Next expected sequence number
    pub fn next_seq(&self) -> Option<u32> {
        self.next_seq
    }

    /// Getalreadyreassembleofdata (reassemble)
    pub fn get_data(&mut self) -> &[u8] {
        self.try_reassemble(false);
        &self.reassembled
    }

    /// Get reassembled data together with total skipped gap bytes.
    pub fn get_data_and_gap_bytes(&mut self) -> (&[u8], usize) {
        self.try_reassemble(false);
        let gap_bytes = self.gap_bytes_skipped;
        (&self.reassembled, gap_bytes)
    }

    /// Get reassembled data while allowing a final lossy 1-MSS gap skip.
    pub fn get_data_lossy(&mut self) -> &[u8] {
        self.try_reassemble(true);
        &self.reassembled
    }

    /// Get reassembled data together with skipped gap bytes in lossy mode.
    pub fn get_data_and_gap_bytes_lossy(&mut self) -> (&[u8], usize) {
        self.try_reassemble(true);
        let gap_bytes = self.gap_bytes_skipped;
        (&self.reassembled, gap_bytes)
    }

    /// Get alreadyreassembleofdata ()
    pub fn take_data(&mut self) -> Bytes {
        self.reassembled.split().freeze()
    }

    /// whetheralreadyTimeout
    pub fn is_timeout(&self, timeout: Duration) -> bool {
        self.last_activity.elapsed() > timeout
    }

    /// whetheralreadycomplete
    pub fn is_complete(&self) -> bool {
        self.is_closed && self.segments.is_empty()
    }

    /// Release every buffered byte back to the shared budget (LRU eviction under
    /// global budget pressure). The stream restarts reassembly from the next
    /// segment, like a mid-stream capture; the freed bytes are accounted as
    /// skipped gap so any later restore is marked inspection-incomplete.
    ///
    /// Returns the number of budget bytes freed.
    pub(crate) fn evict_buffered_data(&mut self) -> usize {
        let freed = self.total_bytes;
        if freed == 0 {
            return 0;
        }
        self.segments.clear();
        self.reassembled.clear();
        self.budget.release(freed);
        self.total_bytes = 0;
        self.first_seq = None;
        self.next_seq = None;
        self.reassembled_start_seq = None;
        self.prepend_shift = 0;
        self.gap_bytes_skipped = self.gap_bytes_skipped.saturating_add(freed);
        freed
    }
}

impl Drop for TcpHalfStream {
    fn drop(&mut self) {
        self.budget.release(self.total_bytes);
    }
}

/// TCP Stream
pub struct TcpStream {
    /// client -> Servicehandler
    pub client_to_server: TcpHalfStream,
    /// Servicehandler -> client
    pub server_to_client: TcpHalfStream,
    /// Createtimestamp
    pub created_at: Instant,
    /// Stream ID
    pub id: StreamId,
}

impl TcpStream {
    pub fn new(id: StreamId) -> Self {
        Self::with_budget(
            id,
            Arc::new(ReassemblyBudget::new(GLOBAL_REASSEMBLY_BUDGET)),
        )
    }

    fn with_budget(id: StreamId, budget: Arc<ReassemblyBudget>) -> Self {
        Self {
            client_to_server: TcpHalfStream::with_budget(Arc::clone(&budget)),
            server_to_client: TcpHalfStream::with_budget(budget),
            created_at: Instant::now(),
            id,
        }
    }

    /// AdddataSegment
    pub fn add_segment(
        &mut self,
        segment: TcpSegment,
        is_client_to_server: bool,
    ) -> Result<(), StreamError> {
        if is_client_to_server {
            self.client_to_server.add_segment(segment)
        } else {
            self.server_to_client.add_segment(segment)
        }
    }

    /// whetheralreadyTimeout
    pub fn is_timeout(&self, timeout: Duration) -> bool {
        self.client_to_server.is_timeout(timeout) && self.server_to_client.is_timeout(timeout)
    }

    /// whetheralreadycomplete
    pub fn is_complete(&self) -> bool {
        self.client_to_server.is_complete() || self.server_to_client.is_complete()
    }

    /// GetclientSendofdata (reassemble)
    pub fn get_client_data(&mut self) -> &[u8] {
        self.client_to_server.get_data()
    }

    /// GetServicehandlerSendofdata (reassemble)
    pub fn get_server_data(&mut self) -> &[u8] {
        self.server_to_client.get_data()
    }

    /// Total bytes across both directions (for global memory budget tracking)
    pub fn total_bytes(&self) -> usize {
        self.client_to_server.total_bytes + self.server_to_client.total_bytes
    }
}

/// StreamreassembleError
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum StreamError {
    /// largeStreamsize
    MaxSizeExceeded,
    /// largepacketCount
    MaxpacketsExceeded,
    /// large StreamCount
    MaxStreamsExceeded,
    /// Shared reassembly memory budget exhausted.
    GlobalBudgetExceeded,
}

/// TCP Streamreassemblehandler
pub struct TcpStreamReassembler {
    /// Stream
    streams: FxDashMap<StreamId, TcpStream>,
    /// timeout duration
    timeout: Duration,
    /// SEC: Shared quota used by the half-streams themselves (CWE-770).
    budget: Arc<ReassemblyBudget>,
}

impl TcpStreamReassembler {
    pub fn new() -> Self {
        Self {
            streams: DashMap::with_hasher(BuildHasherDefault::default()),
            timeout: Duration::from_secs(STREAM_TIMEOUT_SECS),
            budget: Arc::new(ReassemblyBudget::new(GLOBAL_REASSEMBLY_BUDGET)),
        }
    }

    /// Process TCP dataSegment
    ///
    /// Parameter:
    /// - `stream_id`: Stream
    /// - `seq`: TCP SequenceNumber
    /// - `data`: data
    /// - `tcp_flags`: TCP (FIN=0x01, RST=0x04)
    /// - `is_client_to_server`: whether client Servicehandler
    pub fn process_segment(
        &self,
        stream_id: StreamId,
        seq: u32,
        data: Bytes,
        tcp_flags: u8,
        is_client_to_server: bool,
    ) -> Result<(), StreamError> {
        // Check StreamCount
        if self.streams.len() >= MAX_ACTIVE_STREAMS {
            // CleanupTimeoutStream
            self.cleanup_timeout_streams();
            if self.streams.len() >= MAX_ACTIVE_STREAMS {
                warn!("活跃StreamCount超限: {}", self.streams.len());
                return Err(StreamError::MaxStreamsExceeded);
            }
        }

        // Make a best effort to free expired streams before the atomic reservation in
        // `TcpHalfStream::add_segment`. The half-stream remains the enforcement point.
        if u64::try_from(data.len()).is_ok_and(|len| len > self.budget.remaining()) {
            self.cleanup_timeout_streams();
        }

        let segment = TcpSegment {
            seq,
            data,
            is_fin: (tcp_flags & 0x01) != 0,
            is_rst: (tcp_flags & 0x04) != 0,
            timestamp: Instant::now(),
        };

        // Get CreateStream
        let mut entry = self.streams.entry(stream_id).or_insert_with(|| {
            debug!("New建Stream: {:?}", stream_id);
            TcpStream::with_budget(stream_id, Arc::clone(&self.budget))
        });

        entry.add_segment(segment, is_client_to_server)
    }

    /// GetStreamofreassembledata (reassemble)
    pub fn get_stream_data(&self, stream_id: &StreamId) -> Option<(Bytes, Bytes)> {
        self.streams.get_mut(stream_id).map(|mut stream| {
            (
                Bytes::copy_from_slice(stream.get_client_data()),
                Bytes::copy_from_slice(stream.get_server_data()),
            )
        })
    }

    /// Remove and return stream. Its half-streams release quota when the value is dropped.
    pub fn remove_stream(&self, stream_id: &StreamId) -> Option<TcpStream> {
        self.streams.remove(stream_id).map(|(_, stream)| stream)
    }

    /// CleanupTimeoutStream
    pub fn cleanup_timeout_streams(&self) -> usize {
        let mut removed = 0;
        let mut freed_bytes = 0u64;
        self.streams.retain(|_, stream| {
            if stream.is_timeout(self.timeout) {
                freed_bytes += stream.total_bytes() as u64;
                removed += 1;
                false
            } else {
                true
            }
        });
        if removed > 0 {
            debug!(
                "Cleaned up {} timeout streams, freed {} bytes",
                removed, freed_bytes
            );
        }
        removed
    }

    /// Get StreamCount
    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    /// GetalreadycompleteofStream ID List
    pub fn get_completed_streams(&self) -> Vec<StreamId> {
        self.streams
            .iter()
            .filter(|entry| entry.is_complete())
            .map(|entry| *entry.key())
            .collect()
    }
}

impl Default for TcpStreamReassembler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;

    // Sequence number comparisonfunctionTest

    #[test]
    fn test_seq_comparison_normal() {
        // Normal
        assert!(seq_lt(100, 200));
        assert!(!seq_lt(200, 100));
        assert!(!seq_lt(100, 100));

        assert!(seq_le(100, 200));
        assert!(seq_le(100, 100));
        assert!(!seq_le(200, 100));
    }

    #[test]
    fn test_seq_comparison_wraparound() {
        // SequenceNumber Test
        // When a Connect max, b Connect 0, a <b
        let near_max = 0xFFFFFF00u32;
        let near_zero = 0x00000100u32;

        // near_max <near_zero (due to)
        assert!(seq_lt(near_max, near_zero));
        assert!(!seq_lt(near_zero, near_max));

        assert!(seq_lt(0xFFFFFFFF, 0x00000000));
        assert!(seq_lt(0xFFFFFFFF, 0x00000001));
        assert!(seq_lt(0xFFFFFFFE, 0x00000000));
    }

    #[test]
    fn test_seq_comparison_half_space() {
        // TCP SequenceNumber of1 2^31 = 0x80000000
        // value [-2^31, 2^31) Range Valid

        // value <2^31,Normal
        assert!(seq_lt(0, 0x7FFFFFFF));
        assert!(!seq_lt(0x7FFFFFFF, 0));

        // value 2^31,
        // 0 - 0x80000000 = 0x80000000, i32 i32::MIN (-2147483648)
        // i32::MIN <0 true, seq_lt(0, 0x80000000) Return true
        // Linux of TCP Sequence number comparisonline 1
        assert!(seq_lt(0, 0x80000000));
        // 0x80000000 - 0 = 0x80000000, i32 i32::MIN
        // i32::MIN <0 true, seq_lt(0x80000000, 0) Return true
        // of,But TCP Medium
        assert!(seq_lt(0x80000000, 0));
    }

    // reassembleTest

    #[test]
    fn smtp_retirement_releases_capacity_and_only_resets_resolved_packet_quota() {
        let budget = Arc::new(ReassemblyBudget::new(16));
        let mut stream = TcpHalfStream::with_budget(Arc::clone(&budget));
        let segment = |seq, bytes: &'static [u8]| TcpSegment {
            seq,
            data: Bytes::from_static(bytes),
            is_fin: false,
            is_rst: false,
            timestamp: Instant::now(),
        };
        stream.add_segment(segment(100, b"abcd")).unwrap();
        stream.add_segment(segment(108, b"ijkl")).unwrap();
        let mut offset = 4;
        stream.retire_processed(&mut offset, 0);
        assert_eq!((offset, budget.used(), stream.packet_count), (4, 8, 2));
        assert!(stream.reassembled.capacity() >= 4);
        stream.packet_count = MAX_PACKETS_PER_STREAM;
        stream.retire_processed(&mut offset, 0);
        assert!(matches!(
            stream.add_segment(segment(104, b"efgh")),
            Err(StreamError::MaxpacketsExceeded)
        ));

        // With a packet slot available the same bridge closes the hole. Even
        // then nothing retires until the parser has consumed the whole range.
        stream.packet_count -= 1;
        stream.add_segment(segment(104, b"efgh")).unwrap();
        assert_eq!(stream.get_data(), b"abcdefghijkl");
        stream.retire_processed(&mut offset, 0);
        assert_eq!(budget.used(), 12);
        offset = 12;
        stream.retire_processed(&mut offset, 0);
        assert_eq!(
            (
                offset,
                budget.used(),
                stream.packet_count,
                stream.reassembled.capacity()
            ),
            (0, 0, 0, 0)
        );
        stream.add_segment(segment(112, b"next")).unwrap();
        assert_eq!(stream.get_data(), b"next");
        assert_eq!(budget.used(), 4);
    }

    #[test]
    fn active_smtp_window_preserves_payload_quota_and_requires_a_sequence_anchor() {
        let budget = Arc::new(ReassemblyBudget::new(16));
        let mut stream = TcpHalfStream::with_budget(Arc::clone(&budget));
        stream
            .add_segment(TcpSegment {
                seq: 100,
                data: Bytes::from_static(b"0123456789ABCDEF"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();
        stream.packet_count = MAX_PACKETS_PER_STREAM / 2;
        assert!(!stream.has_large_anchored_window(None));
        assert!(!stream.has_large_anchored_window(Some(99)));
        assert!(stream.has_large_anchored_window(Some(100)));
        let mut consumed = 16;
        stream.retire_processed(&mut consumed, 12);
        assert_eq!(
            (consumed, budget.used(), stream.reassembled.capacity()),
            (0, 12, 0)
        );
        assert!(!budget.try_reserve(5));
        assert_eq!(stream.evict_buffered_data(), 12);
        assert_eq!(budget.used(), 0);
        assert!(stream.has_capture_gap());
    }

    #[test]
    fn test_stream_reassembly_in_order() {
        let mut stream = TcpHalfStream::new();

        // According to Add
        stream
            .add_segment(TcpSegment {
                seq: 1000,
                data: Bytes::from_static(b"EHLO "),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        stream
            .add_segment(TcpSegment {
                seq: 1005,
                data: Bytes::from_static(b"example.com\r\n"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        assert_eq!(stream.get_data(), b"EHLO example.com\r\n");
    }

    #[test]
    fn test_stream_reassembly_out_of_order() {
        let mut stream = TcpHalfStream::new();

        // Add (After2packet)
        stream
            .add_segment(TcpSegment {
                seq: 1006,
                data: Bytes::from_static(b"world"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        // After1packet
        stream
            .add_segment(TcpSegment {
                seq: 1000,
                data: Bytes::from_static(b"hello "),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        assert_eq!(stream.get_data(), b"hello world");
    }

    #[test]
    fn test_stream_reassembly_duplicate() {
        let mut stream = TcpHalfStream::new();

        // Add packet
        stream
            .add_segment(TcpSegment {
                seq: 1000,
                data: Bytes::from_static(b"hello"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        // Add packet (hops)
        stream
            .add_segment(TcpSegment {
                seq: 1000,
                data: Bytes::from_static(b"hello"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        // Add packet
        stream
            .add_segment(TcpSegment {
                seq: 1005,
                data: Bytes::from_static(b" world"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        assert_eq!(stream.get_data(), b"hello world");
    }

    #[test]
    fn test_stream_reassembly_overlap() {
        let mut stream = TcpHalfStream::new();

        // AddAfter1packet
        stream
            .add_segment(TcpSegment {
                seq: 1000,
                data: Bytes::from_static(b"hello"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        // Add ofpacket ()
        stream
            .add_segment(TcpSegment {
                seq: 1003, // "lo"
                data: Bytes::from_static(b"lo world"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        assert_eq!(stream.get_data(), b"hello world");
    }

    #[test]
    fn spanning_retransmit_keeps_both_edges_and_deduplicates_replays() {
        for start in [1000_u32, u32::MAX - 5] {
            let budget = Arc::new(ReassemblyBudget::new(11));
            let mut stream = TcpHalfStream::with_budget(Arc::clone(&budget));
            let segment = |offset: u32, data: &'static [u8]| TcpSegment {
                seq: start.wrapping_add(offset),
                data: Bytes::from_static(data),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            };
            stream.add_segment(segment(3, b"lo wo")).unwrap();
            stream.add_segment(segment(0, b"hello world")).unwrap();
            assert_eq!(stream.get_data(), b"hello world");
            stream.add_segment(segment(0, b"hello world")).unwrap();

            assert_eq!(stream.get_data(), b"hello world");
            assert_eq!(stream.prepend_shift, 3);
            assert_eq!(stream.next_seq(), Some(start.wrapping_add(11)));
            assert_eq!(stream.total_bytes, 11);
            assert_eq!(budget.used(), 11);
            drop(stream);
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn disconnected_prefix_waits_for_middle_segment() {
        for start in [1000_u32, u32::MAX - 4] {
            let budget = Arc::new(ReassemblyBudget::new(9));
            let mut stream = TcpHalfStream::with_budget(Arc::clone(&budget));
            let segment = |offset: u32, data: &'static [u8]| TcpSegment {
                seq: start.wrapping_add(offset),
                data: Bytes::from_static(data),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            };
            stream.add_segment(segment(6, b"ghi")).unwrap();
            stream.add_segment(segment(0, b"abc")).unwrap();
            stream.add_segment(segment(0, b"abc")).unwrap();
            assert_eq!(stream.get_data(), b"ghi");
            assert_eq!(stream.pending_segments(), 1);
            assert_eq!(stream.prepend_shift, 0);
            assert_eq!(budget.used(), 6);

            stream.add_segment(segment(3, b"def")).unwrap();
            assert_eq!(stream.get_data(), b"abcdefghi");
            assert_eq!(stream.pending_segments(), 0);
            assert_eq!(stream.prepend_shift, 6);
            assert_eq!(stream.gap_bytes_skipped, 0);
            assert_eq!(budget.used(), 9);
        }
    }

    #[test]
    fn all_five_fragment_orders_preserve_contiguous_bytes() {
        fn check_orders(order: &mut [usize; 5], depth: usize) {
            if depth < order.len() {
                for i in depth..order.len() {
                    order.swap(i, depth);
                    check_orders(order, depth + 1);
                    order.swap(i, depth);
                }
                return;
            }

            const WIRE: &[u8] = b"abcdefghijklmnopqrst";
            for start in [1000_u32, u32::MAX - 6] {
                let budget = Arc::new(ReassemblyBudget::new(WIRE.len() as u64));
                let mut stream = TcpHalfStream::with_budget(Arc::clone(&budget));
                let mut seen = [false; 5];
                for (step, &index) in order.iter().enumerate() {
                    let offset = 4 * index;
                    let segment = TcpSegment {
                        seq: start.wrapping_add(offset as u32),
                        data: Bytes::from_static(&WIRE[offset..offset + 4]),
                        is_fin: false,
                        is_rst: false,
                        timestamp: Instant::now(),
                    };
                    stream.add_segment(segment.clone()).unwrap();
                    stream.add_segment(segment).unwrap();
                    seen[index] = true;
                    let anchor = order[0];
                    let left = seen[..anchor]
                        .iter()
                        .rposition(|&b| !b)
                        .map_or(0, |i| i + 1);
                    let right = seen[anchor..]
                        .iter()
                        .position(|&b| !b)
                        .map_or(5, |i| anchor + i);
                    assert_eq!(stream.get_data(), &WIRE[4 * left..4 * right], "{order:?}");
                    assert_eq!(budget.used(), (step + 1) as u64 * 4);
                }
                assert_eq!(stream.pending_segments(), 0);
                assert!(!stream.has_capture_gap());
            }
        }
        check_orders(&mut [0, 1, 2, 3, 4], 0);
    }

    #[test]
    fn nested_pending_retransmits_do_not_hide_a_longer_tail() {
        let wire = Bytes::from_static(b"From: alice@example.org\r\nTo: team@example.org\r\nSubject: Meeting\r\n\r\nNotes for our next meeting.\r\n.\r\n");
        for start in [1000_u32, u32::MAX - 30] {
            let budget = Arc::new(ReassemblyBudget::new(256));
            let mut stream = TcpHalfStream::with_budget(Arc::clone(&budget));
            for range in [0..10, 20..wire.len(), 24..48, 10..50] {
                let segment = TcpSegment {
                    seq: start.wrapping_add(range.start as u32),
                    data: wire.slice(range),
                    is_fin: false,
                    is_rst: false,
                    timestamp: Instant::now(),
                };
                stream.add_segment(segment.clone()).unwrap();
                stream.add_segment(segment).unwrap();
            }
            assert_eq!(stream.get_data(), &wire[..]);
            assert_eq!(stream.pending_segments(), 0);
            assert_eq!(stream.gap_bytes_skipped, 0);
            assert_eq!(budget.used(), wire.len() as u64);
        }
    }

    #[test]
    fn final_flush_prefers_covered_tails_before_skipping_a_gap() {
        let wire = Bytes::from_static(b"From: alice@example.org\r\nTo: team@example.org\r\nSubject: Meeting\r\n\r\nNotes for our next meeting.\r\n.\r\n");
        for start in [1000_u32, u32::MAX - 30] {
            let mut stream = TcpHalfStream::new();
            for range in [0..10, 20..52, 40..88, 42..46, 88..wire.len()] {
                stream
                    .add_segment(TcpSegment {
                        seq: start.wrapping_add(range.start as u32),
                        data: wire.slice(range),
                        is_fin: false,
                        is_rst: false,
                        timestamp: Instant::now(),
                    })
                    .unwrap();
            }
            assert_eq!(stream.get_data(), &wire[..10]);
            let captured = [&wire[..10], &wire[20..]].concat();
            assert_eq!(stream.get_data_lossy(), captured);
            assert_eq!(stream.gap_bytes_skipped, 10);
            assert_eq!(stream.pending_segments(), 0);
            assert_eq!(stream.total_bytes, captured.len());
        }
    }

    #[test]
    fn test_stream_reassembly_with_gap() {
        let mut stream = TcpHalfStream::new();

        // AddAfter1packet
        stream
            .add_segment(TcpSegment {
                seq: 1000,
                data: Bytes::from_static(b"hello"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        // AddAfter3packet (hopsAfter2packet)
        stream
            .add_segment(TcpSegment {
                seq: 1011,
                data: Bytes::from_static(b"world"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        // Strict reassembly must stop at the gap so a late segment can still repair it.
        assert_eq!(stream.get_data(), b"hello");
        assert_eq!(stream.gap_bytes_skipped, 0);

        // Addmissingofpacket
        stream
            .add_segment(TcpSegment {
                seq: 1005,
                data: Bytes::from_static(b" nice "),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        // Once the missing bytes arrive, the stream becomes fully contiguous again.
        assert_eq!(stream.get_data(), b"hello nice world");
    }

    #[test]
    fn test_stream_reassembly_lossy_gap_skip() {
        let mut stream = TcpHalfStream::new();

        stream
            .add_segment(TcpSegment {
                seq: 2000,
                data: Bytes::from_static(b"hello"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();
        stream
            .add_segment(TcpSegment {
                seq: 2011,
                data: Bytes::from_static(b"world"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        // Explicit lossy mode preserves the old "skip <= 1 MSS" escape hatch for
        // final flushes where no more packets are expected.
        assert_eq!(stream.get_data_lossy(), b"helloworld");
        assert_eq!(stream.gap_bytes_skipped, 6);
    }

    #[test]
    fn test_pending_segments_diag_reports_head_gap() {
        let mut stream = TcpHalfStream::new();

        stream
            .add_segment(TcpSegment {
                seq: 1000,
                data: Bytes::from_static(b"hello"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();
        stream
            .add_segment(TcpSegment {
                seq: 1011,
                data: Bytes::from_static(b"world"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        let diag = stream.pending_segments_diag();
        assert_eq!(diag.waiting_for_seq, Some(1005));
        assert_eq!(diag.pending_segments, 1);
        assert_eq!(diag.pending_bytes, 5);
        assert_eq!(diag.first_pending_seq, Some(1011));
        assert_eq!(diag.first_gap_bytes, 6);
        assert_eq!(diag.last_pending_seq, Some(1011));
        assert_eq!(diag.last_pending_end_seq, Some(1016));
    }

    #[test]
    fn test_stream_reassembly_wraparound() {
        let mut stream = TcpHalfStream::new();

        // SequenceNumberConnect largevalue
        let start_seq = 0xFFFFFFF0u32;

        stream
            .add_segment(TcpSegment {
                seq: start_seq,
                data: Bytes::from_static(b"before"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        // SequenceNumber ofpacket
        // start_seq + 6 = 0xFFFFFFF6, + 6 more = 0xFFFFFFFC, + 4 = 0x00000000
        let after_wrap_seq = start_seq.wrapping_add(6); // 0xFFFFFFF6

        stream
            .add_segment(TcpSegment {
                seq: after_wrap_seq,
                data: Bytes::from_static(b" after"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();

        assert_eq!(stream.get_data(), b"before after");
    }

    // Use TcpStreamReassembler ofTest

    #[test]
    fn test_reassembler_basic() {
        let reassembler = TcpStreamReassembler::new();
        let stream_id = StreamId::new(0, 0, 12345, 25);

        reassembler
            .process_segment(stream_id, 1000, Bytes::from_static(b"EHLO "), 0, true)
            .unwrap();
        reassembler
            .process_segment(
                stream_id,
                1005,
                Bytes::from_static(b"example.com\r\n"),
                0,
                true,
            )
            .unwrap();

        let (client_data, _) = reassembler.get_stream_data(&stream_id).unwrap();
        assert_eq!(&client_data[..], b"EHLO example.com\r\n");
    }

    #[test]
    fn test_reassembler_bidirectional() {
        let reassembler = TcpStreamReassembler::new();
        let stream_id = StreamId::new(0, 0, 12345, 25);

        // clientSend
        reassembler
            .process_segment(stream_id, 1000, Bytes::from_static(b"CLIENT"), 0, true)
            .unwrap();

        // ServicehandlerResponse
        reassembler
            .process_segment(stream_id, 2000, Bytes::from_static(b"SERVER"), 0, false)
            .unwrap();

        let (client_data, server_data) = reassembler.get_stream_data(&stream_id).unwrap();
        assert_eq!(&client_data[..], b"CLIENT");
        assert_eq!(&server_data[..], b"SERVER");
    }

    #[test]
    fn shared_budget_rejects_excess_and_is_released_on_drop() {
        let budget = Arc::new(ReassemblyBudget::new(5));
        let mut first = TcpHalfStream::with_budget(Arc::clone(&budget));
        let mut second = TcpHalfStream::with_budget(Arc::clone(&budget));

        first
            .add_segment(TcpSegment {
                seq: 1000,
                data: Bytes::from_static(b"hello"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();
        assert_eq!(budget.used(), 5);

        // Retransmission does not consume quota a second time.
        first
            .add_segment(TcpSegment {
                seq: 1000,
                data: Bytes::from_static(b"hello"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();
        assert_eq!(budget.used(), 5);

        let error = second
            .add_segment(TcpSegment {
                seq: 2000,
                data: Bytes::from_static(b"x"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .expect_err("shared budget must reject excess data");
        assert_eq!(error, StreamError::GlobalBudgetExceeded);

        drop(first);
        assert_eq!(budget.used(), 0);
        second
            .add_segment(TcpSegment {
                seq: 2000,
                data: Bytes::from_static(b"x"),
                is_fin: false,
                is_rst: false,
                timestamp: Instant::now(),
            })
            .unwrap();
        assert_eq!(budget.used(), 1);
    }

    #[test]
    fn shared_budget_is_atomic_under_concurrent_half_streams() {
        const WORKERS: usize = 64;
        const SEGMENT_BYTES: usize = 128;
        const SUCCESSFUL_RESERVATIONS: usize = WORKERS / 2;

        let budget = Arc::new(ReassemblyBudget::new(
            (SUCCESSFUL_RESERVATIONS * SEGMENT_BYTES) as u64,
        ));
        let phases = Arc::new(Barrier::new(WORKERS + 1));
        let successes = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(WORKERS);

        for worker in 0..WORKERS {
            let budget = Arc::clone(&budget);
            let phases = Arc::clone(&phases);
            let successes = Arc::clone(&successes);
            handles.push(std::thread::spawn(move || {
                let mut stream = TcpHalfStream::with_budget(budget);
                phases.wait();
                if stream
                    .add_segment(TcpSegment {
                        seq: 1000 + worker as u32 * SEGMENT_BYTES as u32,
                        data: Bytes::from(vec![worker as u8; SEGMENT_BYTES]),
                        is_fin: false,
                        is_rst: false,
                        timestamp: Instant::now(),
                    })
                    .is_ok()
                {
                    successes.fetch_add(1, Ordering::SeqCst);
                }
                phases.wait();
                phases.wait();
            }));
        }

        phases.wait();
        phases.wait();
        assert_eq!(successes.load(Ordering::SeqCst), SUCCESSFUL_RESERVATIONS);
        assert_eq!(
            budget.used(),
            (SUCCESSFUL_RESERVATIONS * SEGMENT_BYTES) as u64
        );
        phases.wait();

        for handle in handles {
            handle.join().expect("budget worker must not panic");
        }
        assert_eq!(budget.used(), 0, "all stream drops must return their quota");
    }

    #[test]
    fn perf_duplicate_segment_flood_does_not_grow_counters() {
        let budget = Arc::new(ReassemblyBudget::new(1024));
        let mut stream = TcpHalfStream::with_budget(Arc::clone(&budget));
        let segment = TcpSegment {
            seq: 1000,
            data: Bytes::from_static(b"retransmit"),
            is_fin: false,
            is_rst: false,
            timestamp: Instant::now(),
        };
        let started = Instant::now();

        for _ in 0..100_000 {
            stream.add_segment(segment.clone()).unwrap();
        }

        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(stream.packet_count, 1);
        assert_eq!(stream.total_bytes, segment.data.len());
        assert_eq!(budget.used(), segment.data.len() as u64);
    }
}
