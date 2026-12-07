//! Cleartext retrieval commands indicate uninspected POP3/IMAP mail content.

use super::*;
use crate::stream::StreamError;

const MAX_COMMAND_LINE: usize = 4096;

#[derive(Default)]
pub(super) struct RetrievalCommands {
    next_seq: Option<u32>,
    partial: Vec<u8>,
    overlong: bool,
    prefix_retrieval: bool,
    literal_left: usize,
    continuation: bool,
    stopped: bool,
}

impl RetrievalCommands {
    fn observe(
        &mut self,
        packet: &RawpacketInfo,
        pending: &mut TcpHalfStream,
        budget: &Arc<ReassemblyBudget>,
    ) -> Result<bool, StreamError> {
        if self.stopped {
            return Ok(false);
        }
        let seq = packet.payload_seq();
        let expected = *self.next_seq.get_or_insert(seq);
        let overlap = expected.wrapping_sub(seq) as i32;
        let skip = overlap.max(0) as usize;
        if skip >= packet.payload.len() {
            return Ok(false);
        }
        let start = seq.wrapping_add(skip as u32);
        let bytes = &packet.payload[skip..];
        if start == expected && pending.total_bytes == 0 {
            self.next_seq = Some(expected.wrapping_add(bytes.len() as u32));
            return Ok(self.observe_lines(packet.protocol, bytes));
        }

        // Only out-of-order commands need TCP storage. In-order uploads and
        // login commands pass through without retaining a connection transcript.
        let segment = TcpSegment {
            seq: start,
            data: packet.payload.slice(skip..),
            is_fin: false,
            is_rst: false,
            timestamp: Instant::now(),
        };
        if let Err(error) = pending.add_segment(segment) {
            *pending = TcpHalfStream::with_budget(Arc::clone(budget));
            self.stopped = true;
            self.partial = Vec::new();
            return Err(error);
        }
        let Some(first) = pending.first_seq() else {
            return Ok(false);
        };
        let offset = expected.wrapping_sub(first) as usize;
        if pending.has_pending_prefix() || offset >= pending.reassembled_len() {
            return Ok(false);
        }
        let available = &pending.get_data()[offset..];
        self.next_seq = Some(expected.wrapping_add(available.len() as u32));
        let found = self.observe_lines(packet.protocol, available);
        if found || pending.pending_segments() == 0 {
            *pending = TcpHalfStream::with_budget(Arc::clone(budget));
        }
        Ok(found)
    }

    fn observe_lines(&mut self, protocol: Protocol, mut input: &[u8]) -> bool {
        while !input.is_empty() {
            if self.literal_left != 0 {
                let skip = self.literal_left.min(input.len());
                self.literal_left -= skip;
                input = &input[skip..];
                continue;
            }

            let newline = memchr::memchr(b'\n', input);
            let consumed = newline.map_or(input.len(), |i| i + 1);
            let mut fragment = &input[..newline.unwrap_or(input.len())];
            // For an overlong line only its ending can matter: an IMAP
            // literal's byte count appears immediately before the CRLF.
            if !self.overlong && self.partial.len() + fragment.len() > MAX_COMMAND_LINE {
                let remaining = MAX_COMMAND_LINE - self.partial.len();
                self.partial.extend_from_slice(&fragment[..remaining]);
                fragment = &fragment[remaining..];
                // Preserve complete FETCH items in the inspected prefix. A cut
                // in RFC822.SIZE must not turn metadata into bare RFC822.
                if protocol == Protocol::Imap
                    && !self.continuation
                    && let Some(end) = self
                        .partial
                        .iter()
                        .rposition(|b| b.is_ascii_whitespace() || *b == b')')
                {
                    self.prefix_retrieval = is_retrieval(protocol, &self.partial[..=end]);
                }
                self.overlong = true;
            }
            if self.overlong {
                let keep = 32usize.saturating_sub(fragment.len());
                if self.partial.len() > keep {
                    self.partial.drain(..self.partial.len() - keep);
                }
            }
            let start = if self.overlong {
                fragment.len().saturating_sub(32)
            } else {
                0
            };
            self.partial.extend_from_slice(&fragment[start..]);
            input = &input[consumed..];
            if newline.is_none() {
                continue;
            }
            let line = self.partial.strip_suffix(b"\r").unwrap_or(&self.partial);
            let found = self.prefix_retrieval
                || (!self.overlong && !self.continuation && is_retrieval(protocol, line));
            let literal = if protocol == Protocol::Imap {
                literal_size(line)
            } else {
                None
            };
            self.literal_left = literal.unwrap_or(0);
            self.continuation = literal.is_some();
            self.partial.clear();
            self.overlong = false;
            self.prefix_retrieval = false;
            if found {
                return true;
            }
        }
        false
    }
}

fn literal_size(line: &[u8]) -> Option<usize> {
    let field = line.strip_suffix(b"}")?;
    let start = memchr::memrchr(b'{', field)? + 1;
    let count = field[start..].strip_suffix(b"+").unwrap_or(&field[start..]);
    if count.is_empty() || !count.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(count.iter().fold(0usize, |n, digit| {
        n.saturating_mul(10).saturating_add((digit - b'0') as usize)
    }))
}

fn is_retrieval(protocol: Protocol, line: &[u8]) -> bool {
    let mut words = line
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty());
    let Some(first) = words.next() else {
        return false;
    };
    if protocol == Protocol::Pop3 {
        return first.eq_ignore_ascii_case(b"RETR")
            && words
                .next()
                .is_some_and(|n| n.iter().all(u8::is_ascii_digit))
            && words.next().is_none();
    }
    let mut command = words.next();
    if command.is_some_and(|s| s.eq_ignore_ascii_case(b"UID")) {
        command = words.next();
    }
    if !command.is_some_and(|s| s.eq_ignore_ascii_case(b"FETCH"))
        || !words.next().is_some_and(|set| {
            set.iter()
                .all(|c| c.is_ascii_digit() || matches!(c, b':' | b',' | b'*' | b'$'))
        })
    {
        return false;
    }
    // IMAP data items are atoms. Avoid treating a field name inside
    // BODY[HEADER.FIELDS (...)] as a second requested item.
    let mut in_section = false;
    for mut item in words {
        if in_section {
            in_section = !item.contains(&b']');
            continue;
        }
        while let Some(rest) = item.strip_prefix(b"(") {
            item = rest;
        }
        while let Some(rest) = item.strip_suffix(b")") {
            item = rest;
        }
        if item.eq_ignore_ascii_case(b"RFC822") || item.eq_ignore_ascii_case(b"RFC822.TEXT") {
            return true;
        }
        let Some(open) = memchr::memchr(b'[', item) else {
            continue;
        };
        let name = &item[..open];
        let section = &item[open + 1..];
        if !name.eq_ignore_ascii_case(b"BODY") && !name.eq_ignore_ascii_case(b"BODY.PEEK") {
            continue;
        }
        if let Some(end) = memchr::memchr(b']', section) {
            let section = &section[..end];
            if section.is_empty() || section.eq_ignore_ascii_case(b"TEXT") {
                return true;
            }
            // Numbered sections select MIME part data. HEADER and MIME
            // suffixes select metadata, while a TEXT suffix selects content.
            let numeric = memchr::memrchr(b'.', section)
                .filter(|&dot| section[dot + 1..].eq_ignore_ascii_case(b"TEXT"))
                .map_or(section, |dot| &section[..dot]);
            if numeric
                .split(|&b| b == b'.')
                .all(|part| !part.is_empty() && part.iter().all(u8::is_ascii_digit))
            {
                return true;
            }
        } else {
            in_section = true;
        }
    }
    false
}

impl ShardedSessionManager {
    pub(super) fn observe_mail_retrieval(
        &self,
        session_data: &mut Sessiondata,
        packet: &RawpacketInfo,
    ) {
        if session_data.mail_retrieval_seen
            || packet.direction != Direction::Outbound
            || session_data.session.content.is_encrypted
            || (packet.payload.is_empty() && packet.tcp_flags & 0x02 == 0)
        {
            return;
        }
        let commands = session_data
            .retrieval_commands
            .get_or_insert_with(Default::default);
        match commands.observe(
            packet,
            &mut session_data.client_stream,
            &self.reassembly_budget,
        ) {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                if matches!(error, StreamError::GlobalBudgetExceeded) {
                    self.note_budget_pressure();
                }
                Self::merge_inspection_reason(
                    &mut session_data.session.error_reason,
                    "mail_retrieval_command_stream_incomplete",
                );
                self.mark_session_dirty(&mut session_data.dirty, &session_data.key);
                return;
            }
        }
        session_data.mail_retrieval_seen = true;
        session_data.retrieval_commands = None;
        let tag = match packet.protocol {
            Protocol::Pop3 => {
                self.stats
                    .security
                    .pop3_content_gap_total
                    .fetch_add(1, Ordering::Relaxed);
                "pop3_retr_content_not_analyzed"
            }
            _ => {
                self.stats
                    .security
                    .imap_content_gap_total
                    .fetch_add(1, Ordering::Relaxed);
                "imap_fetch_body_content_not_analyzed"
            }
        };
        Self::merge_inspection_reason(&mut session_data.session.error_reason, tag);
        self.mark_session_dirty(&mut session_data.dirty, &session_data.key);
        warn!(session_id = %session_data.session.id, protocol = %packet.protocol,
            "cleartext mail retrieval observed without message-content inspection");
    }
}
