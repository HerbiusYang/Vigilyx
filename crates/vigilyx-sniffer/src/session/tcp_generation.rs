//! Replace a retained terminal TCP connection on a new opener for its four-tuple.

use super::*;

impl ShardedSessionManager {
    pub(super) fn is_initial_client_syn(packet: &RawpacketInfo) -> bool {
        packet.direction == Direction::Outbound && packet.tcp_flags & 0x17 == 0x02
    }

    pub(super) fn closes_half(packet: &RawpacketInfo, direction: Direction) -> bool {
        packet.tcp_flags & 0x04 != 0
            || (packet.direction == direction && packet.tcp_flags & 0x01 != 0)
    }

    pub(super) fn try_reserve_session_slot(&self) -> bool {
        self.session_slots
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < MAX_SESSIONS).then_some(current + 1)
            })
            .is_ok()
    }

    pub(super) fn reopen_retained_tuple(
        &self,
        key: &SessionKey,
        packet: &RawpacketInfo,
        command: Option<&str>,
        now: Instant,
        worker_id: Option<usize>,
    ) -> Option<ProcessResult> {
        let Entry::Occupied(mut entry) = self.sessions.entry(key.clone()) else {
            return None;
        };
        let old = entry.get();
        if old.retired_client_syns.contains(&packet.tcp_seq) {
            // A delayed opener with payload (TCP Fast Open) must not feed
            // bytes belonging to the retired connection into the current one.
            return Some(ProcessResult::Existing);
        }
        let old_isn = old.client_syn_seq?;
        if old_isn == packet.tcp_seq
            || (old.session.status == SessionStatus::Active
                && !(old.client_tcp_closed && old.server_tcp_closed))
        {
            return None;
        }
        // The retained tuple owns one per-IP active count until map removal.
        // A timed-out entry also still owns its global slot; a completed
        // entry can have released it. Transfer the held counts in place.
        let admitted = {
            let rate = self
                .ip_rate_limits
                .entry(old.client_compact_ip)
                .or_insert_with(IpRateLimitEntry::new);
            rate.check_and_maybe_reset();
            if rate.new_session_count.load(Ordering::Relaxed)
                >= rate_limit::MAX_NEW_SESSIONS_PER_IP_PER_MINUTE
                || (old.slot_released && !self.try_reserve_session_slot())
            {
                false
            } else {
                rate.new_session_count.fetch_add(1, Ordering::Relaxed);
                true
            }
        };
        if !admitted {
            self.rejected_connections.fetch_add(1, Ordering::Relaxed);
            let old = entry.remove();
            self.retire_generation(old, false);
            return Some(ProcessResult::Rejected);
        }
        let mut next = self.create_session_data(packet, now, key.clone());
        next.owner_worker_id = worker_id;
        next.last_worker_id = worker_id;
        next.retired_client_syns = std::mem::take(&mut entry.get_mut().retired_client_syns);
        const RETIRED_OPENERS: usize = 8;
        if next.retired_client_syns.len() == RETIRED_OPENERS {
            next.retired_client_syns.remove(0);
        }
        next.retired_client_syns.push(old_isn);
        let old = std::mem::replace(entry.get_mut(), next);
        self.retire_generation(old, true);
        Some(self.start_admitted_session(entry.get_mut(), packet, command, now))
    }

    fn retire_generation(&self, mut old: Sessiondata, counts_transferred: bool) {
        if counts_transferred {
            old.slot_released = true;
        }
        if old.session.status == SessionStatus::Active {
            self.complete_session_if_needed(&mut old);
            old.session.ended_at = Some(old.last_packet_at);
            old.dirty = true;
        }
        if !counts_transferred {
            if !old.slot_released {
                self.session_slots.fetch_sub(1, Ordering::AcqRel);
            }
            if let Some(rate) = self.ip_rate_limits.get(&old.client_compact_ip) {
                let _ = rate.active_session_count.fetch_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |count| count.checked_sub(1),
                );
            }
        }
        if old.dirty {
            self.completed_email_queue.push(old.session);
        }
    }
}
