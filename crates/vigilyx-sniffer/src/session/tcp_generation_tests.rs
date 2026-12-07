use super::*;

fn client(seq: u32, flags: u8, bytes: &'static [u8]) -> RawpacketInfo {
    smtp_packet(Direction::Outbound, 42960, 25, seq, flags, bytes)
}

fn server(seq: u32, flags: u8, bytes: &'static [u8]) -> RawpacketInfo {
    smtp_packet(Direction::Inbound, 42960, 25, seq, flags, bytes)
}

fn deliver(manager: &ShardedSessionManager, isn: u32, server_seq: u32, body: &'static [u8]) -> u32 {
    let commands = b"EHLO client.example\r\nMAIL FROM:<from@example.org>\r\nRCPT TO:<to@example.org>\r\nDATA\r\n";
    let responses = b"250 hello\r\n250 sender\r\n250 recipient\r\n354 go ahead\r\n";
    let body_seq = isn.wrapping_add(1 + commands.len() as u32);
    for packet in [
        client(isn + 1, 0x18, commands),
        server(server_seq, 0x18, responses),
        client(body_seq, 0x18, body),
    ] {
        manager.process_packet(&packet, None, Instant::now());
    }
    body_seq.wrapping_add(body.len() as u32)
}

#[test]
fn terminal_tuple_reuse_preserves_two_complete_mails_and_rejects_duplicate_openers() {
    let manager = ShardedSessionManager::new();
    let old_syn = client(100, 0x02, b"");
    let key = SessionKey::new(&old_syn);
    manager.process_packet(&old_syn, None, Instant::now());
    let first_id = manager.sessions.get(&key).unwrap().session.id;
    let end = deliver(
        &manager,
        100,
        1000,
        b"Subject: First\r\nMessage-ID: <first@example.org>\r\n\r\nFirst body\r\n.\r\n",
    );
    for packet in [
        client(end, 0x11, b""),
        server(1060, 0x11, b""),
        old_syn,
        server(999, 0x12, b""),
        client(end + 1, 0x10, b""),
    ] {
        manager.process_packet(&packet, None, Instant::now());
        assert_eq!(manager.sessions.get(&key).unwrap().session.id, first_id);
    }
    assert_eq!(manager.session_slots.load(Ordering::Relaxed), 0);
    let second_syn = client(50000, 0x02, b"");
    assert!(matches!(
        manager.process_packet(&second_syn, None, Instant::now()),
        ProcessResult::New(_)
    ));
    let second_id = manager.sessions.get(&key).unwrap().session.id;
    assert_ne!(first_id, second_id);
    for packet in [
        &second_syn,
        &client(100, 0x02, b""),
        &server(49999, 0x12, b""),
    ] {
        manager.process_packet(packet, None, Instant::now());
        assert_eq!(manager.sessions.get(&key).unwrap().session.id, second_id);
    }
    deliver(
        &manager,
        50000,
        500,
        b"Subject: Second\r\nMessage-ID: <second@example.org>\r\n\r\nSecond body\r\n.\r\n",
    );
    manager.process_packet(&server(561, 0x14, b""), None, Instant::now());
    manager.process_packet(&client(100, 0x02, b""), None, Instant::now());
    assert_eq!(manager.sessions.get(&key).unwrap().session.id, second_id);
    let mails = manager.take_dirty_sessions();
    assert_eq!(mails.len(), 2);
    for (id, subject, body) in [
        (first_id, "First", "First body"),
        (second_id, "Second", "Second body"),
    ] {
        let mail = mails.iter().find(|mail| mail.id == id).unwrap();
        assert_eq!(mail.subject.as_deref(), Some(subject));
        assert_eq!(mail.content.body_text.as_deref(), Some(body));
        assert_eq!(mail.email_count, 1);
        assert!(mail.content.is_complete);
        assert_eq!(mail.status, SessionStatus::Completed);
    }
    assert_eq!(
        manager.stats.total.total_sessions.load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        manager.stats.active.active_sessions.load(Ordering::Relaxed),
        0
    );
    assert_eq!(manager.session_slots.load(Ordering::Relaxed), 0);
    let ip = manager
        .ip_rate_limits
        .get(&SessionKey::client_ip_from_packet(&second_syn))
        .unwrap();
    assert_eq!(ip.new_session_count.load(Ordering::Relaxed), 2);
    assert_eq!(ip.active_session_count.load(Ordering::Relaxed), 1);
}

#[test]
fn timed_out_tuple_reuse_transfers_its_held_slot_and_clears_tls_state() {
    let manager = ShardedSessionManager::with_timeout(Duration::from_secs(2));
    let syn = client(10, 0x02, b"");
    let key = SessionKey::new(&syn);
    let old_time = Instant::now() - Duration::from_secs(3);
    for packet in [
        syn,
        client(11, 0x18, b"STARTTLS\r\n"),
        server(400, 0x18, b"220 start TLS\r\n"),
    ] {
        manager.process_packet(&packet, None, old_time);
    }
    manager.cleanup_timeout_sessions();
    {
        let old = manager.sessions.get(&key).unwrap();
        assert_eq!(old.session.status, SessionStatus::Timeout);
        assert!(old.session.content.is_encrypted);
    }
    assert_eq!(manager.session_slots.load(Ordering::Relaxed), 1);
    let new_syn = client(3, 0x02, b"");
    assert!(matches!(
        manager.process_packet(&new_syn, None, Instant::now()),
        ProcessResult::New(_)
    ));
    let new = manager.sessions.get(&key).unwrap();
    assert_eq!(new.session.status, SessionStatus::Active);
    assert!(!new.session.content.is_encrypted);
    assert_eq!(new.session.packet_count, 1);
    assert_eq!(manager.session_slots.load(Ordering::Relaxed), 1);
    assert_eq!(
        manager.stats.active.active_sessions.load(Ordering::Relaxed),
        1
    );
}

#[test]
fn tuple_reuse_denied_by_rate_limit_keeps_the_old_snapshot_and_releases_counts() {
    let manager = ShardedSessionManager::new();
    let syn = client(10, 0x02, b"");
    let key = SessionKey::new(&syn);
    let ip = SessionKey::client_ip_from_packet(&syn);
    manager.process_packet(&syn, None, Instant::now());
    manager.process_packet(&server(40, 0x14, b""), None, Instant::now());
    let old_id = manager.sessions.get(&key).unwrap().session.id;
    manager
        .ip_rate_limits
        .get(&ip)
        .unwrap()
        .new_session_count
        .store(
            super::super::rate_limit::MAX_NEW_SESSIONS_PER_IP_PER_MINUTE,
            Ordering::Relaxed,
        );
    assert!(matches!(
        manager.process_packet(&client(100, 0x02, b""), None, Instant::now()),
        ProcessResult::Rejected
    ));
    assert!(!manager.sessions.contains_key(&key));
    let snapshots = manager.take_dirty_sessions();
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].id, old_id);
    assert_eq!(manager.session_slots.load(Ordering::Relaxed), 0);
    assert_eq!(
        manager.stats.active.active_sessions.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        manager
            .ip_rate_limits
            .get(&ip)
            .unwrap()
            .active_session_count
            .load(Ordering::Relaxed),
        0
    );
}

#[test]
fn simultaneous_new_syn_retransmits_admit_one_generation() {
    let manager = Arc::new(ShardedSessionManager::new());
    let syn = client(10, 0x02, b"");
    manager.process_packet(&syn, None, Instant::now());
    manager.process_packet(&server(40, 0x14, b""), None, Instant::now());
    let matching = std::thread::scope(|scope| {
        let barrier = Arc::new(Barrier::new(4));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                let manager = Arc::clone(&manager);
                scope.spawn(move || {
                    barrier.wait();
                    matches!(
                        manager.process_packet(&client(100, 0x02, b""), None, Instant::now()),
                        ProcessResult::New(_)
                    )
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|t| usize::from(t.join().unwrap()))
            .sum::<usize>()
    });
    assert_eq!(matching, 1);
    assert_eq!(manager.session_slots.load(Ordering::Relaxed), 1);
    assert_eq!(
        manager.stats.active.active_sessions.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        manager.stats.total.total_sessions.load(Ordering::Relaxed),
        2
    );
}

#[test]
fn fast_open_smtp_greeting_allows_the_following_354_and_message_to_restore() {
    let manager = ShardedSessionManager::new();
    let syn = client(100, 0x02, b"");
    let key = SessionKey::new(&syn);
    manager.process_packet(&syn, None, Instant::now());
    let greeting = b"220 mail.example.org ready\r\n";
    let mut syn_ack = server(u32::MAX, 0x12, greeting);
    syn_ack.tcp_ack = 101;
    manager.process_packet(&syn_ack, None, Instant::now());
    manager.process_packet(&syn_ack, None, Instant::now());
    // The SYN consumes sequence u32::MAX. Greeting bytes begin at zero.
    deliver(
        &manager,
        100,
        greeting.len() as u32,
        b"Subject: Fast Open\r\nMessage-ID: <tfo@example.org>\r\n\r\nMeeting notes\r\n.\r\n",
    );
    let entry = manager.sessions.get(&key).unwrap();
    assert_eq!(entry.session.email_count, 1);
    assert_eq!(
        entry.session.message_id.as_deref(),
        Some("<tfo@example.org>")
    );
    assert_eq!(
        entry.session.content.body_text.as_deref(),
        Some("Meeting notes")
    );
    assert!(entry.session.content.is_complete);
    assert_eq!(entry.server_stream.pending_segments(), 0);
}

#[test]
fn fast_open_http_request_body_follows_the_syn_payload_without_a_gap() {
    let manager = ShardedSessionManager::new();
    let head = b"PUT /notes HTTP/1.1\r\nHost: mail.example.org\r\nContent-Length: 4\r\n\r\n";
    let packet = |seq, flags, data| {
        proto_packet(
            Protocol::Http,
            Direction::Outbound,
            42961,
            80,
            seq,
            flags,
            data,
        )
    };
    let open = packet(500, 0x02, head);
    for part in [
        &open,
        &open,
        &packet(501 + head.len() as u32, 0x18, b"okay"),
    ] {
        manager.process_packet(part, None, Instant::now());
    }
    let requests = manager.take_http_sessions();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].uri, "/notes");
    assert_eq!(requests[0].request_body.as_deref(), Some("okay"));
}
