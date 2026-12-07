use super::*;

#[test]
fn fragmented_mail_retrieval_commands_mark_coverage_once() {
    for (protocol, port, wire) in [
        (Protocol::Pop3, 110, &b"RETR 1\r\n"[..]),
        (
            Protocol::Imap,
            143,
            &b"A1 UID FETCH 1 (RFC822.SIZE RFC822)\r\n"[..],
        ),
        (
            Protocol::Imap,
            143,
            &b"A1 FETCH 2 BODY.PEEK[1.2.TEXT]<0.32>\r\n"[..],
        ),
    ] {
        for split in 1..wire.len() {
            let manager = ShardedSessionManager::new();
            let make = |seq, flags, payload| {
                proto_packet(
                    protocol,
                    Direction::Outbound,
                    42880,
                    port,
                    seq,
                    flags,
                    payload,
                )
            };
            let syn = make(99, 0x02, b"");
            let first = make(100, 0x18, &wire[..split]);
            let last = make(100 + split as u32, 0x18, &wire[split..]);
            let packets = if split % 2 == 0 {
                [&syn, &first, &last, &first]
            } else {
                [&syn, &last, &first, &last]
            };
            for packet in packets {
                manager.process_packet(packet, None, Instant::now());
            }
            let sessions = manager.take_dirty_sessions();
            assert_eq!(sessions.len(), 1, "{protocol:?} split {split}");
            assert!(
                sessions[0]
                    .error_reason
                    .as_deref()
                    .is_some_and(|r| r.starts_with("inspection:"))
            );
            assert!(sessions[0].has_analyzable_content());
            assert!(sessions[0].content.body_text.is_none());
            let gaps = match protocol {
                Protocol::Pop3 => &manager.stats.security.pop3_content_gap_total,
                _ => &manager.stats.security.imap_content_gap_total,
            };
            assert_eq!(gaps.load(Ordering::Relaxed), 1);
        }
    }
}

#[test]
fn imap_server_responses_search_text_and_uploaded_literal_are_not_fetch_commands() {
    let manager = ShardedSessionManager::new();
    let packet = |direction, seq, payload| {
        proto_packet(Protocol::Imap, direction, 42881, 143, seq, 0x18, payload)
    };
    let response = packet(
        Direction::Inbound,
        10,
        b"* 1 FETCH (BODY[] {7}\r\nMessage)\r\n",
    );
    manager.process_packet(&response, None, Instant::now());
    let search = b"A1 SEARCH TEXT \"FETCH BODY[]\"\r\n";
    let append = b"A2 APPEND INBOX {19+}\r\n";
    let literal = b"A3 FETCH 1 BODY[]\r\n";
    assert_eq!(literal.len(), 19);
    let mut seq = 100;
    for bytes in [
        &search[..],
        &append[..],
        &literal[..],
        b"\r\nA4 FETCH 1 (FLAGS RFC822.SIZE)\r\n",
    ] {
        manager.process_packet(
            &packet(Direction::Outbound, seq, bytes),
            None,
            Instant::now(),
        );
        seq += bytes.len() as u32;
    }
    let key = SessionKey::new(&response);
    assert!(!manager.sessions.get(&key).unwrap().mail_retrieval_seen);
    manager.process_packet(
        &packet(Direction::Outbound, seq, b"A5 FETCH 1 BODY.PEEK[]\r\n"),
        None,
        Instant::now(),
    );
    assert!(manager.sessions.get(&key).unwrap().mail_retrieval_seen);
}
