use super::{Bytes, Direction, EmailSession, Instant, ShardedSessionManager, smtp_packet};

const FIRST_ENVELOPE: &str =
    "MAIL FROM:<bounce-one@example.org>\r\nRCPT TO:<blind-one@example.org>\r\n";
const SECOND_ENVELOPE: &str =
    "MAIL FROM:<bounce-two@example.org>\r\nRCPT TO:<blind-two@example.org>\r\n";
const FIRST_MIME: &str = concat!(
    "From: author@example.org\r\nTo: list@example.org\r\n",
    "Subject: first\r\nMessage-ID: <one@example.org>\r\n",
    "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=fixture\r\n\r\n",
    "--fixture\r\nContent-Type: text/plain\r\n\r\nfirst body\r\n",
    "--fixture\r\nContent-Type: text/plain; name=first.txt\r\n",
    "Content-Disposition: attachment; filename=first.txt\r\n",
    "Content-Transfer-Encoding: base64\r\n\r\nZmlyc3QgZmlsZQ==\r\n--fixture--\r\n"
);
const SECOND_MIME: &str = concat!(
    "From: author@example.org\r\nTo: list@example.org\r\n",
    "Subject: second\r\nMessage-ID: <two@example.org>\r\n\r\nsecond body\r\n"
);

struct Connection {
    manager: ShardedSessionManager,
    client_seq: u32,
    server_seq: u32,
}

impl Connection {
    fn new() -> Self {
        Self {
            manager: ShardedSessionManager::new(),
            client_seq: 100,
            server_seq: 200,
        }
    }

    fn packet(&mut self, direction: Direction, data: &str) {
        let seq = match direction {
            Direction::Outbound => &mut self.client_seq,
            Direction::Inbound => &mut self.server_seq,
        };
        let mut packet = smtp_packet(direction, 35921, 25, *seq, 0x18, b"");
        packet.payload = Bytes::copy_from_slice(data.as_bytes());
        *seq += data.len() as u32;
        self.manager.process_packet(&packet, None, Instant::now());
    }

    fn finish(self) -> Vec<EmailSession> {
        self.manager
            .take_dirty_sessions()
            .into_iter()
            .filter(EmailSession::is_terminal_for_analysis)
            .collect()
    }
}

fn check_messages(mut sessions: Vec<EmailSession>) {
    assert_eq!(sessions.len(), 2, "both transactions must reach the engine");
    sessions.sort_by(|a, b| a.subject.cmp(&b.subject));
    let first = &sessions[0];
    let second = &sessions[1];
    assert_ne!(first.id, second.id);
    assert_eq!(first.subject.as_deref(), Some("first"));
    assert_eq!(second.subject.as_deref(), Some("second"));
    assert_eq!(first.message_id.as_deref(), Some("<one@example.org>"));
    assert_eq!(second.message_id.as_deref(), Some("<two@example.org>"));
    assert_eq!(first.mail_from.as_deref(), Some("bounce-one@example.org"));
    assert_eq!(second.mail_from.as_deref(), Some("bounce-two@example.org"));
    assert_eq!(first.rcpt_to, ["blind-one@example.org"]);
    assert_eq!(second.rcpt_to, ["blind-two@example.org"]);
    assert_eq!(first.email_count, 1);
    assert_eq!(second.email_count, 1);
    assert!(first.content.is_complete && second.content.is_complete);
    assert!(
        first
            .content
            .body_text
            .as_deref()
            .unwrap()
            .contains("first body")
    );
    assert!(
        second
            .content
            .body_text
            .as_deref()
            .unwrap()
            .contains("second body")
    );
    assert_eq!(first.content.attachments.len(), 1);
    assert_eq!(first.content.attachments[0].filename, "first.txt");
    assert_eq!(
        first.content.attachments[0].content_base64.as_deref(),
        Some("Zmlyc3QgZmlsZQ==")
    );
    assert!(second.content.attachments.is_empty());
    assert!(first.ended_at.is_some() && second.ended_at.is_some());
    assert!(
        !second
            .content
            .smtp_dialog
            .iter()
            .any(|entry| entry.command.contains("blind-one"))
    );
    assert!(
        !first
            .content
            .smtp_dialog
            .iter()
            .any(|entry| entry.command.contains("blind-two"))
    );
}

#[test]
fn smtp_mime_and_transport_completeness_match_published_counters() {
    let send = |mime: &str, missing: usize| {
        let mut conn = Connection::new();
        conn.packet(Direction::Outbound, FIRST_ENVELOPE);
        conn.packet(
            Direction::Outbound,
            &format!("BDAT {} LAST\r\n{mime}", mime.len() + missing),
        );
        let mut fin = smtp_packet(Direction::Outbound, 35921, 25, conn.client_seq, 0x11, b"");
        conn.manager.process_packet(&fin, None, Instant::now());
        fin = smtp_packet(Direction::Inbound, 35921, 25, conn.server_seq, 0x11, b"");
        conn.manager.process_packet(&fin, None, Instant::now());
        let stats = &conn.manager.stats.smtp_pipeline;
        let counts = (
            stats.smtp_restored_ok.load(super::Ordering::Relaxed),
            stats.smtp_restored_with_gaps.load(super::Ordering::Relaxed),
        );
        let sessions = conn.finish();
        assert_eq!(sessions.len(), 1);
        (sessions.into_iter().next().unwrap(), counts)
    };
    let plain = "Subject: report\r\n\r\n..one\r\n.\r\nstill in the same body";
    let (complete, counts) = send(plain, 0);
    assert!(complete.content.is_complete);
    assert_eq!(counts, (1, 0));
    let (cut, counts) = send(plain, 12);
    assert_eq!(counts, (0, 1));
    assert!(!cut.content.is_complete);
    assert_eq!(cut.content.raw_mime.as_deref(), Some(plain.as_bytes()));
    assert_eq!(cut.content.body_text, complete.content.body_text);
    assert!(
        cut.error_reason
            .unwrap()
            .contains("smtp_payload_incomplete")
    );

    let (lossy, counts) = send("Content-Type: text/plain; charset=utf-8\r\n\r\nReport �", 0);
    assert_eq!(counts, (0, 1));
    assert!(!lossy.content.is_complete);
    let reason = lossy.error_reason.unwrap();
    assert!(reason.contains("mime_parse_incomplete"));
    assert!(!reason.contains("smtp_payload_incomplete"));
}

#[test]
fn oversized_message_followed_by_small_mail_survives_tcp_limit() {
    const MIB: usize = 1024 * 1024;
    let block = format!("{:<62}\r\n", "MIME epilogue").repeat(256);
    let blocks = 33 * MIB / block.len();
    for mode in ["DATA", "delayed 354", "BDAT"] {
        let mut conn = Connection::new();
        let syn = smtp_packet(
            Direction::Outbound,
            35921,
            25,
            conn.client_seq - 1,
            0x02,
            b"",
        );
        conn.manager.process_packet(&syn, None, Instant::now());
        conn.packet(Direction::Outbound, FIRST_ENVELOPE);
        if mode == "BDAT" {
            let length = FIRST_MIME.len() + blocks * block.len();
            conn.packet(Direction::Outbound, &format!("BDAT {length} LAST\r\n"));
        } else {
            conn.packet(Direction::Outbound, "DATA\r\n");
            if mode == "DATA" {
                conn.packet(Direction::Inbound, "354 proceed\r\n");
            }
        }
        conn.packet(Direction::Outbound, FIRST_MIME);
        for n in 0..blocks {
            conn.packet(Direction::Outbound, &block);
            if n * block.len() == 31 * MIB {
                // An active message still owns its MIME prefix even if the
                // consumed TCP copy has already been released.
                assert!(conn.manager.reassembly_budget.used() >= (26 * MIB) as u64);
            }
        }
        if mode != "BDAT" {
            conn.packet(Direction::Outbound, ".\r");
            conn.packet(Direction::Outbound, "\n");
        }
        if mode == "delayed 354" {
            conn.packet(Direction::Inbound, "354 proceed\r\n");
        }
        conn.packet(Direction::Inbound, "250 queued\r\n");
        conn.packet(Direction::Outbound, SECOND_ENVELOPE);
        conn.packet(
            Direction::Outbound,
            &format!("BDAT {} LAST\r\n{SECOND_MIME}", SECOND_MIME.len()),
        );
        conn.packet(Direction::Outbound, "QUIT\r\n");
        let sessions = conn.finish();
        assert_eq!(sessions.len(), 2, "{mode}");
        let large = sessions
            .iter()
            .find(|mail| mail.subject.as_deref() == Some("first"))
            .unwrap();
        assert!(!large.content.is_complete, "{mode}");
        assert!(
            large
                .error_reason
                .as_deref()
                .unwrap()
                .contains("smtp_payload_incomplete")
        );
        let small = sessions
            .iter()
            .find(|mail| mail.subject.as_deref() == Some("second"))
            .unwrap();
        assert!(small.content.is_complete, "{mode}");
        assert!(
            small
                .content
                .body_text
                .as_deref()
                .unwrap()
                .contains("second body")
        );
    }
}

#[test]
fn sequential_data_messages_publish_distinct_terminal_sessions() {
    let mut conn = Connection::new();
    for (envelope, mime) in [(FIRST_ENVELOPE, FIRST_MIME), (SECOND_ENVELOPE, SECOND_MIME)] {
        conn.packet(Direction::Outbound, envelope);
        conn.packet(Direction::Inbound, "250 sender ok\r\n250 recipient ok\r\n");
        conn.packet(Direction::Outbound, "DATA\r\n");
        conn.packet(Direction::Inbound, "354 go ahead\r\n");
        conn.packet(Direction::Outbound, &format!("{mime}.\r\n"));
        conn.packet(Direction::Inbound, "250 queued\r\n");
    }
    conn.packet(Direction::Outbound, "QUIT\r\n");
    check_messages(conn.finish());
}

#[test]
fn bdat_tail_and_following_partial_transaction_survive_one_read() {
    let mut conn = Connection::new();
    let split = SECOND_MIME.find("second body").unwrap();
    conn.packet(
        Direction::Outbound,
        &format!(
            "{FIRST_ENVELOPE}BDAT {} LAST\r\n{FIRST_MIME}{SECOND_ENVELOPE}BDAT {} LAST\r\n{}",
            FIRST_MIME.len(),
            SECOND_MIME.len(),
            &SECOND_MIME[..split]
        ),
    );
    conn.packet(Direction::Outbound, &SECOND_MIME[split..]);
    conn.packet(Direction::Outbound, "QUIT\r\n");
    check_messages(conn.finish());
}

#[test]
fn coalesced_bdat_transactions_keep_command_and_payload_order() {
    let mut conn = Connection::new();
    conn.packet(
        Direction::Outbound,
        &format!(
            "{FIRST_ENVELOPE}BDAT {} LAST\r\n{FIRST_MIME}{SECOND_ENVELOPE}BDAT {} LAST\r\n{SECOND_MIME}",
            FIRST_MIME.len(), SECOND_MIME.len()
        ),
    );
    conn.packet(Direction::Outbound, "QUIT\r\n");
    check_messages(conn.finish());
}

#[test]
fn flushing_between_transactions_and_resetting_an_envelope_preserves_ids() {
    let mut conn = Connection::new();
    conn.packet(Direction::Outbound, FIRST_ENVELOPE);
    conn.packet(
        Direction::Outbound,
        &format!("BDAT {} LAST\r\n{FIRST_MIME}", FIRST_MIME.len()),
    );
    conn.packet(Direction::Inbound, "452 4.2.2 mailbox full\r\n");
    let first_active = conn.manager.take_dirty_sessions();
    assert_eq!(first_active.len(), 1);
    let first_id = first_active[0].id;

    conn.packet(
        Direction::Outbound,
        "MAIL FROM:<aborted@example.org>\r\nRCPT TO:<aborted@example.org>\r\nRSET\r\n",
    );
    let mut finished: Vec<_> = conn
        .manager
        .take_dirty_sessions()
        .into_iter()
        .filter(EmailSession::is_terminal_for_analysis)
        .collect();
    assert_eq!(finished.len(), 1);
    assert_eq!(finished[0].id, first_id);
    assert!(
        finished[0]
            .content
            .smtp_dialog
            .iter()
            .any(|entry| entry.command.starts_with("452"))
    );
    assert!(conn.manager.take_dirty_sessions().is_empty());

    conn.packet(Direction::Outbound, SECOND_ENVELOPE);
    conn.packet(
        Direction::Outbound,
        &format!("BDAT {} LAST\r\n{SECOND_MIME}", SECOND_MIME.len()),
    );
    conn.packet(Direction::Outbound, "QUIT\r\n");
    finished.extend(conn.finish());
    assert!(
        !finished[1]
            .content
            .smtp_dialog
            .iter()
            .any(|entry| entry.command.starts_with("452"))
    );
    check_messages(finished);
}

#[test]
fn null_reverse_path_with_no_message_id_does_not_inherit_previous_metadata() {
    let mut conn = Connection::new();
    conn.packet(Direction::Outbound, FIRST_ENVELOPE);
    conn.packet(
        Direction::Outbound,
        &format!("BDAT {} LAST\r\n{FIRST_MIME}", FIRST_MIME.len()),
    );
    conn.packet(Direction::Inbound, "250 queued\r\n");
    conn.packet(
        Direction::Outbound,
        "MAIL FROM:<>\r\nRCPT TO:<return@example.org>\r\nDATA\r\n",
    );
    conn.packet(Direction::Inbound, "354 go ahead\r\n");
    conn.packet(
        Direction::Outbound,
        "From: postmaster@example.org\r\nSubject: returned\r\n\r\nreturn notice\r\n.\r\n",
    );
    conn.packet(Direction::Outbound, "QUIT\r\n");
    let sessions = conn.finish();
    assert_eq!(sessions.len(), 2);
    let bounce = sessions
        .iter()
        .find(|s| s.subject.as_deref() == Some("returned"))
        .unwrap();
    assert!(bounce.message_id.is_none());
    assert_eq!(bounce.mail_from.as_deref(), Some("postmaster@example.org"));
    assert_eq!(bounce.rcpt_to, ["return@example.org"]);
    assert!(bounce.content.attachments.is_empty());
}

#[test]
fn resumed_connection_does_not_republish_a_flushed_timeout() {
    let mut conn = Connection::new();
    conn.packet(Direction::Outbound, FIRST_ENVELOPE);
    conn.packet(
        Direction::Outbound,
        &format!("BDAT {} LAST\r\n{FIRST_MIME}", FIRST_MIME.len()),
    );
    let key = super::SessionKey::new(&smtp_packet(Direction::Outbound, 35921, 25, 100, 0x18, b""));
    conn.manager.sessions.get_mut(&key).unwrap().last_activity =
        Instant::now() - conn.manager.timeout - std::time::Duration::from_secs(1);
    conn.manager.cleanup_timeout_sessions();
    let mut finished = conn.manager.take_dirty_sessions();
    assert_eq!(finished.len(), 1);
    assert_eq!(finished[0].status, super::SessionStatus::Timeout);
    conn.packet(Direction::Outbound, SECOND_ENVELOPE);
    conn.packet(
        Direction::Outbound,
        &format!("BDAT {} LAST\r\n{SECOND_MIME}", SECOND_MIME.len()),
    );
    conn.packet(Direction::Outbound, "QUIT\r\n");
    finished.extend(conn.finish());
    check_messages(finished);
}

#[test]
fn relay_probe_matches_first_message_after_first_hop_reuses_connection() {
    let manager = ShardedSessionManager::new();
    let sender = [10, 1, 246, 40];
    let relay = [10, 1, 246, 41];
    let destination = [10, 7, 126, 68];
    let send = |source, sink, emails: &[(&str, &str)]| {
        let mut packet = super::smtp_packet_between(source, sink, 40000, 25);
        for &(envelope, mime) in emails {
            packet.payload = Bytes::from(format!("{envelope}BDAT {} LAST\r\n{mime}", mime.len()));
            manager.process_packet(&packet, None, Instant::now());
            packet.tcp_seq += packet.payload.len() as u32;
        }
    };
    send(
        sender,
        relay,
        &[(FIRST_ENVELOPE, FIRST_MIME), (SECOND_ENVELOPE, SECOND_MIME)],
    );
    let published = manager.take_dirty_sessions();
    assert!(published.iter().any(|session| session.message_id.as_deref()
        == Some("<one@example.org>")
        && session.is_terminal_for_analysis()));
    send(relay, destination, &[(FIRST_ENVELOPE, FIRST_MIME)]);
    let probe = manager
        .smtp_relay_diag_queue
        .pop()
        .expect("captured second-hop MIME");
    assert_eq!(probe.message_id, "<one@example.org>");
    assert!(
        manager
            .find_smtp_first_hop_correlation_issue(&probe)
            .is_none()
    );
}

#[test]
fn relay_probe_checks_each_reused_message_id_time_window_separately() {
    let manager = ShardedSessionManager::new();
    let base = chrono::Utc::now();
    let seconds = chrono::Duration::seconds;
    let mut first = EmailSession::new(
        super::Protocol::Smtp,
        super::smtp_relay::SMTP_FIRST_HOP_CLIENT_IP.into(),
        40000,
        super::smtp_relay::SMTP_FIRST_HOP_SERVER_IP.into(),
        25,
    );
    let id = "<shared@example.org>";
    for (start, last) in [(-100, -90), (0, 1)] {
        first.started_at = base + seconds(start);
        manager.observe_smtp_relay_restore(&first, base + seconds(last), id.to_owned());
    }
    for (offset, expected) in [
        (-101, false),
        (-89, true),
        (-60, true),
        (-59, false),
        (1, true),
        (31, true),
        (32, false),
    ] {
        let probe = super::second_hop_probe(base + seconds(offset), id, "a@example.org", &[], None);
        assert_eq!(
            manager
                .find_smtp_first_hop_correlation_issue(&probe)
                .is_none(),
            expected,
            "probe offset {offset}",
        );
    }
    let different_case =
        super::second_hop_probe(base, "<SHARED@example.org>", "a@example.org", &[], None);
    assert!(
        manager
            .find_smtp_first_hop_correlation_issue(&different_case)
            .is_some()
    );
}

#[test]
fn smtp_retirement_delivers_34_mib_on_one_connection() {
    const MESSAGES: usize = 34;
    const LINES: usize = 16_384;
    let line = format!("{:<62}\r\n", "Daily status report from operations.");
    let body = line.repeat(LINES);
    assert_eq!(body.len(), 1024 * 1024);
    let mut conn = Connection::new();
    let mut subjects = Vec::new();
    let mut max_used_after_completion = 0;
    let mut collect = |sessions: Vec<EmailSession>| {
        for session in sessions
            .into_iter()
            .filter(EmailSession::is_terminal_for_analysis)
        {
            assert!(session.content.is_complete);
            let text = session.content.body_text.unwrap();
            assert_eq!(text.lines().count(), LINES);
            assert!(
                text.lines()
                    .all(|actual| actual.trim_end() == line.trim_end())
            );
            subjects.push(session.subject.unwrap());
        }
    };
    for i in 0..MESSAGES {
        conn.packet(Direction::Outbound, FIRST_ENVELOPE);
        conn.packet(Direction::Inbound, "250 sender ok\r\n250 recipient ok\r\n");
        conn.packet(Direction::Outbound, "DATA\r\n");
        conn.packet(Direction::Inbound, "354 proceed\r\n");
        conn.packet(Direction::Outbound, &format!("Subject: report {i}\r\n\r\n"));
        for chunk in body.as_bytes().chunks(16 * 1024) {
            conn.packet(Direction::Outbound, std::str::from_utf8(chunk).unwrap());
        }
        conn.packet(Direction::Outbound, ".\r\n");
        max_used_after_completion =
            max_used_after_completion.max(conn.manager.reassembly_budget.used());
        conn.packet(Direction::Inbound, "250 queued\r\n");
        collect(conn.manager.take_dirty_sessions());
    }
    conn.packet(Direction::Outbound, "QUIT\r\n");
    let overflow = conn
        .manager
        .stats
        .smtp_pipeline
        .smtp_client_stream_overflow
        .load(super::Ordering::Relaxed);
    let wire_bytes = conn.client_seq - 100;
    collect(conn.finish());
    assert_eq!(
        subjects.len(),
        MESSAGES,
        "client bytes={wire_bytes}, overflows={overflow}, max retained={max_used_after_completion}"
    );
    assert_eq!(
        subjects,
        (0..MESSAGES)
            .map(|i| format!("report {i}"))
            .collect::<Vec<_>>()
    );
    assert_eq!(overflow, 0);
    assert_eq!(max_used_after_completion, 0);
}

#[test]
fn smtp_retirement_preserves_retransmission_and_unfilled_gap_across_wrap() {
    let mut conn = Connection::new();
    let first = format!(
        "{FIRST_ENVELOPE}BDAT {} LAST\r\n{FIRST_MIME}",
        FIRST_MIME.len()
    );
    let second = format!("{SECOND_ENVELOPE}BDAT {} LAST\r\n", SECOND_MIME.len());
    let start = u32::MAX - first.len() as u32 + 5;
    let mut packet = smtp_packet(Direction::Outbound, 35921, 25, start, 0x18, b"");
    let send =
        |manager: &ShardedSessionManager, packet: &mut super::RawpacketInfo, seq, bytes: &[u8]| {
            packet.tcp_seq = seq;
            packet.payload = Bytes::copy_from_slice(bytes);
            manager.process_packet(packet, None, Instant::now());
        };
    send(&conn.manager, &mut packet, start, first.as_bytes());
    let floor = start.wrapping_add(first.len() as u32);
    send(&conn.manager, &mut packet, start, first.as_bytes());
    let split = SECOND_MIME.find("second body").unwrap();
    let tail_seq = floor.wrapping_add((second.len() + split) as u32);
    send(
        &conn.manager,
        &mut packet,
        tail_seq,
        &SECOND_MIME.as_bytes()[split..],
    );
    assert_eq!(
        conn.manager.reassembly_budget.used(),
        (SECOND_MIME.len() - split) as u64
    );
    assert_eq!(
        conn.manager
            .stats
            .smtp_pipeline
            .smtp_restored_ok
            .load(super::Ordering::Relaxed),
        1
    );
    let bridge = format!(
        "{}{}{}",
        &first[first.len() - 8..],
        second,
        &SECOND_MIME[..split]
    );
    send(
        &conn.manager,
        &mut packet,
        floor.wrapping_sub(8),
        bridge.as_bytes(),
    );
    assert_eq!(conn.manager.reassembly_budget.used(), 0);
    conn.client_seq = tail_seq.wrapping_add((SECOND_MIME.len() - split) as u32);
    conn.packet(Direction::Outbound, "QUIT\r\n");
    check_messages(conn.finish());
}

#[test]
fn smtp_retirement_keeps_delivering_after_50000_segments() {
    let mut conn = Connection::new();
    for i in 0..26 {
        conn.packet(Direction::Outbound, FIRST_ENVELOPE);
        conn.packet(Direction::Outbound, "DATA\r\n");
        conn.packet(Direction::Inbound, "354 proceed\r\n");
        conn.packet(
            Direction::Outbound,
            &format!("Subject: short lines {i}\r\n\r\n"),
        );
        for _ in 0..2_000 {
            conn.packet(Direction::Outbound, "ok\r\n");
        }
        conn.packet(Direction::Outbound, ".\r\n");
        conn.packet(Direction::Inbound, "250 queued\r\n");
    }
    conn.packet(Direction::Outbound, "QUIT\r\n");
    let published = conn.finish();
    assert_eq!(published.len(), 26);
    assert!(published.iter().all(|session| session.content.is_complete
        && session.content.body_text.as_ref().unwrap().lines().count() == 2_000));
}
