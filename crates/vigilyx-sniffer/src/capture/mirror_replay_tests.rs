//! Replay an ordinary forwarded MIME message from the capture filter to the
//! snapshots handed to the publisher, without opening a capture device.
use super::packet_parser::{Ipv4FragmentReassembler, parse_packet_with_reassembler};
use super::*;
use pcap::Linktype;
use vigilyx_core::SessionStatus;
use vigilyx_parser::MimeParser;

type Endpoint = ([u8; 4], u16);

fn frame(tags: &[u16], from: Endpoint, to: Endpoint, seq: u32, flags: u8, body: &[u8]) -> Bytes {
    let mut bytes = vec![0; 12];
    for tag in tags {
        bytes.extend_from_slice(&tag.to_be_bytes());
        bytes.extend_from_slice(&123u16.to_be_bytes());
    }
    bytes.extend_from_slice(&0x0800u16.to_be_bytes());
    let ip = bytes.len();
    bytes.resize(ip + 40, 0);
    bytes[ip] = 0x45;
    bytes[ip + 2..ip + 4].copy_from_slice(&((40 + body.len()) as u16).to_be_bytes());
    bytes[ip + 8] = 64;
    bytes[ip + 9] = 6;
    bytes[ip + 12..ip + 16].copy_from_slice(&from.0);
    bytes[ip + 16..ip + 20].copy_from_slice(&to.0);
    let tcp = ip + 20;
    bytes[tcp..tcp + 2].copy_from_slice(&from.1.to_be_bytes());
    bytes[tcp + 2..tcp + 4].copy_from_slice(&to.1.to_be_bytes());
    bytes[tcp + 4..tcp + 8].copy_from_slice(&seq.to_be_bytes());
    bytes[tcp + 12] = 0x50;
    bytes[tcp + 13] = flags;
    bytes.extend_from_slice(body);
    bytes.into()
}

fn relay_frames(tags: &[u16], from: Endpoint, to: Endpoint, eml: &[u8]) -> Vec<Bytes> {
    let mut frames = Vec::new();
    let mut client_seq = 1000;
    let mut server_seq = 2000;
    let mut send = |client: bool, flags: u8, data: &[u8]| {
        let (src, dst, seq) = if client {
            (from, to, &mut client_seq)
        } else {
            (to, from, &mut server_seq)
        };
        frames.push(frame(tags, src, dst, *seq, flags, data));
        *seq += data.len() as u32 + u32::from(flags & 0x03 != 0);
    };
    send(true, 0x02, b"");
    send(false, 0x12, b"");
    send(false, 0x18, b"220 relay.example.test ready\r\n");
    send(true, 0x18, b"EHLO upstream.example.test\r\n");
    send(false, 0x18, b"250 PIPELINING\r\n");
    send(
        true,
        0x18,
        b"MAIL FROM:<envelope@example.test>\r\nRCPT TO:<archive@example.test>\r\nDATA\r\n",
    );
    send(false, 0x18, b"250 OK\r\n250 OK\r\n354 Send message\r\n");
    for chunk in eml.chunks(113) {
        send(true, 0x18, chunk);
    }
    send(true, 0x18, b"\r\n.");
    send(true, 0x18, b"\r\n");
    send(false, 0x18, b"250 Queued\r\n");
    send(true, 0x18, b"QUIT\r\n");
    send(false, 0x11, b"221 Bye\r\n");
    send(true, 0x11, b"");

    // The second body segment arrives first, twice. Every byte is present.
    frames.swap(7, 8);
    frames.insert(8, frames[7].clone());
    frames
}

fn restored_sessions(
    frames: impl IntoIterator<Item = Bytes>,
    filter: &pcap::BpfProgram,
    ports: &PortBitmap,
) -> Vec<vigilyx_core::EmailSession> {
    let manager = ShardedSessionManager::new();
    let parser = ProtocolParser::new();
    let mut fragments = Ipv4FragmentReassembler::default();
    for frame in frames {
        if filter.filter(&frame) {
            let packet = parse_packet_with_reassembler(frame, ports, &mut fragments).unwrap();
            let command = parser.parse(&packet.payload, packet.protocol);
            manager.process_packet_with_worker(
                &packet,
                command.as_deref(),
                Instant::now(),
                Some(0),
            );
        }
    }
    manager.take_dirty_sessions()
}

#[test]
fn mirror_filter_and_reassembly_preserve_forwarded_mail_on_both_hops() {
    let config = Config::default();
    let filter = Capture::dead(Linktype::ETHERNET)
        .unwrap()
        .compile(&bpf::build_bpf_filter(&config, Linktype::ETHERNET), true)
        .unwrap();
    let ports = PortBitmap::from_ports(&config.smtp_ports);
    let fixture =
        include_str!("../../../vigilyx-parser/tests/fixtures/multipart_with_attachment.eml");
    let eml = fixture.lines().collect::<Vec<_>>().join("\r\n");
    let forwarded = format!("Received: from upstream.example.test by relay.example.test\r\n{eml}");
    let expected = MimeParser::new().parse(eml.as_bytes()).unwrap();
    for tags in [&[][..], &[0x8100], &[0x88a8, 0x8100]] {
        let sender = [192, 0, 2, 1];
        let relay = [192, 0, 2, 2];
        let receiver = [192, 0, 2, 3];
        let first = relay_frames(tags, (sender, 51000), (relay, 25), eml.as_bytes());
        let second = relay_frames(tags, (relay, 2525), (receiver, 25), forwarded.as_bytes());
        let mut sessions = restored_sessions(first.into_iter().chain(second), &filter, &ports);
        sessions.sort_by_key(|session| session.client_port);
        assert_eq!(sessions.len(), 2, "VLAN stack {tags:x?}");
        assert_ne!(sessions[0].id, sessions[1].id);
        assert_eq!(sessions[0].client_ip, "192.0.2.2");
        assert_eq!(sessions[1].client_ip, "192.0.2.1");
        for (index, session) in sessions.iter().enumerate() {
            assert_eq!(session.status, SessionStatus::Completed);
            assert!(session.content.is_complete);
            assert_eq!(
                session.message_id.as_deref(),
                Some("<golden-001@example.test>")
            );
            assert_eq!(session.mail_from.as_deref(), Some("envelope@example.test"));
            assert_eq!(session.rcpt_to, ["archive@example.test"]);
            assert_eq!(session.content.body_text, expected.body_text);
            assert_eq!(session.content.body_html, expected.body_html);
            assert_eq!(session.content.get_header("Received").is_some(), index == 0);
            let [attachment] = session.content.attachments.as_slice() else {
                panic!("expected one attachment")
            };
            assert_eq!(attachment.filename, "report.txt");
            assert_eq!(
                attachment.content_base64.as_deref(),
                Some("aGVsbG8gZml4dHVyZQo=")
            );
            assert_eq!(attachment.hash, expected.attachments[0].hash);
        }
    }
}

#[test]
fn mirror_filter_keeps_configured_ports_hosts_and_fragment_policy_at_each_vlan_depth() {
    let webmail = [192, 0, 2, 40];
    let other = [192, 0, 2, 41];
    let client = ([192, 0, 2, 10], 51000);
    let capture = Capture::dead(Linktype::ETHERNET).unwrap();
    for webmail_enabled in [false, true] {
        let mut config = Config::default();
        if webmail_enabled {
            config.webmail_servers.push("192.0.2.40".into());
        }
        let filter = capture
            .compile(&bpf::build_bpf_filter(&config, Linktype::ETHERNET), true)
            .unwrap();
        for tags in [&[][..], &[0x8100], &[0x8100, 0x8100], &[0x88a8, 0x8100]] {
            for (dst, port, expected) in [
                (other, 25, true),
                (other, 9000, false),
                (other, 80, false),
                (webmail, 80, webmail_enabled),
            ] {
                assert_eq!(
                    filter.filter(&frame(tags, client, (dst, port), 1, 0x02, b"")),
                    expected,
                    "{tags:x?} dst {dst:?}:{port}"
                );
            }
            // A non-initial IPv4 fragment has no transport header to filter on.
            let mut fragment = frame(tags, client, (other, 9000), 1, 0x18, b"").to_vec();
            let ip = 14 + 4 * tags.len();
            fragment[ip + 6..ip + 8].copy_from_slice(&5u16.to_be_bytes());
            assert!(filter.filter(&fragment));
        }
        assert!(!filter.filter(&frame(&[0x8100; 3], client, (other, 25), 1, 0x02, b"")));
    }
}

#[test]
fn mirror_recovers_body_when_a_short_retransmit_is_nested_in_a_long_one() {
    let config = Config::default();
    let ports = PortBitmap::from_ports(&config.smtp_ports);
    let filter = Capture::dead(Linktype::ETHERNET)
        .unwrap()
        .compile(&bpf::build_bpf_filter(&config, Linktype::ETHERNET), true)
        .unwrap();
    let body = ["Quarterly delivery status."; 24].join(" ");
    let eml = format!("Message-ID: <overlap@example.test>\r\nSubject: Status\r\n\r\n{body}");
    let client = ([192, 0, 2, 1], 51000);
    let server = ([192, 0, 2, 2], 25);
    let mut frames = relay_frames(&[], client, server, eml.as_bytes());
    // After two reordered MIME chunks and their duplicate, replace the third
    // chunk with overlapping TCP segments that together contain every byte.
    let index = 10;
    let original = parse_packet_with_reassembler(
        frames[index].clone(),
        &ports,
        &mut Ipv4FragmentReassembler::default(),
    )
    .unwrap();
    assert_eq!(original.payload.as_ref(), &eml.as_bytes()[226..339]);
    let overlaps = [0..10, 20..113, 24..48, 10..50].map(|range| {
        frame(
            &[],
            client,
            server,
            original.tcp_seq + range.start as u32,
            0x18,
            &original.payload[range],
        )
    });
    frames.splice(index..=index, overlaps);
    let sessions = restored_sessions(frames, &filter, &ports);
    let [session] = sessions.as_slice() else {
        panic!("expected one completed message")
    };
    assert_eq!(session.status, SessionStatus::Completed);
    assert!(session.content.is_complete);
    assert_eq!(session.content.body_text.as_deref(), Some(body.as_str()));
}

fn body_gap_frames(body: &str, id: &str, port: u16, recovered: bool) -> Vec<Bytes> {
    let eml = format!("Message-ID: {id}\r\nSubject: Inventory\r\n\r\n{body}");
    let mut frames = relay_frames(
        &[0x8100],
        ([192, 0, 2, 1], port),
        ([192, 0, 2, 2], 25),
        eml.as_bytes(),
    );
    // Remove the segment beginning at message byte 339, in the plain body.
    let missing = frames.remove(11);
    if recovered {
        frames.insert(frames.len() - 4, missing);
    }
    frames
}

fn assert_body_recovery(mail: &vigilyx_core::EmailSession, body: &str, recovered: bool) {
    assert_eq!(mail.content.is_complete, recovered);
    if recovered {
        assert_eq!(mail.content.body_text.as_deref(), Some(body));
    } else {
        assert!(
            mail.error_reason
                .as_deref()
                .is_some_and(|r| r.contains("smtp_stream_gap"))
        );
        let partial = mail.content.body_text.as_deref().unwrap();
        assert!(!partial.is_empty() && partial.len() < body.len());
    }
}

#[test]
fn mirror_distinguishes_a_missing_body_segment_from_one_recovered_before_close() {
    let config = Config::default();
    let ports = PortBitmap::from_ports(&config.smtp_ports);
    let capture = Capture::dead(Linktype::ETHERNET).unwrap();
    let filter = capture
        .compile(&bpf::build_bpf_filter(&config, Linktype::ETHERNET), true)
        .unwrap();
    let body = ["Quarterly inventory report."; 28].join(" ");
    for recovered in [false, true] {
        let frames = body_gap_frames(&body, "<gap@example.test>", 51000, recovered);
        let sessions = restored_sessions(frames, &filter, &ports);
        let [session] = sessions.as_slice() else {
            panic!("expected one mirrored message")
        };
        assert_eq!(session.message_id.as_deref(), Some("<gap@example.test>"));
        assert_body_recovery(session, &body, recovered);
    }
}

/// Uses the publisher's real stream name and therefore requires a fresh,
/// dedicated Valkey database, like the database crate's real-infra tests.
#[tokio::test]
#[ignore = "requires a disposable Valkey database and MQ_AUTH_TOKEN"]
async fn mirror_forwarded_sessions_round_trip_through_valkey() {
    use std::collections::HashMap;
    use vigilyx_db::mq::{MqConfig, StreamClient, streams};

    assert_eq!(
        std::env::var("VIGILYX_ALLOW_REAL_INFRA_TESTS").as_deref(),
        Ok("1")
    );
    let url = std::env::var("VIGILYX_TEST_REDIS_URL").expect("set the disposable database URL");
    let mq = MqClient::new(MqConfig {
        redis_url: url,
        ..MqConfig::default()
    });
    mq.connect().await.unwrap();
    let stream = Arc::new(StreamClient::new(mq, "mirror-replay", "reader"));
    let key = streams::EMAIL_SESSIONS;
    assert_eq!(
        stream.xlen(key).await.unwrap(),
        0,
        "use an empty test stream"
    );
    stream.ensure_group(key).await.unwrap();
    let publisher = DataPublisher::new(PublishMode::Mq {
        stream: stream.clone(),
    });

    let config = Config::default();
    let ports = PortBitmap::from_ports(&config.smtp_ports);
    let capture = Capture::dead(Linktype::ETHERNET).unwrap();
    let filter = capture
        .compile(&bpf::build_bpf_filter(&config, Linktype::ETHERNET), true)
        .unwrap();
    let fixture =
        include_str!("../../../vigilyx-parser/tests/fixtures/multipart_with_attachment.eml");
    let eml = fixture.lines().collect::<Vec<_>>().join("\r\n");
    let mut frames = Vec::new();
    let mut expected = HashMap::new();
    for i in 0..32 {
        let id = format!("<batch-{i}@example.test>");
        let mail = eml.replace("<golden-001@example.test>", &id);
        let forwarded =
            format!("Received: from upstream.example.test by relay.example.test\r\n{mail}");
        for (from, to, bytes) in [
            (
                ([192, 0, 2, 1], 41000 + i),
                ([192, 0, 2, 2], 25),
                mail.as_bytes(),
            ),
            (
                ([192, 0, 2, 2], 42000 + i),
                ([192, 0, 2, 3], 25),
                forwarded.as_bytes(),
            ),
        ] {
            frames.extend(relay_frames(&[0x88a8, 0x8100], from, to, bytes));
            expected.insert((id.clone(), from.1), None);
        }
    }
    let control_body = ["Quarterly inventory report."; 28].join(" ");
    for (recovered, port, id) in [
        (false, 51000, "<missing@example.test>"),
        (true, 51001, "<recovered@example.test>"),
    ] {
        frames.extend(body_gap_frames(&control_body, id, port, recovered));
        expected.insert((id.to_owned(), port), Some(recovered));
    }
    let messages = restored_sessions(frames, &filter, &ports);
    let count = expected.len();
    assert_eq!(messages.len(), count);
    publisher.publish(messages);
    tokio::time::timeout(Duration::from_secs(10), async {
        while !expected.is_empty() {
            let batch = stream
                .xreadgroup_checked::<vigilyx_core::EmailSession>(key, count, Some(100))
                .await
                .unwrap();
            assert!(batch.rejected.is_empty() && batch.poisoned.is_empty());
            for (entry, mail) in batch.messages {
                let id = mail.message_id.clone().unwrap();
                let control = expected
                    .remove(&(id, mail.client_port))
                    .expect("unexpected or duplicate hop");
                assert_eq!(mail.status, SessionStatus::Completed);
                if let Some(recovered) = control {
                    assert_body_recovery(&mail, &control_body, recovered);
                } else {
                    assert!(mail.content.is_complete);
                    assert!(mail.content.body_text.unwrap().contains("Hello, analyst."));
                    assert_eq!(mail.content.attachments.len(), 1);
                    assert_eq!(
                        mail.content.attachments[0].content_base64.as_deref(),
                        Some("aGVsbG8gZml4dHVyZQo=")
                    );
                }
                assert_eq!(stream.xack(key, &[entry.as_str()]).await.unwrap(), 1);
            }
        }
    })
    .await
    .expect("all mirrored hops must reach the consumer group");
    assert_eq!(stream.xlen(key).await.unwrap(), count as u64);
    assert_eq!(stream.xpending_summary(key).await.unwrap().total, 0);
}
