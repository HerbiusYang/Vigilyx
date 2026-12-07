//! Downstream SMTP relay with bounded concurrency and a transaction deadline.

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use chrono::Utc;
use lettre::Address;
use lettre::address::Envelope;
use lettre::transport::smtp::Error as SmtpError;
use lettre::transport::smtp::client::{AsyncSmtpConnection, Certificate, TlsParameters};
use lettre::transport::smtp::commands::{Data, Mail, Rcpt};
use lettre::transport::smtp::extension::{ClientId, Extension, MailBodyParameter, MailParameter};
use lettre::transport::smtp::response::Response;
use rustls::pki_types::pem::{SectionKind, from_buf};
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout_at};
use tracing::{info, warn};
use uuid::Uuid;
#[allow(unused_imports)]
use vigilyx_core::{
    DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES, extract_host_from_network_target,
    resolve_mail_relay_host, validate_mail_relay_host,
};

use crate::config::DownstreamConfig;
use crate::envelope::is_valid_envelope_address;

const MAX_ACTIVE_DOWNSTREAM_RELAYS: usize = 16;
const RELAY_ADMISSION_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_BODY_CHUNK_BYTES: usize = 16 * 1024;
// Inbound and outbound downstream targets share the same socket budget.
static DOWNSTREAM_RELAY_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_ACTIVE_DOWNSTREAM_RELAYS)));

pub struct DownstreamRelay {
    connect_addrs: Vec<SocketAddr>,
    tls: Option<TlsParameters>,
    timeout: Duration,
    slots: Arc<Semaphore>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PinnedRelayTarget {
    connect_addrs: Vec<SocketAddr>,
    tls_host: String,
}

fn resolve_relay_tls_host(host: &str) -> anyhow::Result<String> {
    let tls_host = extract_host_from_network_target(host)
        .unwrap_or_else(|| host.trim().to_string())
        .trim()
        .trim_matches('[')
        .trim_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if tls_host.is_empty() {
        anyhow::bail!("SEC: 下游地址校验失败: relay host is empty");
    }

    Ok(tls_host)
}

fn resolve_relay_target(config: &DownstreamConfig) -> anyhow::Result<PinnedRelayTarget> {
    let connect_addrs = resolve_mail_relay_host(
        &config.host,
        config.port,
        DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES,
    )
    .map_err(|e| anyhow::anyhow!("SEC: 下游地址校验失败: {e}"))?;

    Ok(PinnedRelayTarget {
        connect_addrs,
        tls_host: resolve_relay_tls_host(&config.host)?,
    })
}

fn build_relay_tls(host: String, additional_roots: &str) -> anyhow::Result<TlsParameters> {
    let mut builder = TlsParameters::builder(host);
    if !additional_roots.is_empty() {
        let mut input = additional_roots.as_bytes();
        let mut found = false;
        while let Some((kind, der)) =
            from_buf(&mut input).map_err(|_| anyhow::anyhow!("Invalid PEM in MTA_RELAY_CA_PEM"))?
        {
            anyhow::ensure!(
                kind == SectionKind::Certificate,
                "MTA_RELAY_CA_PEM accepts only public certificates"
            );
            let cert = Certificate::from_der(der)
                .map_err(|_| anyhow::anyhow!("Invalid X.509 certificate in MTA_RELAY_CA_PEM"))?;
            builder = builder.add_root_certificate(cert);
            found = true;
        }
        anyhow::ensure!(found, "MTA_RELAY_CA_PEM contains no certificates");
    }
    Ok(builder.build()?)
}

#[derive(Debug)]
pub enum RelayResult {
    Accepted,
    /// (4xx)
    TempFail(String),
    /// (5xx)
    PermFail(String),
    /// At least one, but not all, RCPT commands permanently failed. No DATA
    /// was sent. Includes each RCPT reply code in original envelope order.
    RecipientConflict(String),

    ConnError(String),
    /// Message bytes may have reached the receiver without a definitive final response.
    DeliveryUncertain(String),
}

impl DownstreamRelay {
    pub async fn new(config: &DownstreamConfig) -> anyhow::Result<Self> {
        // Allow RFC1918 relay targets used by real deployments, but still reject
        // loopback/link-local/internal service endpoints and fail closed on DNS errors.
        let target = resolve_relay_target(config)?;

        // SEC: plaintext SMTP requires explicit opt-in via env var (defense-in-depth)
        if !config.starttls {
            let allow_plain = std::env::var("VIGILYX_ALLOW_PLAINTEXT_SMTP")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false);
            if !allow_plain {
                anyhow::bail!(
                    "SEC: 明文 SMTP 下游转发已禁用。如确需明文传输，请设置 VIGILYX_ALLOW_PLAINTEXT_SMTP=true"
                );
            }
            warn!(
                "Plaintext downstream SMTP enabled via VIGILYX_ALLOW_PLAINTEXT_SMTP — all relayed mail is unencrypted!"
            );
        }

        let tls = if config.starttls {
            let roots = match std::env::var("MTA_RELAY_CA_PEM") {
                Ok(value) => value,
                Err(std::env::VarError::NotPresent) => String::new(),
                Err(_) => anyhow::bail!("MTA_RELAY_CA_PEM must contain UTF-8 PEM text"),
            };
            Some(build_relay_tls(target.tls_host, &roots)?)
        } else {
            None
        };

        info!(
            downstream = ?target.connect_addrs,
            starttls = config.starttls,
            "Downstream relay initialized"
        );
        Ok(Self {
            connect_addrs: target.connect_addrs,
            tls,
            timeout: Duration::from_secs(u64::from(config.timeout_secs)),
            slots: Arc::clone(&DOWNSTREAM_RELAY_SLOTS),
        })
    }

    /// Deliver an EML using the SMTP envelope. A null sender is a bounce.
    pub async fn relay(
        &self,
        mail_from: Option<&str>,
        rcpt_to: &[String],
        raw_eml: &[u8],
    ) -> RelayResult {
        self.relay_from(mail_from, rcpt_to, raw_eml, None).await
    }

    /// Relay with an optional client address recorded in the prepended
    /// Received hop (None records `from unknown`).
    pub async fn relay_from(
        &self,
        mail_from: Option<&str>,
        rcpt_to: &[String],
        raw_eml: &[u8],
        client_ip: Option<&str>,
    ) -> RelayResult {
        self.relay_before(
            mail_from,
            rcpt_to,
            raw_eml,
            client_ip,
            Instant::now() + self.timeout,
        )
        .await
    }

    pub(crate) async fn relay_before(
        &self,
        mail_from: Option<&str>,
        rcpt_to: &[String],
        raw_eml: &[u8],
        client_ip: Option<&str>,
        deadline: Instant,
    ) -> RelayResult {
        let now = Instant::now();
        let deadline = deadline.min(now + self.timeout);
        if now >= deadline {
            return RelayResult::TempFail("Downstream relay deadline expired".into());
        }
        let admission_deadline = deadline.min(now + RELAY_ADMISSION_TIMEOUT);
        let _slot = match timeout_at(admission_deadline, self.slots.acquire()).await {
            Ok(Ok(slot)) => slot,
            _ => {
                return RelayResult::TempFail(
                    "Downstream relay capacity temporarily unavailable".into(),
                );
            }
        };

        let envelope = match build_envelope(mail_from, rcpt_to) {
            Ok(envelope) => envelope,
            Err(err) => {
                return RelayResult::PermFail(err);
            }
        };

        // SEC: stamp a local Received hop so the top of the chain is never
        // fully attacker-controlled (forensics + header IOC integrity).
        let received_header = build_received_header(client_ip);
        let mut connection = match timeout_at(deadline, self.connect()).await {
            Ok(Ok(connection)) => connection,
            Ok(Err(error)) => return RelayResult::ConnError(error.to_string()),
            Err(_) => {
                return RelayResult::ConnError("Timed out during downstream SMTP setup".into());
            }
        };

        match timeout_at(
            deadline,
            prepare_delivery(&mut connection, &envelope, raw_eml),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(result)) => return result,
            Err(_) => {
                return RelayResult::ConnError("Timed out before sending downstream DATA".into());
            }
        }

        if Instant::now() >= deadline {
            return RelayResult::ConnError("Timed out before sending downstream DATA".into());
        }

        // lettre adds the CRLF immediately preceding the terminating dot. It
        // completes our last line instead of adding a blank line to the mail.
        let payload = raw_eml.strip_suffix(b"\r\n").unwrap_or(raw_eml);
        let received_header = if raw_eml.is_empty() {
            received_header.trim_end_matches("\r\n")
        } else {
            &received_header
        };
        // lettre dot-stuffs each slice independently while retaining line
        // state across slices. Keep its encoding allocation bounded.
        let message = std::iter::once(received_header.as_bytes())
            .chain(payload.chunks(RELAY_BODY_CHUNK_BYTES));
        let result = match timeout_at(deadline, connection.message_iter(message)).await {
            Ok(Ok(response)) if response.has_code(250) => {
                info!(code = %response.code(), "Downstream accepted");
                RelayResult::Accepted
            }
            Ok(Ok(response)) => RelayResult::DeliveryUncertain(format!(
                "Unexpected response to message content: {}",
                response.code()
            )),
            Ok(Err(error)) if error.is_transient() || error.is_permanent() => {
                classify_smtp_error(error)
            }
            Ok(Err(error)) => RelayResult::DeliveryUncertain(error.to_string()),
            Err(_) => {
                RelayResult::DeliveryUncertain("Timed out after starting downstream DATA".into())
            }
        };

        // The acknowledgement already determines the outcome. A slow or
        // missing response to QUIT must never make a delivery look uncertain.
        if matches!(result, RelayResult::Accepted) {
            let quit_deadline = deadline.min(Instant::now() + Duration::from_millis(100));
            let _ = timeout_at(quit_deadline, connection.quit()).await;
        }
        result
    }

    async fn connect(&self) -> Result<AsyncSmtpConnection, SmtpError> {
        let hello = ClientId::default();
        // Connect only to addresses which passed validation at startup. Give
        // every address a chance within the transaction's overall deadline.
        let address_count = u32::try_from(self.connect_addrs.len())
            .unwrap_or(u32::MAX)
            .max(1);
        let connect_timeout = self.timeout / address_count;
        let mut connection = AsyncSmtpConnection::connect_tokio1(
            self.connect_addrs.as_slice(),
            Some(connect_timeout),
            &hello,
            None,
            None,
        )
        .await?;
        if let Some(tls) = self.tls.as_ref() {
            connection.starttls(tls.clone(), &hello).await?;
        }
        Ok(connection)
    }
}

fn classify_smtp_error(error: SmtpError) -> RelayResult {
    let detail = error.to_string();
    if error.status().map(u16::from) == Some(421) {
        RelayResult::ConnError(detail)
    } else if error.is_transient() {
        RelayResult::TempFail(detail)
    } else if error.is_permanent() {
        RelayResult::PermFail(detail)
    } else {
        RelayResult::ConnError(detail)
    }
}

fn expect_reply(reply: Result<Response, SmtpError>, codes: &[u16]) -> Result<(), RelayResult> {
    let response = reply.map_err(classify_smtp_error)?;
    if codes.contains(&u16::from(response.code())) {
        return Ok(());
    }
    Err(RelayResult::ConnError(format!(
        "Unexpected downstream SMTP response: {}",
        response.code()
    )))
}

async fn prepare_delivery(
    connection: &mut AsyncSmtpConnection,
    envelope: &Envelope,
    message: &[u8],
) -> Result<(), RelayResult> {
    let mut options = Vec::new();
    if !message.is_ascii() {
        if !connection
            .server_info()
            .supports_feature(Extension::EightBitMime)
        {
            return Err(RelayResult::PermFail(
                "Downstream does not support 8BITMIME".into(),
            ));
        }
        options.push(MailParameter::Body(MailBodyParameter::EightBitMime));
    }

    expect_reply(
        connection
            .command(Mail::new(envelope.from().cloned(), options))
            .await,
        &[250],
    )?;
    // SMTP has one DATA result, so do not make a partial delivery that the
    // upstream would retry for all recipients after a negative result.
    let mut codes = Vec::with_capacity(envelope.to().len());
    let mut first_failure = None;
    for recipient in envelope.to() {
        let code = match connection
            .command(Rcpt::new(recipient.clone(), Vec::new()))
            .await
        {
            Ok(reply) if matches!(u16::from(reply.code()), 250..=252) => u16::from(reply.code()),
            Ok(reply) => {
                return Err(RelayResult::ConnError(format!(
                    "Unexpected downstream RCPT response: {}",
                    reply.code()
                )));
            }
            Err(error) => {
                let code = error.status().map(u16::from);
                match code {
                    Some(code @ 400..=599) if code != 421 => {
                        first_failure.get_or_insert_with(|| classify_smtp_error(error));
                        code
                    }
                    _ => return Err(classify_smtp_error(error)),
                }
            }
        };
        codes.push(code);
    }
    if let Some(failure) = first_failure {
        let permanent = codes.iter().filter(|code| **code >= 500).count();
        if permanent != 0 && permanent != codes.len() {
            return Err(RelayResult::RecipientConflict(format!(
                "Downstream RCPT responses in envelope order: {codes:?}. No DATA was sent. Correct downstream recipient routing before release."
            )));
        }
        return Err(failure);
    }
    expect_reply(connection.command(Data).await, &[354])
}

/// Maximum length of the client address token embedded in the Received header.
const RECEIVED_FROM_MAX_CHARS: usize = 64;

/// Build the local `Received` hop prepended to every relayed message.
///
/// Without this hop the entire Received chain of a relayed message is
/// attacker-controlled, which both poisons header-based IOC extraction and
/// destroys forensic traceability of the hop through this MTA.
fn build_received_header(client_ip: Option<&str>) -> String {
    let from = client_ip
        .map(|ip| {
            // SEC: truncate at the first CR/LF so a hostile client address
            // can never inject extra headers through the Received hop.
            ip.split(['\r', '\n'])
                .next()
                .unwrap_or("")
                .chars()
                .take(RECEIVED_FROM_MAX_CHARS)
                .collect::<String>()
        })
        .filter(|ip| !ip.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    format!(
        "Received: from {from} by vigilyx-mta with ESMTP id {}; {}\r\n",
        Uuid::new_v4(),
        Utc::now().to_rfc2822()
    )
}

/// Prepend the local Received hop at the top of the raw message. The original
/// header block and the head/body separator stay untouched.
#[cfg(test)]
fn prepend_received_header(raw_eml: &[u8], client_ip: Option<&str>) -> Vec<u8> {
    let header = build_received_header(client_ip);
    let mut out = Vec::with_capacity(raw_eml.len() + header.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(raw_eml);
    out
}

fn build_envelope(mail_from: Option<&str>, rcpt_to: &[String]) -> Result<Envelope, String> {
    let from = match mail_from {
        Some(raw) => {
            if !is_valid_envelope_address(raw) {
                return Err("Invalid MAIL FROM: invalid address syntax".into());
            }
            match raw.parse::<Address>() {
                Ok(addr) => Some(addr),
                Err(e) => return Err(format!("Invalid MAIL FROM: {e}")),
            }
        }
        None => None,
    };

    let mut to = Vec::with_capacity(rcpt_to.len());
    for raw in rcpt_to {
        if !is_valid_envelope_address(raw) {
            return Err(format!("Invalid RCPT TO '{raw}': invalid address syntax"));
        }
        match raw.parse::<Address>() {
            Ok(addr) => to.push(addr),
            Err(e) => return Err(format!("Invalid RCPT TO '{raw}': {e}")),
        }
    }

    if to.is_empty() {
        return Err("No valid recipients".into());
    }

    Envelope::new(from, to).map_err(|e| format!("Invalid envelope: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufStream};
    use tokio::net::TcpListener;

    #[test]
    fn invalid_configured_relay_trust_is_rejected() {
        for invalid in [
            "missing certificate",
            "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----",
            "-----BEGIN CERTIFICATE-----\ninvalid base64!\n-----END CERTIFICATE-----",
        ] {
            assert!(build_relay_tls("smtp.example.test".into(), invalid).is_err());
        }
    }

    async fn local_relay(timeout: Duration) -> (DownstreamRelay, TcpListener) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let relay = DownstreamRelay {
            connect_addrs: vec![listener.local_addr().unwrap()],
            tls: None,
            timeout,
            slots: Arc::new(Semaphore::new(MAX_ACTIVE_DOWNSTREAM_RELAYS)),
        };
        (relay, listener)
    }

    async fn read_line(peer: &mut BufStream<tokio::net::TcpStream>) -> Vec<u8> {
        let mut line = Vec::new();
        peer.read_until(b'\n', &mut line).await.unwrap();
        line
    }

    #[tokio::test]
    async fn recipient_outcomes_apply_to_the_whole_envelope_before_data() {
        for (codes, expected) in [
            ([250, 550, 251], "held"),
            ([550, 450, 550], "held"),
            ([550, 551, 550], "permanent"),
            ([250, 450, 251], "temporary"),
        ] {
            let (relay, listener) = local_relay(Duration::from_secs(3)).await;
            let peer = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut peer = BufStream::new(stream);
                peer.write_all(b"220 test ESMTP\r\n").await.unwrap();
                peer.flush().await.unwrap();
                assert!(read_line(&mut peer).await.starts_with(b"EHLO "));
                peer.write_all(b"250 test\r\n").await.unwrap();
                peer.flush().await.unwrap();
                assert_eq!(read_line(&mut peer).await, b"MAIL FROM:<>\r\n");
                peer.write_all(b"250 sender accepted\r\n").await.unwrap();
                for (i, code) in codes.into_iter().enumerate() {
                    peer.flush().await.unwrap();
                    assert_eq!(
                        read_line(&mut peer).await,
                        format!("RCPT TO:<dept{i}@example.test>\r\n").as_bytes()
                    );
                    peer.write_all(format!("{code} recipient result\r\n").as_bytes())
                        .await
                        .unwrap();
                }
                peer.flush().await.unwrap();
                assert!(
                    read_line(&mut peer).await.is_empty(),
                    "no DATA on mixed refusal"
                );
            });
            let recipients = (0..3)
                .map(|i| format!("dept{i}@example.test"))
                .collect::<Vec<_>>();
            let outcome = relay
                .relay(
                    None,
                    &recipients,
                    b"Subject: Inventory\r\n\r\nOffice supplies\r\n",
                )
                .await;
            match (expected, outcome) {
                ("held", RelayResult::RecipientConflict(detail)) => {
                    assert!(detail.contains(&format!("{codes:?}")))
                }
                ("permanent", RelayResult::PermFail(_))
                | ("temporary", RelayResult::TempFail(_)) => {}
                (expected, actual) => panic!("expected {expected}, received {actual:?}"),
            }
            peer.await.unwrap();
        }
    }

    async fn receive_message(listener: TcpListener, final_reply: Option<&[u8]>) -> Vec<u8> {
        let (stream, _) = listener.accept().await.unwrap();
        let mut peer = BufStream::new(stream);
        peer.write_all(b"220 downstream.example ESMTP\r\n")
            .await
            .unwrap();
        peer.flush().await.unwrap();
        assert!(read_line(&mut peer).await.starts_with(b"EHLO "));
        peer.write_all(b"250 downstream.example\r\n").await.unwrap();
        peer.flush().await.unwrap();
        assert_eq!(read_line(&mut peer).await, b"MAIL FROM:<>\r\n");
        peer.write_all(b"250 sender accepted\r\n").await.unwrap();
        peer.flush().await.unwrap();
        assert_eq!(
            read_line(&mut peer).await,
            b"RCPT TO:<receiver@example.test>\r\n"
        );
        peer.write_all(b"250 recipient accepted\r\n").await.unwrap();
        peer.flush().await.unwrap();
        assert_eq!(read_line(&mut peer).await, b"DATA\r\n");
        peer.write_all(b"354 send message\r\n").await.unwrap();
        peer.flush().await.unwrap();
        let mut message = Vec::new();
        loop {
            let line = read_line(&mut peer).await;
            if line == b".\r\n" {
                break;
            }
            assert!(
                !line.is_empty(),
                "SMTP body ended before the terminating dot"
            );
            message.extend_from_slice(line.strip_prefix(b"..").map_or(&line, |_| &line[1..]));
        }
        if let Some(final_reply) = final_reply {
            peer.write_all(final_reply).await.unwrap();
            peer.flush().await.unwrap();
        }
        if read_line(&mut peer).await == b"QUIT\r\n" {
            peer.write_all(b"221 closing connection\r\n").await.unwrap();
            peer.flush().await.unwrap();
        }
        message
    }

    #[tokio::test]
    async fn smtp_data_classifies_the_receiver_response_and_preserves_message_bytes() {
        let mut raw = b"From: sender@example.test\r\nTo: receiver@example.test\r\n\r\n".to_vec();
        while raw.len() < RELAY_BODY_CHUNK_BYTES - 128 {
            raw.extend_from_slice(b"Normal message body text.\r\n");
        }
        // Place CR and LF in different codec slices immediately before a dot line.
        raw.resize(RELAY_BODY_CHUNK_BYTES - 1, b'x');
        raw.extend_from_slice(b"\r\n.dot line\r\n");
        for (reply_code, smtp_reply) in [
            (250, b"250 message accepted\r\n".as_slice()),
            (421, b"421 service shutting down\r\n".as_slice()),
            (450, b"450 mailbox busy\r\n".as_slice()),
            (550, b"550 mailbox unavailable\r\n".as_slice()),
        ] {
            let (relay, listener) = local_relay(Duration::from_secs(3)).await;
            let peer = tokio::spawn(receive_message(listener, Some(smtp_reply)));
            let reply = relay
                .relay(None, &["receiver@example.test".into()], &raw)
                .await;
            assert!(
                matches!(
                    (&reply, reply_code),
                    (RelayResult::Accepted, 250)
                        | (RelayResult::ConnError(_), 421)
                        | (RelayResult::TempFail(_), 450)
                        | (RelayResult::PermFail(_), 550)
                ),
                "{reply:?} for {reply_code}",
            );
            let message = peer.await.unwrap();
            let boundary = message
                .windows(2)
                .position(|bytes| bytes == b"\r\n")
                .unwrap();
            assert!(message.starts_with(b"Received: "));
            assert_eq!(&message[boundary + 2..], raw.as_slice());
        }
    }

    #[tokio::test]
    async fn tries_the_next_pinned_address_when_tcp_connect_is_refused() {
        let (mut relay, listener) = local_relay(Duration::from_secs(3)).await;
        let non_listening = tokio::net::TcpSocket::new_v4().unwrap();
        non_listening.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        relay
            .connect_addrs
            .insert(0, non_listening.local_addr().unwrap());

        let peer = tokio::spawn(receive_message(listener, Some(b"250 accepted\r\n")));
        let reply = relay
            .relay(
                None,
                &["receiver@example.test".into()],
                b"Subject: Test\r\n\r\nHello\r\n",
            )
            .await;
        assert!(matches!(reply, RelayResult::Accepted), "{reply:?}");
        assert!(peer.await.unwrap().ends_with(b"Hello\r\n"));
    }

    #[tokio::test]
    async fn a_legacy_hop_cannot_receive_an_unnegotiated_8bit_body() {
        let (relay, listener) = local_relay(Duration::from_secs(3)).await;
        let peer = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut peer = BufStream::new(stream);
            peer.write_all(b"220 downstream.example ESMTP\r\n")
                .await
                .unwrap();
            peer.flush().await.unwrap();
            assert!(read_line(&mut peer).await.starts_with(b"EHLO "));
            peer.write_all(b"250 downstream.example\r\n").await.unwrap();
            peer.flush().await.unwrap();
            assert!(
                read_line(&mut peer).await.is_empty(),
                "no SMTP envelope should be sent"
            );
        });
        let reply = relay
            .relay(
                None,
                &["receiver@example.test".into()],
                "Subject: Test\r\n\r\n正常邮件\r\n".as_bytes(),
            )
            .await;
        assert!(matches!(reply, RelayResult::PermFail(detail) if detail.contains("8BITMIME")));
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn downstream_greeting_timeout_is_bounded_before_any_message_can_be_sent() {
        let (relay, listener) = local_relay(Duration::from_millis(150)).await;
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut byte = [0; 1];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
        });

        let reply = tokio::time::timeout(
            Duration::from_secs(2),
            relay.relay(None, &["receiver@example.test".into()], b"Hello"),
        )
        .await
        .expect("relay must have its own greeting deadline");
        assert!(matches!(reply, RelayResult::ConnError(_)), "{reply:?}");
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn saturated_relay_defers_without_opening_another_connection() {
        let (mut relay, listener) = local_relay(Duration::from_millis(150)).await;
        relay.slots = Arc::new(Semaphore::new(1));
        let hold = Arc::clone(&relay.slots).acquire_owned().await.unwrap();

        let reply = relay
            .relay(
                None,
                &["receiver@example.test".into()],
                b"Subject: Test\r\n\r\nHello\r\n",
            )
            .await;
        assert!(matches!(reply, RelayResult::TempFail(detail) if detail.contains("capacity")));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(hold);
        assert_eq!(relay.slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn missing_data_acknowledgement_reports_an_uncertain_delivery() {
        let (relay, listener) = local_relay(Duration::from_millis(500)).await;
        let peer = tokio::spawn(receive_message(listener, None));
        let reply = relay
            .relay(
                None,
                &["receiver@example.test".into()],
                b"Subject: Test\r\n\r\nHello\r\n",
            )
            .await;
        assert!(
            matches!(reply, RelayResult::DeliveryUncertain(_)),
            "{reply:?}"
        );
        assert!(peer.await.unwrap().ends_with(b"Hello\r\n"));
    }

    #[test]
    fn test_prepend_received_header_places_local_hop_first() {
        // PoC: before this fix the topmost Received header of a relayed
        // message was fully attacker-controlled; after the fix the first
        // line is always this MTA's own hop.
        let raw = b"Received: from attacker.example by evil\r\nFrom: a@b.c\r\n\r\nbody";
        let out = prepend_received_header(raw, Some("203.0.113.9"));
        let text = String::from_utf8(out).expect("header prepend keeps utf8");

        assert!(
            text.starts_with("Received: from 203.0.113.9 by vigilyx-mta with ESMTP id "),
            "local hop must be the first line, got: {}",
            text.get(..80).unwrap_or(text.as_str())
        );
        // The attacker-supplied hop is demoted, not removed.
        assert!(text.contains("\r\nReceived: from attacker.example by evil\r\n"));
        // The original head/body separator is preserved.
        assert!(text.ends_with("\r\n\r\nbody"));
    }

    #[test]
    fn test_prepend_received_header_unknown_client() {
        let out = prepend_received_header(b"From: a@b.c\r\n\r\nbody", None);
        let text = String::from_utf8(out).expect("utf8");

        assert!(text.starts_with("Received: from unknown by vigilyx-mta with ESMTP id "));
    }

    #[test]
    fn test_prepend_received_header_sanitizes_crlf_in_client_ip() {
        // A hostile client address must not be able to inject extra headers.
        let out = prepend_received_header(
            b"From: a@b.c\r\n\r\nbody",
            Some("10.0.0.1\r\nX-Injected: yes"),
        );
        let text = String::from_utf8(out).expect("utf8");

        assert!(text.starts_with("Received: from 10.0.0.1 by vigilyx-mta"));
        assert!(!text.contains("X-Injected"));
    }

    #[test]
    fn test_prepend_received_header_preserves_empty_message() {
        let out = prepend_received_header(b"", Some("10.0.0.1"));
        let text = String::from_utf8(out).expect("utf8");

        assert!(text.starts_with("Received: from 10.0.0.1 by vigilyx-mta"));
        assert!(text.ends_with("\r\n"));
    }

    #[test]
    fn test_build_envelope_rejects_invalid_mail_from() {
        let err = build_envelope(Some("user@bad_domain"), &["rcpt@test.com".into()])
            .expect_err("invalid MAIL FROM should fail");
        assert!(err.contains("Invalid MAIL FROM"));
    }

    #[test]
    fn test_build_envelope_rejects_invalid_rcpt() {
        let err = build_envelope(Some("sender@test.com"), &["bad rcpt".into()])
            .expect_err("invalid RCPT TO should fail");
        assert!(err.contains("Invalid RCPT TO"));
    }

    #[test]
    fn test_build_envelope_rejects_injected_rcpt() {
        let err = build_envelope(
            Some("sender@test.com"),
            &["victim@test.com\r\nDATA\r\n".into()],
        )
        .expect_err("CRLF-injected RCPT TO should fail");

        assert!(err.contains("Invalid RCPT TO"));
    }

    #[test]
    fn test_build_envelope_accepts_null_sender_and_multiple_recipients() {
        let envelope = build_envelope(None, &["first@test.com".into(), "second@test.com".into()])
            .expect("bounce/null sender with valid recipients should be accepted");

        assert!(envelope.from().is_none());
        assert_eq!(envelope.to().len(), 2);
    }

    #[test]
    fn test_build_envelope_preserves_recipient_order() {
        let envelope = build_envelope(
            Some("sender@test.com"),
            &[
                "first@test.com".into(),
                "second@test.com".into(),
                "third@test.com".into(),
            ],
        )
        .expect("valid recipients should be accepted");

        let to = envelope
            .to()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            to,
            vec!["first@test.com", "second@test.com", "third@test.com"]
        );
    }

    #[test]
    fn test_build_envelope_rejects_empty_recipient_list() {
        let err = build_envelope(Some("sender@test.com"), &[])
            .expect_err("empty recipient list should fail");

        assert!(err.contains("No valid recipients"));
    }

    #[test]
    fn test_resolve_relay_tls_host_normalizes_case_and_trailing_dot() {
        let tls_host =
            resolve_relay_tls_host("Mail.Example.COM.").expect("hostname should normalize");

        assert_eq!(tls_host, "mail.example.com");
    }

    #[test]
    fn test_resolve_relay_tls_host_strips_scheme_port_and_path() {
        let tls_host = resolve_relay_tls_host("smtp://Mail.Example.COM:2525/relay")
            .expect("network target should normalize");

        assert_eq!(tls_host, "mail.example.com");
    }

    #[test]
    fn test_resolve_relay_tls_host_strips_ipv6_brackets_and_port() {
        let tls_host =
            resolve_relay_tls_host("[2001:db8::25]:2525").expect("IPv6 target should normalize");

        assert_eq!(tls_host, "2001:db8::25");
    }

    #[test]
    fn test_validate_rejects_empty_host() {
        assert!(validate_mail_relay_host("", DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES).is_err());
    }

    #[test]
    fn test_validate_rejects_localhost() {
        assert!(
            validate_mail_relay_host("localhost", DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES).is_err()
        );
    }

    #[test]
    fn test_validate_rejects_redis() {
        assert!(validate_mail_relay_host("redis", DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES).is_err());
    }

    #[test]
    fn test_validate_rejects_metadata_service() {
        assert!(
            validate_mail_relay_host(
                "metadata.google.internal",
                DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES
            )
            .is_err()
        );
    }

    #[test]
    fn test_validate_allows_public_hostname() {
        assert!(
            validate_mail_relay_host("mail.example.com", DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES)
                .is_ok()
        );
    }

    #[test]
    fn test_validate_allows_private_ipv4_relay() {
        assert!(
            validate_mail_relay_host("10.0.0.33", DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES).is_ok()
        );
    }

    #[test]
    fn test_validate_rejects_link_local_ipv4() {
        assert!(
            validate_mail_relay_host("169.254.169.254", DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES)
                .is_err()
        );
    }

    #[test]
    fn test_validate_rejects_urls() {
        assert!(
            validate_mail_relay_host(
                "http://mail.example.com",
                DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES
            )
            .is_err()
        );
    }

    #[test]
    fn test_resolve_relay_target_uses_private_ipv4_socket_addr() {
        let config = DownstreamConfig {
            host: "10.0.0.33".into(),
            port: 2525,
            starttls: true,
            timeout_secs: 30,
        };

        let target = resolve_relay_target(&config).expect("private relay IP should be allowed");
        assert_eq!(
            target.connect_addrs,
            vec!["10.0.0.33:2525".parse().expect("valid socket addr")]
        );
        assert_eq!(target.tls_host, "10.0.0.33");
    }

    #[test]
    fn test_resolve_relay_target_rejects_localhost_with_trailing_dot() {
        let config = DownstreamConfig {
            host: "localhost.".into(),
            port: 25,
            starttls: true,
            timeout_secs: 30,
        };

        let err = resolve_relay_target(&config).expect_err("localhost must be rejected");
        assert!(err.to_string().contains("SEC: 下游地址校验失败"));
    }
}
