//! TLS upstream for isolated scheduler labs. It accepts synthetic logins without checking credentials.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use openssl::ssl::{Ssl, SslContextBuilder, SslFiletype, SslMethod, SslVersion};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_openssl::SslStream;
use tokio_util::sync::CancellationToken;

use tacacsrs_networking::{PacketReadResult, PacketReader, PacketWriteResult, PacketWriter};
use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
use tacacsrs_protocol::enumerations::TacacsFlags;
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_protocol::proxy_session::ProxySessionState;

mod response;
#[cfg(test)]
mod tests;

const PROMPT_IDLE: Duration = Duration::from_secs(120);
const DRAIN_GRACE: Duration = Duration::from_secs(120);

#[derive(Clone, Copy)]
struct Profile {
    processing: NonZeroUsize,
    sessions: NonZeroUsize,
    delay_ms: u32,
    jitter_ms: u32,
}

impl Profile {
    fn load() -> Result<Self> {
        let value =
            |name, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_owned());
        let profile = Self {
            processing: value("LAB_PROCESSING", "1000").parse()?,
            sessions: value("LAB_SESSIONS", "4096").parse()?,
            delay_ms: value("LAB_DELAY_MS", "1").parse()?,
            jitter_ms: value("LAB_JITTER_MS", "0").parse()?,
        };
        ensure!(profile.jitter_ms <= profile.delay_ms, "jitter exceeds delay");
        Ok(profile)
    }

    fn delay(self, seed: &mut u64) -> Duration {
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let variation = (*seed >> 32) % (2 * u64::from(self.jitter_ms) + 1);
        Duration::from_millis(u64::from(self.delay_ms - self.jitter_ms) + variation)
    }
}

struct Completion {
    packet: Packet,
    prompt: Option<response::Prompt>,
}

enum Admission {
    Process(Completion),
    Reject(Packet),
    Abort,
}

#[derive(Default)]
struct Counters {
    processed: u64,
    rejected: u64,
    peak_processing: usize,
    peak_sessions: usize,
    pauses: u64,
    paused: Duration,
}

impl Drop for Counters {
    fn drop(&mut self) {
        if self.processed + self.rejected > 0 {
            eprintln!(
                "processed={} rejected={} peak_processing={} peak_sessions={} pauses={} paused_us={}",
                self.processed, self.rejected, self.peak_processing, self.peak_sessions,
                self.pauses, self.paused.as_micros()
            );
        }
    }
}

#[derive(Default)]
struct Connection {
    multiplex: Option<bool>,
    processing: HashSet<u32>,
    pending: BTreeMap<(Instant, u32), Completion>,
    parked: HashMap<u32, (Instant, response::Prompt)>,
    expiry: BTreeSet<(Instant, u32)>,
}

impl Connection {
    fn expire(&mut self, now: Instant) {
        while let Some(&(at, id)) = self.expiry.first() {
            if at > now {
                break;
            }
            self.expiry.pop_first();
            self.parked.remove(&id);
        }
    }

    fn admit(&mut self, request: &Packet, limit: usize, draining: bool) -> Result<Admission> {
        let header = request.header();
        let id = header.session_id;
        let multiplex = *self.multiplex.get_or_insert_with(|| {
            header
                .flags
                .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG)
        });
        ensure!(!self.processing.contains(&id), "request already processing");
        let (mut state, status) = if header.seq_no == 1 {
            let state = ProxySessionState::start(request)?;
            ensure!(!self.parked.contains_key(&id), "duplicate login");
            if draining || self.processing.len() + self.parked.len() >= limit {
                return Ok(Admission::Reject(response::error(request, multiplex)?));
            }
            (state, response::initial_status(request)?)
        } else {
            let Some((expiry, mut prompt)) = self.parked.remove(&id) else {
                if AuthenticationContinue::is_abort(header, request.body()) {
                    return Ok(Admission::Abort);
                }
                return Ok(Admission::Reject(response::error(request, multiplex)?));
            };
            self.expiry.remove(&(expiry, id));
            if prompt.state.on_continue(request)?.is_abort {
                return Ok(Admission::Abort);
            }
            (prompt.state, prompt.next_status())
        };
        let packet = response::packet(request, multiplex, status)?;
        let terminal = state.on_reply(&packet)?.is_terminal();
        self.processing.insert(id);
        Ok(Admission::Process(Completion {
            packet,
            prompt: (!terminal).then_some(response::Prompt { state, status }),
        }))
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.pending
            .keys()
            .next()
            .into_iter()
            .chain(self.expiry.first())
            .map(|&(at, _)| at)
            .min()
    }
}

async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    profile: Profile,
    draining: CancellationToken,
    seed: u64,
) -> Result<()> {
    let (input, mut output) = tokio::io::split(stream);
    // A slow client may block its writer, but it cannot buffer unlimited replies.
    let (replies, mut completed) = mpsc::channel::<Packet>(profile.sessions.get().min(4096));
    let write = async move {
        let writer = PacketWriter::new(None);
        while let Some(packet) = completed.recv().await {
            ensure!(
                matches!(
                    writer.write_packet(&mut output, packet).await,
                    PacketWriteResult::Success
                ),
                "reply write failed"
            );
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(process(input, profile, draining, seed, replies), write)?;
    Ok(())
}

async fn process(
    mut input: impl AsyncRead + Unpin,
    profile: Profile,
    draining: CancellationToken,
    mut seed: u64,
    replies: mpsc::Sender<Packet>,
) -> Result<()> {
    let reader = PacketReader::new(None);
    let mut conn = Connection::default();
    let mut counts = Counters::default();
    let mut paused_at = None;
    loop {
        // Timer events must not discard a partially read TACACS+ frame.
        let read = reader.read_packet(&mut input);
        tokio::pin!(read);
        loop {
            let now = Instant::now();
            conn.expire(now);
            let next = conn.next_deadline();
            let can_read = conn.processing.len() < profile.processing.get()
                && (conn.processing.is_empty() || conn.multiplex == Some(true));
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(next.unwrap_or(now)), if next.is_some() => {
                    if conn.pending.keys().next().is_none_or(|&(at, _)| at > Instant::now()) { continue; }
                    let Some(((_, id), done)) = conn.pending.pop_first() else { continue };
                    conn.processing.remove(&id);
                    if let Some(since) = paused_at.take() {
                        counts.paused += Instant::now().duration_since(since);
                    }
                    counts.processed += 1;
                    replies.send(done.packet).await?;
                    if let Some(prompt) = done.prompt {
                        let expires = Instant::now() + PROMPT_IDLE;
                        conn.parked.insert(id, (expires, prompt));
                        conn.expiry.insert((expires, id));
                    } else if conn.multiplex == Some(false) {
                        return Ok(());
                    }
                }
                result = &mut read, if can_read => {
                    let PacketReadResult::Success(request) = result else { return Ok(()) };
                    conn.expire(Instant::now());
                    let id = request.header().session_id;
                    match conn.admit(&request, profile.sessions.get(), draining.is_cancelled())? {
                        Admission::Process(done) => {
                            conn.pending.insert((Instant::now() + profile.delay(&mut seed), id), done);
                            let active = conn.processing.len();
                            counts.peak_processing = counts.peak_processing.max(active);
                            counts.peak_sessions = counts.peak_sessions.max(active + conn.parked.len());
                            if active == profile.processing.get() {
                                counts.pauses += 1;
                                paused_at = Some(Instant::now());
                            }
                        }
                        Admission::Reject(packet) => {
                            counts.rejected += 1;
                            replies.send(packet).await?;
                            if conn.multiplex == Some(false) { return Ok(()) }
                        }
                        Admission::Abort if conn.multiplex == Some(false) => return Ok(()),
                        Admission::Abort => {}
                    }
                    break;
                }
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let profile = Profile::load()?;
    let mut tls = SslContextBuilder::new(SslMethod::tls_server())?;
    tls.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    tls.set_certificate_file("/usr/local/etc/certificates/server.crt", SslFiletype::PEM)?;
    tls.set_private_key_file("/usr/local/etc/certificates/server.key", SslFiletype::PEM)?;
    tls.check_private_key()?;
    let tls = tls.build();
    let listener = TcpListener::bind("0.0.0.0:4449").await?;
    let draining = CancellationToken::new();
    let mut serial = 0_u64;
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let shutdown = async {
        #[cfg(unix)]
        term.recv().await;
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await?;
        draining.cancel();
        tokio::time::sleep(DRAIN_GRACE).await;
        Ok(())
    };
    tokio::pin!(shutdown);
    loop {
        let (socket, _) = tokio::select! {
            result = &mut shutdown => return result,
            accepted = listener.accept() => accepted.context("accept lab connection")?,
        };
        socket.set_nodelay(true)?;
        let mut stream = SslStream::new(Ssl::new(&tls)?, socket)?;
        let drain = draining.clone();
        serial = serial.wrapping_add(1);
        tokio::spawn(async move {
            if Pin::new(&mut stream).accept().await.is_ok() {
                if let Err(error) = serve(stream, profile, drain, serial).await {
                    eprintln!("lab connection {serial}: {error}");
                }
            }
        });
    }
}
