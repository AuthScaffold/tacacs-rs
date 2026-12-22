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
    paused_since: Option<Instant>,
}

impl Counters {
    /// Records peak usage after an admission. Reads pause when the processing limit is full.
    fn admitted(&mut self, processing: usize, sessions: usize, processing_limit: usize) {
        self.peak_processing = self.peak_processing.max(processing);
        self.peak_sessions = self.peak_sessions.max(sessions);
        if processing == processing_limit {
            self.pauses += 1;
            self.paused_since = Some(Instant::now());
        }
    }

    /// Records a finished request. The first completion after a pause ends that pause.
    fn completed(&mut self) {
        if let Some(since) = self.paused_since.take() {
            self.paused += Instant::now().duration_since(since);
        }
        self.processed += 1;
    }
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

/// Session state for one client connection.
///
/// An admitted request is processing: its session ID is in `processing`, and its reply waits in
/// `pending` until the simulated service delay ends. If that reply asks the client for more
/// input, the session then moves to `parked` until the client continues or `PROMPT_IDLE`
/// expires. Both processing and parked sessions count toward the session limit.
#[derive(Default)]
struct Connection {
    counts: Counters,
    multiplex: Option<bool>,
    processing: HashSet<u32>,
    pending: BTreeMap<(Instant, u32), Completion>,
    parked: HashMap<u32, (Instant, response::Prompt)>,
    expiry: BTreeSet<(Instant, u32)>,
}

impl Connection {
    fn active_sessions(&self) -> usize {
        self.processing.len() + self.parked.len()
    }

    fn reject(&mut self, request: &Packet, multiplex: bool) -> Result<Admission> {
        let packet = response::error(request, multiplex)?;
        self.counts.rejected += 1;
        Ok(Admission::Reject(packet))
    }

    /// Returns `true` when the first request did not negotiate single-connect mode.
    fn single_session(&self) -> bool {
        self.multiplex == Some(false)
    }

    /// Returns `true` when the connection can accept another request without exceeding
    /// `limit` processing sessions. A connection without single-connect mode processes one
    /// request at a time.
    fn can_read(&self, limit: usize) -> bool {
        self.processing.len() < limit
            && (self.processing.is_empty() || self.multiplex == Some(true))
    }

    fn park(&mut self, id: u32, prompt: response::Prompt, now: Instant) {
        let expires = now + PROMPT_IDLE;
        self.parked.insert(id, (expires, prompt));
        self.expiry.insert((expires, id));
    }

    fn unpark(&mut self, id: u32) -> Option<response::Prompt> {
        let (expires, prompt) = self.parked.remove(&id)?;
        self.expiry.remove(&(expires, id));
        Some(prompt)
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(at, id)) = self.expiry.first() {
            if at > now {
                break;
            }
            self.expiry.pop_first();
            self.parked.remove(&id);
        }
    }

    /// Checks whether a request can start processing and creates its reply.
    ///
    /// A start request takes a new session slot. A continuation resumes its parked prompt. The
    /// caller passes an accepted request to [`Connection::start`].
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
            if draining || self.active_sessions() >= limit {
                return self.reject(request, multiplex);
            }
            (state, response::initial_status(request)?)
        } else {
            let Some(mut prompt) = self.unpark(id) else {
                if AuthenticationContinue::is_abort(header, request.body()) {
                    return Ok(Admission::Abort);
                }
                return self.reject(request, multiplex);
            };
            if prompt.state.on_continue(request)?.is_abort {
                return Ok(Admission::Abort);
            }
            (prompt.state, prompt.next_status())
        };
        let packet = response::reply(request, multiplex, status)?;
        let terminal = state.on_reply(&packet)?.is_terminal();
        Ok(Admission::Process(Completion {
            packet,
            prompt: (!terminal).then_some(response::Prompt { state, status }),
        }))
    }

    /// Marks a session as processing until its reply is ready at `ready_at`.
    fn start(
        &mut self,
        id: u32,
        ready_at: Instant,
        completion: Completion,
        processing_limit: usize,
    ) {
        self.processing.insert(id);
        self.pending.insert((ready_at, id), completion);
        self.counts
            .admitted(self.processing.len(), self.active_sessions(), processing_limit);
    }

    /// Removes the earliest reply whose service delay ended at or before `now`.
    fn finish_due(&mut self, now: Instant) -> Option<(u32, Completion)> {
        let entry = self
            .pending
            .first_entry()
            .filter(|entry| entry.key().0 <= now)?;
        let ((_, id), completion) = entry.remove_entry();
        self.processing.remove(&id);
        self.counts.completed();
        Some((id, completion))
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
    loop {
        // Keep one read future across timer events so that a timer does not discard a
        // partially read TACACS+ frame.
        let read = reader.read_packet(&mut input);
        tokio::pin!(read);
        loop {
            let now = Instant::now();
            conn.expire(now);
            let next = conn.next_deadline();
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(next.unwrap_or(now)), if next.is_some() => {
                    // The deadline can be a prompt expiry instead of a reply.
                    let Some((id, done)) = conn.finish_due(Instant::now()) else { continue };
                    replies.send(done.packet).await?;
                    if let Some(prompt) = done.prompt {
                        conn.park(id, prompt, Instant::now());
                    } else if conn.single_session() {
                        return Ok(());
                    }
                }
                result = &mut read, if conn.can_read(profile.processing.get()) => {
                    let PacketReadResult::Success(request) = result else { return Ok(()) };
                    conn.expire(Instant::now());
                    let id = request.header().session_id;
                    match conn.admit(&request, profile.sessions.get(), draining.is_cancelled())? {
                        Admission::Process(done) => {
                            conn.start(id, Instant::now() + profile.delay(&mut seed), done, profile.processing.get());
                        }
                        Admission::Reject(packet) => {
                            replies.send(packet).await?;
                            if conn.single_session() { return Ok(()) }
                        }
                        Admission::Abort if conn.single_session() => return Ok(()),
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
    let delay_seed = std::env::var("LAB_DELAY_SEED")
        .ok()
        .filter(|value| !value.is_empty())
        .map(|value| value.parse::<u64>())
        .transpose()
        .context("LAB_DELAY_SEED must be an unsigned integer")?;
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
                if let Err(error) =
                    serve(stream, profile, drain, delay_seed.unwrap_or(serial)).await
                {
                    eprintln!("lab connection {serial}: {error}");
                }
            }
        });
    }
}
