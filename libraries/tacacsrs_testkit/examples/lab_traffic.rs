//! Replay an arrival schedule against dedicated connections to local lab agents.

use std::io::{BufRead, BufWriter, Write};
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

use tacacsrs_networking::{PacketReadResult, PacketReader, PacketWriteResult, PacketWriter};
use tacacsrs_protocol::enumerations::{TacacsFlags, TacacsMajorVersion};
use tacacsrs_protocol::exchange::FixedExchange;
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::operations::{
    AccountingOperation, AuthorizationAuthenticationContext, AuthorizationOperation,
    OperationOutcome,
};
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_protocol::proxy_session::ProxySessionState;

const FIRST_PORT: u16 = 4949;
const MAX_PENDING: usize = 8192;

fn template(exchange: &impl FixedExchange) -> Result<Packet> {
    let body = exchange.request_body();
    Packet::new(
        Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: exchange.minor_version(),
            tacacs_type: exchange.packet_type(),
            seq_no: 1,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id: 1,
            length: body.wire_length(),
        },
        body.as_bytes().to_vec(),
    )
}

async fn exchange(port: u16, packet: Packet) -> &'static str {
    let Ok(mut socket) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await else {
        return "connect_failed";
    };
    let id = packet.header().session_id;
    let mut session = ProxySessionState::start(&packet).expect("validated lab request");
    if !matches!(
        PacketWriter::new(None)
            .write_packet(&mut socket, packet)
            .await,
        PacketWriteResult::Success
    ) {
        return "write_failed";
    }
    let PacketReadResult::Success(reply) = PacketReader::new(None).read_packet(&mut socket).await
    else {
        return "read_failed";
    };
    if reply.header().session_id != id {
        return "wrong_session";
    }
    match session.on_reply(&reply).ok().and_then(|r| r.outcome()) {
        Some(OperationOutcome::Success) => "success",
        Some(OperationOutcome::ProtocolError) => "error",
        Some(OperationOutcome::PolicyDenial) => "denied",
        _ => "invalid_reply",
    }
}

#[derive(Clone, Copy)]
struct Arrival {
    offset_us: u64,
    device: u16,
    accounting: bool,
}

fn schedule(input: impl BufRead) -> Result<Vec<Arrival>> {
    let mut arrivals = Vec::new();
    let mut last = 0;
    for line in input.lines() {
        let line = line?;
        let mut fields = line.split(',');
        let offset_us = fields.next().context("missing time")?.parse()?;
        let device = fields.next().context("missing device")?.parse()?;
        let accounting = match fields.next() {
            Some("authorization") => false,
            Some("accounting") => true,
            _ => anyhow::bail!("expected authorization or accounting"),
        };
        ensure!(fields.next().is_none() && device < 32, "invalid device or extra fields");
        ensure!(
            offset_us >= last && offset_us < 3_600_000_000,
            "expected ordered arrivals within an hour"
        );
        ensure!(arrivals.len() < 2_000_000, "schedule exceeds two million requests");
        arrivals.push(Arrival {
            offset_us,
            device,
            accounting,
        });
        last = offset_us;
    }
    ensure!(!arrivals.is_empty(), "empty schedule");
    Ok(arrivals)
}

struct Sample {
    id: u32,
    arrival: Arrival,
    started: Duration,
    finished: Duration,
    outcome: &'static str,
}

impl Sample {
    fn write(self, output: &mut impl Write) -> Result<()> {
        let op = if self.arrival.accounting {
            "accounting"
        } else {
            "authorization"
        };
        writeln!(
            output,
            "{},{},{op},{},{},{},{}",
            self.id,
            self.arrival.device,
            self.arrival.offset_us,
            self.started.as_micros(),
            self.finished.as_micros(),
            self.outcome
        )?;
        Ok(())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let arrivals = schedule(std::io::stdin().lock())?;
    let authorization = template(
        &AuthorizationOperation::builder(
            "testuser",
            15,
            AuthorizationAuthenticationContext::TacacsAscii,
        )
        .service("shell")
        .command("echo")
        .command_args(["lab"])
        .build()?
        .exchange()?,
    )?;
    let accounting = template(
        &AccountingOperation {
            user: "testuser".into(),
            port: "lab".into(),
            remote_address: "127.0.0.1".into(),
            command: "echo".into(),
            command_arguments: vec!["lab".into()],
        }
        .exchange()?,
    )?;
    let mut output = BufWriter::new(std::io::stdout().lock());
    writeln!(output, "id,device,operation,scheduled_us,started_us,finished_us,outcome")?;
    let mut pending = JoinSet::<Sample>::new();
    let origin = Instant::now();
    for (index, arrival) in arrivals.into_iter().enumerate() {
        let due = origin + Duration::from_micros(arrival.offset_us);
        if due > Instant::now() {
            sleep_until(due).await;
        }
        while let Some(result) = pending.try_join_next() {
            result?.write(&mut output)?;
        }
        let id = u32::try_from(index + 1)?;
        if pending.len() >= MAX_PENDING {
            let now = origin.elapsed();
            Sample {
                id,
                arrival,
                started: now,
                finished: now,
                outcome: "driver_full",
            }
            .write(&mut output)?;
            continue;
        }
        let request = if arrival.accounting {
            &accounting
        } else {
            &authorization
        };
        let packet = request.clone().with_session_id(id);
        pending.spawn(async move {
            let started = origin.elapsed();
            let outcome =
                timeout(Duration::from_secs(10), exchange(FIRST_PORT + arrival.device, packet))
                    .await
                    .unwrap_or("timeout");
            Sample {
                id,
                arrival,
                started,
                finished: origin.elapsed(),
                outcome,
            }
        });
    }
    while let Some(result) = pending.join_next().await {
        result?.write(&mut output)?;
    }
    output.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_accepts_simultaneous_arrivals_but_not_time_reversal() {
        let arrivals = schedule(&b"0,0,authorization\n0,1,accounting\n"[..]).unwrap();
        assert_eq!(arrivals.len(), 2);
        assert!(schedule(&b"1,0,authorization\n0,0,accounting\n"[..]).is_err());
    }
}
