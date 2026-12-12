"""Verify the deployed KubeSONiC transport and failover contract with test peers.

The local TACACS+ clients use one session per TCP connection. The real agent
loads three priority-ordered peers from isolated ConfigDB and mounts a test
client chain. Every healthy upstream authenticates the client certificate and
negotiates single-connect. The fixtures record socket and request identities
so replies, route changes, and uncertain accounting can be checked separately.
"""

from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
from itertools import count
import os
from pathlib import Path
import socket
import ssl
import subprocess
import threading
import time

import pytest

from conftest import CertificateBundle, ProcessManager, reserve_loopback_port, wait_until
from rfc8907_server import (
    ACCT_FLAG_START,
    ACCT_FLAG_STOP,
    ACCT_FLAG_WATCHDOG,
    AUTHEN_ACTION_LOGIN,
    AUTHEN_METH_TACACSPLUS,
    AUTHEN_STATUS_FAIL,
    AUTHEN_SVC_LOGIN,
    AUTHEN_TYPE_ASCII,
    AUTHOR_STATUS_ERROR,
    CONTINUE_FLAG_ABORT,
    AcctRequestBody,
    AuthenContinueBody,
    AuthenStartBody,
    Rfc8907Server,
)
from tacacs_wire import (
    ACCT_STATUS_ERROR,
    ACCT_STATUS_SUCCESS,
    AUTHEN_STATUS_GETPASS,
    AUTHEN_STATUS_PASS,
    HEADER_STRUCT,
    TAC_PLUS_ACCT,
    TAC_PLUS_AUTHEN,
    TAC_PLUS_AUTHOR,
    TAC_PLUS_SINGLE_CONNECT_FLAG,
    TAC_PLUS_UNENCRYPTED_FLAG,
    TAC_PLUS_VERSION_1_0,
    RawPacket,
    decode_acct_status,
    decode_authen_status,
    encode_acct_reply,
    encode_author_reply,
    read_packet,
    send_packet,
)
from test_kubesonic import KubeSonicHarness

pytestmark = pytest.mark.skipif(
    os.environ.get("TACACSRS_E2E_KUBESONIC_NETWORK") != "1",
    reason="Requires the private three-peer network described in tests/e2e/README.md",
)

ADDRESSES = ("192.0.2.31", "192.0.2.32", "192.0.2.33")
SERVER_NAME = "tacacs-mtls.example"
RECOVERY_SECONDS = 8
REQUEST_ARGS = ("--user", "alice", "--port", "tty0", "--rem-addr", "192.0.2.5")
ACCOUNTING_SESSIONS = count(1000)


@dataclass(frozen=True)
class Receipt:
    connection: int
    packet_type: int
    session: int
    sequence: int
    single_connect: bool


class Peer(Rfc8907Server):
    def __init__(
        self, address: str, pki: CertificateBundle, index: int, bad_certificate: str | None,
    ) -> None:
        issuer = pki
        if bad_certificate == "trust":
            other_pki = pki.root / "other-ca"
            other_pki.mkdir()
            issuer = CertificateBundle(other_pki)
        name = "other.example" if bad_certificate == "name" else SERVER_NAME
        leaf, key = issuer.issue_certificate(
            f"peer-{index}", serial=index + 10,
            extensions=(f"subjectAltName=DNS:{name}", "extendedKeyUsage=serverAuth"),
        )
        chain = issuer.root / f"peer-{index}.pem"
        chain.write_bytes(issuer.chain(leaf))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain(str(chain), str(key))
        tls.load_verify_locations(cafile=str(pki.ca_pem))
        tls.verify_mode = ssl.CERT_REQUIRED
        super().__init__(pki.root, address=address, tls_context=tls)
        self.address = address
        self.bad_certificate = bad_certificate
        self._threads_by_connection: dict[threading.Thread, int] = {}
        self._streams: list[ssl.SSLSocket] = []
        self._fingerprints: list[str] = []
        self._receipts: list[Receipt] = []
        self._authorization_error = False
        self._accounting_response = "normal"
        self._reply_delay = 0.0

    def _on_tls_handshake(self, stream: ssl.SSLSocket) -> None:
        cert = stream.getpeercert(binary_form=True)
        assert cert and stream.version() == "TLSv1.3"
        with self._lock:
            self._threads_by_connection[threading.current_thread()] = len(self._streams)
            self._streams.append(stream)
            self._fingerprints.append(hashlib.sha256(cert).hexdigest())

    def _handle_authorization(self, pkt: RawPacket, minor: int) -> bytes:
        with self._lock:
            fail = self._authorization_error
        if fail:
            return encode_author_reply(AUTHOR_STATUS_ERROR, b"service unavailable")
        return super()._handle_authorization(pkt, minor)

    def _handle_packet(self, pkt, sessions):
        with self._lock:
            self._receipts.append(Receipt(
                self._threads_by_connection[threading.current_thread()],
                pkt.tacacs_type, pkt.session_id, pkt.seq_no,
                bool(pkt.flags & TAC_PLUS_SINGLE_CONNECT_FLAG),
            ))
            accounting_response = self._accounting_response
            reply_delay = self._reply_delay
        if reply_delay > 0:
            time.sleep(reply_delay)
        body, terminal = super()._handle_packet(pkt, sessions)
        if pkt.tacacs_type == TAC_PLUS_ACCT and accounting_response == "no-reply":
            return None, terminal
        if pkt.tacacs_type == TAC_PLUS_ACCT and accounting_response == "error":
            return encode_acct_reply(ACCT_STATUS_ERROR, b"service unavailable"), terminal
        return body, terminal

    def respond(
        self,
        *,
        authorization_error: bool = False,
        accounting: str = "normal",
        reply_delay: float = 0.0,
    ) -> None:
        with self._lock:
            self._authorization_error = authorization_error
            self._accounting_response = accounting
            self._reply_delay = reply_delay

    def receipts(self, packet_type: int | None = None) -> list[Receipt]:
        with self._lock:
            return [r for r in self._receipts if packet_type is None or r.packet_type == packet_type]

    def accounting_commands(self) -> list[str]:
        with self._lock:
            return [
                arg.removeprefix("cmd=")
                for request in self.accounting_records for arg in request.args
                if arg.startswith("cmd=")
            ]

    def fingerprints(self) -> list[str]:
        with self._lock:
            return self._fingerprints.copy()

    def disconnect(self) -> None:
        with self._lock:
            streams = self._streams.copy()
        for stream in streams:
            if stream.fileno() != -1:
                stream.shutdown(socket.SHUT_RDWR)

    def stop(self) -> None:
        if self.bad_certificate:
            with self._lock:
                expected_alert = (
                    "TLSV1_ALERT_UNKNOWN_CA" if self.bad_certificate == "trust"
                    else "SSLV3_ALERT_BAD_CERTIFICATE"
                )
                self.errors[:] = [
                    exc for exc in self.errors
                    if not (isinstance(exc, ssl.SSLError) and exc.reason == expected_alert)
                ]
        super().stop()


@contextmanager
def running_peers(
    harness: KubeSonicHarness, *, rejected_certificates: tuple[str, ...] = (),
) -> Iterator[list[Peer]]:
    assert {name for _, name in socket.if_nameindex()} == {"lo"}, "Use the isolated network fixture"
    with ExitStack() as cleanup:
        peers = []
        for i, address in enumerate(ADDRESSES):
            rejected = rejected_certificates[i] if i < len(rejected_certificates) else None
            peer = Peer(address, harness.pki, i, rejected)
            peer.start()
            cleanup.callback(peer.stop)
            peers.append(peer)
        yield peers


def seed_rows(harness: KubeSonicHarness, peers: list[Peer]) -> None:
    for priority, peer in zip((10, 20, 30), reversed(peers), strict=True):
        harness.redis.cli("HSET", f"TACPLUS_SERVER|{peer.address}", "tcp_port", peer.port, "priority", priority)


def start_agent(harness: KubeSonicHarness, **policy: str) -> int:
    port = reserve_loopback_port()
    harness.start_agent(
        TACACSD_SERVICES_TACACS_PROXY_ENDPOINT=f"127.0.0.1:{port}",
        TACACSD_TLS_SERVER_NAME=SERVER_NAME,
        TACACSD_UPSTREAM_SINGLE_CONNECTION="true",
        TACACSD_UPSTREAM_MAX_CONNECTIONS="1",
        TACACSD_UPSTREAM_MAX_IN_FLIGHT_PER_CONNECTION="2",
        TACACSD_POLICY_FAILOVER_RECOVERY_INTERVAL_SECONDS=str(RECOVERY_SECONDS),
        TACACSD_POLICY_ACCOUNTING_REQUEST_TIMEOUT_SECONDS="2",
        TACACSD_POLICY_AUTHENTICATION_WEIGHT="4",
        **policy,
    )
    return port


def tacon(
    harness: KubeSonicHarness, port: int, operation: str, *arguments: str, password: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            str(harness.binaries / "tacon"), "--dedicated", "-s", f"127.0.0.1:{port}",
            "--validation-relaxation", "allow-plain-tcp-without-shared-secret",
            operation, *REQUEST_ARGS, *arguments,
        ],
        input=password, text=True, capture_output=True, check=False, timeout=10,
    )


def expect_status(result: subprocess.CompletedProcess[str], status: str) -> None:
    assert result.returncode == 0, result.stderr
    assert f"status: {status}," in result.stdout, result.stdout


def authz(harness: KubeSonicHarness, port: int, *command: str) -> subprocess.CompletedProcess[str]:
    mode = ("command", *command) if command else ("session",)
    return tacon(harness, port, "authorization", "--authentication-context", "ascii", *mode)


def audit(port: int, tag: str, *, flag: int = ACCT_FLAG_STOP, status: int = ACCT_STATUS_SUCCESS) -> float:
    session = next(ACCOUNTING_SESSIONS)
    body = AcctRequestBody(
        flag, AUTHEN_METH_TACACSPLUS, 1, AUTHEN_TYPE_ASCII, AUTHEN_SVC_LOGIN,
        "alice", "tty0", "192.0.2.5", ["service=shell", f"cmd={tag}"],
    ).to_bytes()
    started = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        send_packet(sock, tacacs_type=TAC_PLUS_ACCT, seq_no=1, session_id=session, body=body)
        reply = read_packet(sock)
        assert (reply.seq_no, reply.session_id) == (2, session)
        assert not reply.flags & TAC_PLUS_SINGLE_CONNECT_FLAG
        assert decode_acct_status(reply)[0] == status
        sock.settimeout(1)
        assert sock.recv(1) == b""
    return time.monotonic() - started


def start_ascii(port: int, session: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    with ExitStack() as cleanup:
        cleanup.callback(sock.close)
        body = AuthenStartBody(AUTHEN_ACTION_LOGIN, 1, AUTHEN_TYPE_ASCII, AUTHEN_SVC_LOGIN,
                              "alice", "tty0", "192.0.2.5", b"").to_bytes()
        send_packet(sock, tacacs_type=TAC_PLUS_AUTHEN, seq_no=1, session_id=session, body=body)
        reply = read_packet(sock)
        assert (reply.seq_no, reply.session_id) == (2, session)
        assert not reply.flags & TAC_PLUS_SINGLE_CONNECT_FLAG
        assert decode_authen_status(reply)[0] == AUTHEN_STATUS_GETPASS
        cleanup.pop_all()
    return sock


def finish_ascii(sock: socket.socket, session: int, *, abort: bool = False, password: str = "") -> None:
    body = AuthenContinueBody(password, b"", CONTINUE_FLAG_ABORT if abort else 0).to_bytes()
    send_packet(sock, tacacs_type=TAC_PLUS_AUTHEN, seq_no=3, session_id=session, body=body)
    if not abort:
        reply = read_packet(sock)
        assert (reply.seq_no, reply.session_id) == (4, session)
        assert not reply.flags & TAC_PLUS_SINGLE_CONNECT_FLAG
        expected = AUTHEN_STATUS_PASS if password == "alice-correct-pw" else AUTHEN_STATUS_FAIL
        assert decode_authen_status(reply)[0] == expected
    sock.settimeout(1)
    assert sock.recv(1) == b"", "A completed dedicated session must close the client socket"


@pytest.fixture
def kubesonic_lab(
    tmp_path: Path, socket_dir: Path, binaries: Path, process_manager: ProcessManager,
) -> KubeSonicHarness:
    return KubeSonicHarness(
        tmp_path, socket_dir, binaries, process_manager,
        pki=CertificateBundle(tmp_path, with_intermediate=True),
    )


@pytest.mark.parametrize("strategy", ["deferred-failover", "ordered-safe-retry"])
def test_three_mtls_peers_mix_aaa_and_fail_over(
    kubesonic_lab: KubeSonicHarness, strategy: str, record_property,
) -> None:
    harness = kubesonic_lab
    with running_peers(harness) as peers:
        a, b, c = peers
        harness.redis.start()
        seed_rows(harness, peers)
        port = start_agent(harness, TACACSD_POLICY_TACACS_PROXY_FAILOVER_STRATEGY=strategy)
        wait_until(lambda: harness.published_servers() == list(ADDRESSES), "three ordered upstreams")
        wait_until(lambda: harness.check_health("readiness"), "KubeSONiC readiness")
        assert all(not peer.fingerprints() for peer in peers)

        with start_ascii(port, 101) as login, start_ascii(port, 102) as denied, start_ascii(port, 103) as aborted:
            expect_status(tacon(harness, port, "authentication", "--password-stdin", password="alice-correct-pw\n"), "Pass")
            expect_status(authz(harness, port), "PassAdd")
            expect_status(authz(harness, port, "reload"), "Fail")
            expect_status(tacon(harness, port, "accounting", "cli-command"), "Success")
            for flag, tag in ((ACCT_FLAG_START, "login-start"), (ACCT_FLAG_WATCHDOG, "watchdog")):
                audit(port, tag, flag=flag)
            assert a.accounting_commands() == ["cli-command", "login-start", "watchdog"]

            a.respond(authorization_error=True)
            expected = "Error" if strategy == "deferred-failover" else "PassAdd"
            expect_status(authz(harness, port, "show", "version"), expected)
            assert len(b.receipts(TAC_PLUS_AUTHOR)) == (expected == "PassAdd")
            expect_status(authz(harness, port, "show", "clock"), expected)
            expect_status(authz(harness, port, "show", "interfaces"), expected)
            assert len(b.receipts(TAC_PLUS_AUTHOR)) == (3 if expected == "PassAdd" else 0)
            assert not c.receipts()
            finish_ascii(login, 101, password="alice-correct-pw")
            finish_ascii(denied, 102, password="wrong-test-password")
            finish_ascii(aborted, 103, abort=True)

        assert a.fingerprints() == [harness.pki.fingerprint]
        assert b.fingerprints() == ([harness.pki.fingerprint] if expected == "PassAdd" else [])
        for peer in ((a, b) if expected == "PassAdd" else (a,)):
            receipts = peer.receipts()
            assert receipts[0].single_connect
            assert all(packet.connection == 0 for packet in receipts)
            assert len({packet.session for packet in receipts}) >= 2
        assert not b.receipts(TAC_PLUS_AUTHEN)

        a.respond(authorization_error=True, accounting="no-reply")
        with ThreadPoolExecutor(max_workers=1) as clients:
            unacknowledged = clients.submit(audit, port, "audit-peer-closed", status=ACCT_STATUS_ERROR)
            wait_until(lambda: "audit-peer-closed" in a.accounting_commands(), "peer receipt before close", timeout=1)
            a.disconnect()
            unacknowledged.result()
        recovery_due = time.monotonic() + RECOVERY_SECONDS
        assert [peer.accounting_commands().count("audit-peer-closed") for peer in peers] == [1, 0, 0]

        audit(port, "after-transport-failure")
        assert [peer.accounting_commands().count("after-transport-failure") for peer in peers] == [0, 1, 0]
        b.respond(accounting="error")
        audit(port, "audit-during-failover",
              status=ACCT_STATUS_SUCCESS if expected == "PassAdd" else ACCT_STATUS_ERROR)
        assert b.accounting_commands() == ["after-transport-failure", "audit-during-failover"]
        assert c.accounting_commands().count("audit-during-failover") == (expected == "PassAdd")

        if strategy == "deferred-failover":
            b.respond(accounting="no-reply")
            with ThreadPoolExecutor(max_workers=1) as clients:
                pending = clients.submit(audit, port, "audit-b-peer-closed", status=ACCT_STATUS_ERROR)
                wait_until(lambda: "audit-b-peer-closed" in b.accounting_commands(), "B receipt before close", timeout=1)
                b.disconnect()
                pending.result()
            b.respond(accounting="error")
            assert [peer.accounting_commands().count("audit-b-peer-closed") for peer in peers] == [0, 1, 0]

        started = time.monotonic()
        with start_ascii(port, 104) as stalled, ThreadPoolExecutor(max_workers=8) as clients:
            tags = [f"audit-recovery-{i}" for i in range(8)]
            accounting = [clients.submit(audit, port, tag) for tag in tags]
            command = clients.submit(authz, harness, port, "show", "interfaces")
            times = [result.result() for result in accounting]
            expect_status(command.result(), "PassAdd")
            finish_ascii(stalled, 104, password="alice-correct-pw")
        record_property("mixed_traffic_wall_ms", round((time.monotonic() - started) * 1000))
        record_property("audit_burst_records", len(tags))
        record_property("max_audit_round_trip_ms", round(max(times) * 1000))
        assert all([peer.accounting_commands().count(tag) for peer in peers] == [0, 0, 1] for tag in tags)
        assert c.fingerprints() == [harness.pki.fingerprint]
        assert c.receipts()[0].single_connect
        assert {packet.connection for packet in c.receipts()} == {0}

        if strategy == "ordered-safe-retry":
            b.disconnect()
            wait_until(
                lambda: "status: PassAdd," in authz(harness, port, "show", "interfaces").stdout
                and len(b.fingerprints()) == 2,
                "authorization to reconnect after clean idle closure on B",
                timeout=4,
            )
            assert not c.receipts(TAC_PLUS_AUTHOR)
        else:
            assert c.receipts(TAC_PLUS_AUTHOR)
        a.respond()
        time.sleep(max(0.0, recovery_due + 0.1 - time.monotonic()))
        before = len(a.receipts(TAC_PLUS_AUTHOR))
        expect_status(authz(harness, port, "show", "version"), "PassAdd")
        assert len(a.receipts(TAC_PLUS_AUTHOR)) == before + 1

        for peer in peers:
            peer.stop()
        audit(port, "all-peers-down", status=ACCT_STATUS_ERROR)
        assert harness.check_health("liveness")
        harness.stop_agent()


@pytest.mark.parametrize("strategy", ["deferred-failover", "ordered-safe-retry"])
def test_proxy_keeps_mtls_required_during_failover(
    kubesonic_lab: KubeSonicHarness, strategy: str,
) -> None:
    harness = kubesonic_lab
    with running_peers(harness, rejected_certificates=("trust", "name")) as peers:
        a, b, c = peers
        harness.redis.start()
        seed_rows(harness, peers)
        port = start_agent(harness, TACACSD_POLICY_TACACS_PROXY_FAILOVER_STRATEGY=strategy)
        wait_until(lambda: harness.check_health("readiness"), "configuration with three peers")
        if strategy == "deferred-failover":
            audit(port, "untrusted-chain", status=ACCT_STATUS_ERROR)
            audit(port, "wrong-server-name", status=ACCT_STATUS_ERROR)
            assert not c.receipts()
        audit(port, "verified-only")
        for rejected in (a, b):
            assert rejected.connections_accepted == 1
            assert not rejected.fingerprints() and not rejected.receipts()
        assert c.fingerprints() == [harness.pki.fingerprint]
        assert c.accounting_commands() == ["verified-only"]
        harness.stop_agent()


def test_proxy_applies_rotated_chain_and_recovers_configdb(kubesonic_lab: KubeSonicHarness) -> None:
    harness = kubesonic_lab
    with running_peers(harness) as peers:
        a = peers[0]
        port = start_agent(
            harness, TACACSD_POLICY_SOURCE_STALE_TIMEOUT_SECONDS="3",
            TACACSD_CONFIGDB_WATCH_RETRY_INTERVAL_SECONDS="1",
        )
        wait_until(lambda: harness.check_health("liveness"), "liveness before Redis starts")
        assert not harness.check_health("readiness")
        harness.redis.start()
        seed_rows(harness, peers)
        wait_until(lambda: harness.check_health("readiness"), "initial catalog")
        wait_until(lambda: harness.published_servers() == list(ADDRESSES), "complete initial three-peer catalog")
        audit(port, "before-rotation")
        assert a.fingerprints() == [harness.pki.fingerprint]
        first_generation = wait_until(harness.runtime_generation, "initial runtime generation")

        rotated = harness.pki.issue_client_certificate(serial=3)
        wait_until(
            lambda: all(harness.server_diagnostic(addr, "client-certificate-sha256") == rotated for addr in ADDRESSES),
            "rotated certificate in the catalog",
        )
        assert harness.runtime_generation() != first_generation
        audit(port, "after-rotation")
        assert a.fingerprints() == [harness.pki.fingerprint, rotated]

        harness.redis.cli("HSET", f"TACPLUS_SERVER|{a.address}", "priority", "invalid")
        wait_until(
            lambda: "KubeSONiC ConfigDB snapshot rejected" in (harness.root / "agent.log").read_text(),
            "rejection of the invalid-priority snapshot",
        )
        audit(port, "known-good")
        assert a.accounting_commands() == ["before-rotation", "after-rotation", "known-good"]
        harness.redis.cli("HSET", f"TACPLUS_SERVER|{a.address}", "priority", 1)
        wait_until(
            lambda: harness.published_servers() == [ADDRESSES[1], ADDRESSES[2], ADDRESSES[0]],
            "reordered catalog",
        )
        harness.redis.stop()
        wait_until(lambda: not harness.check_health("readiness"), "withdraw readiness after source expires")
        assert harness.check_health("liveness")
        harness.redis.start()
        seed_rows(harness, peers)
        wait_until(lambda: harness.published_servers() == list(ADDRESSES), "restored ordered catalog")
        wait_until(lambda: harness.check_health("readiness"), "readiness after source recovery")
        audit(port, "after-redis-restart")
        assert any("after-redis-restart" in peer.accounting_commands() for peer in peers)
        harness.stop_agent()
        assert not harness.api_socket.exists()


def test_kubesonic_ordered_retry_isolates_malformed_and_stalled_local_clients(
    kubesonic_lab: KubeSonicHarness,
) -> None:
    """Verifies KubeSONiC ordered-safe-retry rejects obfuscated, malformed, and stalled local traffic without poisoning upstream routes."""
    harness = kubesonic_lab
    with running_peers(harness) as peers:
        a, b, c = peers
        harness.redis.start()
        seed_rows(harness, peers)
        port = start_agent(
            harness,
            TACACSD_UPSTREAM_CONNECT_TIMEOUT_SECONDS="1",
            TACACSD_POLICY_TACACS_PROXY_FAILOVER_STRATEGY="ordered-safe-retry",
            TACACSD_POLICY_PROXY_FRAME_READ_TIMEOUT_SECONDS="4",
            TACACSD_POLICY_AUTHENTICATION_REQUEST_TIMEOUT_SECONDS="1",
            TACACSD_POLICY_AUTHENTICATION_PROMPT_IDLE_TIMEOUT_SECONDS="3",
        )
        wait_until(lambda: harness.check_health("readiness"), "initial three-peer catalog")

        # Establish single-connect mTLS session on primary peer A.
        audit(port, "warmup-primary")
        assert a.connections_accepted == 1
        baseline_a = len(a.receipts())

        # 1. Obfuscated frame (flags=0x00) on KubeSONiC local TCP hop closes only the offending socket
        #    before reaching peer A's shared TLS 1.3 connection.
        with socket.create_connection(("127.0.0.1", port), timeout=5) as bad_flags:
            send_packet(
                bad_flags,
                tacacs_type=TAC_PLUS_ACCT,
                seq_no=1,
                session_id=0x7701,
                body=b"obfuscated-payload",
                secret=b"unexpected-local-key",
            )
            bad_flags.settimeout(2)
            assert bad_flags.recv(16) == b""
        assert a.connections_accepted == 1
        assert len(a.receipts()) == baseline_a

        # 2. Protocol-invalid requests (ASCII with minor_version=1, truncated body, START|STOP) return
        #    local ERROR without opening circuits on A or replaying to B and C.
        invalid_requests = [
            (
                TAC_PLUS_AUTHEN,
                1,
                AuthenStartBody(
                    AUTHEN_ACTION_LOGIN, 1, AUTHEN_TYPE_ASCII, AUTHEN_SVC_LOGIN,
                    "alice", "tty0", "192.0.2.5", b"",
                ).to_bytes(),
            ),
            (TAC_PLUS_AUTHEN, 0, b"\xff"),
            (
                TAC_PLUS_ACCT,
                0,
                AcctRequestBody(
                    ACCT_FLAG_START | ACCT_FLAG_STOP,
                    AUTHEN_METH_TACACSPLUS,
                    1,
                    AUTHEN_TYPE_ASCII,
                    AUTHEN_SVC_LOGIN,
                    "alice",
                    "tty0",
                    "192.0.2.5",
                    ["service=shell"],
                ).to_bytes(),
            ),
        ]
        for idx, (ptype, minor, body) in enumerate(invalid_requests, start=1):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sid = 0x7800 + idx
                send_packet(
                    sock,
                    tacacs_type=ptype,
                    seq_no=1,
                    session_id=sid,
                    body=body,
                    minor_version=minor,
                )
                reply = read_packet(sock)
                assert (reply.session_id, reply.seq_no) == (sid, 2)
                sock.settimeout(2)
                assert sock.recv(16) == b""
        assert len(a.receipts()) == baseline_a
        assert not b.receipts() and not c.receipts()

        # 3. Split header/body libtac preemption (> 1s upstream timeout, < 4s frame timeout)
        #    and ASCII prompt token-generation wait (> 1s request timeout, < 3s prompt idle timeout)
        #    complete with PASS, while an abandoned prompt closes at 3s without opening A's circuit.
        start_body = AuthenStartBody(
            AUTHEN_ACTION_LOGIN, 1, AUTHEN_TYPE_ASCII, AUTHEN_SVC_LOGIN,
            "alice", "tty0", "192.0.2.5", b"",
        ).to_bytes()
        start_header = HEADER_STRUCT.pack(
            TAC_PLUS_VERSION_1_0,
            TAC_PLUS_AUTHEN,
            1,
            TAC_PLUS_UNENCRYPTED_FLAG,
            0x7901,
            len(start_body),
        )
        with socket.create_connection(("127.0.0.1", port), timeout=5) as preempted:
            preempted.sendall(start_header)
            time.sleep(1.3)
            preempted.sendall(start_body)
            prompt = read_packet(preempted)
            assert (prompt.session_id, prompt.seq_no) == (0x7901, 2)
            assert decode_authen_status(prompt)[0] == AUTHEN_STATUS_GETPASS
            time.sleep(1.5)
            finish_ascii(preempted, 0x7901, password="alice-correct-pw")

        with start_ascii(port, 0x7902) as abandoned:
            abandoned.settimeout(4.5)
            assert abandoned.recv(16) == b""

        # Benign non-single-connect client traffic remains on primary peer A's original TLS connection.
        expect_status(
            tacon(harness, port, "authentication", "--password-stdin", password="alice-correct-pw\n"),
            "Pass",
        )
        audit(port, "still-on-primary")
        assert a.connections_accepted == 1
        assert "still-on-primary" in a.accounting_commands()
        assert not b.receipts() and not c.receipts()
        harness.stop_agent()
