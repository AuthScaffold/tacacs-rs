#!/usr/bin/env python3
"""Starts a private, bounded connection-loss reproduction and retains its evidence."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import uuid


HERE = Path(__file__).resolve().parent
CONTAINERS = HERE.parent / "containers"
BINARIES = ("tacacsrs-agentd", "tacacsrs-agent-health", "tacon")
SERVICES = ("tacplus", "tacplus-2", "tacplus-3", "toxiproxy", "runner")
WAVES = (
    {"server": "lde-tls-3", "latency": 220, "jitter": 55, "duration": 6, "recovery": 45},
    {"server": "lde-tls-2", "latency": 277, "jitter": 69, "duration": 8, "recovery": 49},
    {"server": "lde-tls-3", "latency": 333, "jitter": 83, "duration": 4, "recovery": 58},
)


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def image_id(name, *, local=False):
    result = subprocess.run(
        ["docker", "image", "inspect", name, "--format", "{{.Id}}"],
        text=True, capture_output=True,
    )
    if result.returncode:
        if local:
            raise RuntimeError(
                f"Server image {name!r} is unavailable. Build lde/containers/tacplus "
                "with a separate local image tag, or select an existing --server-image."
            )
        print(f"Pulling missing runtime image {name}", flush=True)
        subprocess.run(["docker", "pull", name], check=True)
        return image_id(name, local=True)
    return result.stdout.strip()


def make_pki(directory):
    pki = directory / "pki"
    public = directory / "public"
    pki.mkdir()
    public.mkdir()
    (pki / "newcerts").mkdir()
    (pki / "index").touch()
    (pki / "serial").write_text("1000\n")
    (pki / "crlnumber").write_text("1000\n")
    config = pki / "openssl.cnf"
    config.write_text(f"""[ca]
default_ca = development
[development]
dir = {pki}
database = $dir/index
new_certs_dir = $dir/newcerts
certificate = $dir/ca.crt
private_key = $dir/ca.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha256
default_days = 7
default_crl_days = 7
unique_subject = no
policy = names
[names]
commonName = supplied
[server]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:MyServer
crlDistributionPoints = URI:http://runner:8080/ca.crl
""")
    with (directory / "pki.log").open("w") as log:
        def openssl(*args):
            subprocess.run(
                ["openssl", *map(str, args)], check=True, stdout=log, stderr=log,
            )

        openssl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "7",
            "-subj", "/CN=TACACS isolated reproduction CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", pki / "ca.key", "-out", pki / "ca.crt",
        )
        for index in range(1, 4):
            target = directory / "certificates" / str(index)
            target.mkdir(parents=True)
            openssl(
                "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=MyServer", "-keyout", target / "server.key",
                "-out", pki / f"server-{index}.csr",
            )
            openssl(
                "ca", "-batch", "-notext", "-config", config, "-extensions", "server",
                "-in", pki / f"server-{index}.csr", "-out", target / "server.crt",
            )
            shutil.copyfile(pki / "ca.crt", target / "ca.crt")
        openssl("ca", "-gencrl", "-config", config, "-out", pki / "ca.crl.pem")
        openssl("crl", "-in", pki / "ca.crl.pem", "-outform", "DER", "-out", public / "ca.crl")
    shutil.copyfile(pki / "ca.crt", public / "ca.crt")
    return base64.b64encode(ssl.PEM_cert_to_DER_cert(
        (public / "ca.crt").read_text(),
    )).decode()


def agent_configuration(ca):
    return {"ietf-system-tacacs-plus:tacacs-plus": {
        "tacacsrs:certificate-revocation": {
            "enforcement": "hard-fail",
            "allowed-distribution-point": ["http://runner:8080/ca.crl"],
            "prefetch-distribution-point": ["http://runner:8080/ca.crl"],
            "allow-private-addresses": True,
            "cache-directory": "/work/crl-cache",
        },
        "server": [{
            "name": f"lde-tls-{index}",
            "server-type": "authentication authorization accounting",
            "address": "toxiproxy", "port": port,
            "domain-name": "MyServer", "sni-enabled": True,
            "single-connection": True, "timeout": 5,
            "server-authentication": {"ca-certs": {"inline-definition": {
                "certificate": [{"name": "repro-ca", "cert-data": ca}],
            }}},
        } for index, port in enumerate((5449, 6449, 7449), 1)],
    }}


def batch_configuration(parallel):
    request = {"user": "testuser", "port": "connection-repro", "rem_addr": "127.0.0.1"}
    return {
        "metadata": {"load_test": {"repetitions": 220, "max_parallel": parallel}},
        "requests": [
            {**request, "type": "accounting", "cmd": "connection-repro"},
            {**request, "type": "authorization", "authentication_context": "pap",
             "cmd": "echo", "cmd_args": ["connection-repro"]},
        ],
    }


def positive(value):
    number = float(value)
    if not 0 < number <= 10:
        raise argparse.ArgumentTypeError("must be greater than zero and at most ten")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--server-image", default="tac_plus:ubuntu")
    parser.add_argument("--runtime-image", default="python:3.13-slim-trixie")
    parser.add_argument("--scenario", choices=("baseline", "probes", "latency", "latency-no-probes"), default="latency")
    parser.add_argument("--cycles", type=int, choices=(1, 2, 3), default=3)
    parser.add_argument("--parallel", type=int, choices=range(1, 1001), default=100, metavar="1..1000")
    parser.add_argument("--warmup", type=positive, default=10)
    parser.add_argument("--time-scale", type=positive, default=1)
    parser.add_argument("--server-debug", action="store_true", help="enable NET diagnostics, without packet dumps or user input")
    parser.add_argument("--log-filter", default="info")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Run this helper in Linux or WSL with Docker Compose.")
    bins = args.bin_dir.resolve(strict=True)
    for binary in BINARIES:
        if not (bins / binary).is_file():
            parser.error(f"Missing executable: {bins / binary}")
    subprocess.run(["docker", "compose", "version"], check=True, stdout=subprocess.DEVNULL)
    images = {
        "server": image_id(args.server_image, local=True),
        "runtime": image_id(args.runtime_image),
        "toxiproxy": image_id("ghcr.io/shopify/toxiproxy:2.13.0"),
    }
    identity = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    directory = (args.output or Path.home() / ".local/state/tacacsrs/connection-repro" / identity).resolve()
    directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    project = "tacacs-repro-" + uuid.uuid4().hex[:12]
    print(f"Artifacts: {directory}\nCompose project: {project}", flush=True)
    ca = make_pki(directory)
    write_json(directory / "agent.json", agent_configuration(ca))
    write_json(directory / "batch.json", batch_configuration(args.parallel))
    settings = {
        "scenario": args.scenario, "warmup": args.warmup,
        "time_scale": args.time_scale, "waves": WAVES[:args.cycles],
    }
    write_json(directory / "experiment.json", settings)
    server = (CONTAINERS / "config/tac_plus.cfg").read_text()
    old = 'log connlog { destination = ">/dev/null" }'
    if server.count(old) != 1:
        raise RuntimeError("The LDE server connection-log configuration changed; review its reproduction mapping.")
    server = server.replace(old, 'log connlog { destination = "/logs/connections.log" }')
    for index in range(1, 4):
        (directory / f"backend-{index}").mkdir()
    (directory / "server.cfg").write_text(server)
    hashes = {}
    for name in BINARIES:
        with (bins / name).open("rb") as stream:
            hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    write_json(directory / "manifest.json", {
        "project": project, "images": images, "binaries": hashes,
        "settings": settings, "server_debug": args.server_debug,
        "agent_log_filter": args.log_filter,
    })
    env = {**os.environ, "REPRO_RUN_DIR": str(directory), "REPRO_BIN_DIR": str(bins),
           "REPRO_UID": str(os.getuid()), "REPRO_GID": str(os.getgid()),
           "REPRO_SERVER_IMAGE": images["server"], "REPRO_RUNTIME_IMAGE": images["runtime"],
           "REPRO_TOXIPROXY_IMAGE": images["toxiproxy"], "REPRO_LOG_FILTER": args.log_filter,
           "REPRO_SERVER_DEBUG_MASK": "16384" if args.server_debug else "0"}
    compose = ["docker", "compose", "--project-name", project, "--file", str(HERE / "compose.yml")]
    try:
        with (directory / "compose.log").open("w") as output:
            subprocess.run(compose + ["up", "-d", "--wait", "--wait-timeout", "90"],
                           env=env, stdout=output, stderr=subprocess.STDOUT, check=True, timeout=120)
        cid = subprocess.check_output(compose + ["ps", "-aq", "runner"], env=env, text=True).strip()
        timeout = 150 + args.warmup + sum(w["duration"] + w["recovery"] for w in settings["waves"]) * args.time_scale
        code = int(subprocess.check_output(["docker", "wait", cid], text=True, timeout=timeout).strip())
        summary = directory / "summary.json"
        if summary.exists():
            print(summary.read_text(), flush=True)
        if code not in (0, 2):
            raise RuntimeError(f"Experiment failed with exit {code}; inspect runner.log and agent.log in {directory}.")
        if not summary.exists():
            raise RuntimeError(f"Experiment exited without summary.json; inspect {directory}.")
        return code
    finally:
        try:
            for service in SERVICES:
                with (directory / f"{service}.log").open("w") as output:
                    subprocess.run(compose + ["logs", "--no-color", "--timestamps", service],
                                   env=env, stdout=output, stderr=subprocess.STDOUT, check=True)
        finally:
            subprocess.run(compose + ["down", "--remove-orphans"], env=env, check=True)


if __name__ == "__main__":
    raise SystemExit(main())
