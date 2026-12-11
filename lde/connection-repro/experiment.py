"""Runs the isolated load, controlled faults, and endpoint observation."""

import asyncio
from datetime import datetime, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import os
import sys
import threading
import time


WORK = Path("/work")
HEALTH = "/binaries/tacacsrs-agent-health"
ENDPOINT = "/work/agent.sock"
ROOT = "ietf-system-tacacs-plus:tacacs-plus"


def now():
    return datetime.now(timezone.utc).isoformat()


def endpoint_state(stats):
    return [{
        "name": server["name"],
        "connected": int(server["tacacsrs:diagnostics"]["connected"]),
        "connecting": int(server["tacacsrs:diagnostics"]["connecting"]),
        "policy": server["tacacsrs:diagnostics"]["connection-policy"],
    } for server in stats["server"]]


def all_cold(endpoints):
    return bool(endpoints) and all(
        row["connected"] == 0 and row["connecting"] == 0 for row in endpoints
    )


def has_connected(stats):
    return any(int(row["statistics"]["tacacsrs:connection-successes"]) > 0
               for row in stats["server"])


def counter_delta(before, after):
    keys = ("service", "operation")
    first = {tuple(row[k] for k in keys): row for row in before}
    return [{
        **{k: row[k] for k in keys},
        **{k: int(v) - int(first[tuple(row[n] for n in keys)][k])
           for k, v in row.items() if k not in keys},
    } for row in after]


async def command(*args, timeout=10):
    process = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        output, error = await asyncio.wait_for(process.communicate(), timeout)
    except BaseException:
        if process.returncode is None:
            process.kill()
        await process.wait()
        raise
    if process.returncode:
        raise RuntimeError(f"{args[0]} exited {process.returncode}: {error.decode().strip()}")
    return output.decode()


async def stop_process(process):
    if process.returncode is None:
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), 10)
        except TimeoutError:
            process.kill()
            await process.wait()


class PublicFiles(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        print(json.dumps({"time": now(), "event": "crl.http", "message": format % args}), flush=True)


async def run_waves(settings, client, probe, report, sleep=asyncio.sleep):
    report("load.warmup", seconds=settings["warmup"])
    await sleep(settings["warmup"])
    scenario = settings["scenario"]
    for index, wave in enumerate(settings["waves"], 1):
        if scenario in ("probes", "latency"):
            healthy = await asyncio.to_thread(probe)
            report("tls.probes", cycle=index, healthy=healthy)
            if len(healthy) != 3:
                raise RuntimeError("A pre-wave TLS probe failed; inspect backend logs")
        report("wave.started", cycle=index, scenario=scenario, **wave)
        try:
            if scenario in ("latency", "latency-no-probes"):
                fault = {
                    "proxy": wave["server"], "kind": "latency",
                    "toxics": [{
                        "name": f"lde-{stream}", "type": "latency",
                        "stream": stream, "toxicity": 1.0,
                        "attributes": {"latency": wave["latency"], "jitter": wave["jitter"]},
                    } for stream in ("upstream", "downstream")],
                }
                await asyncio.to_thread(client.apply, fault)
            await sleep(wave["duration"] * settings["time_scale"])
        finally:
            if scenario in ("latency", "latency-no-probes"):
                await asyncio.to_thread(client.restore)
        report("wave.restored", cycle=index)
        await sleep(wave["recovery"] * settings["time_scale"])


async def run():
    sys.path.insert(0, os.environ["REPRO_CHAOS_DIRECTORY"])
    import chaos

    settings = json.loads((WORK / "experiment.json").read_text())
    events = (WORK / "events.jsonl").open("w", buffering=1)
    def report(event, **fields):
        entry = {"time": now(), "event": event, **fields}
        events.write(json.dumps(entry) + "\n")
        print(json.dumps(entry), flush=True)

    http = ThreadingHTTPServer(("0.0.0.0", 8080), partial(PublicFiles, directory=str(WORK / "public")))
    thread = threading.Thread(target=http.serve_forever, daemon=True)
    thread.start()
    client = chaos.Client("http://toxiproxy:8474")
    await asyncio.to_thread(client.validate)
    await asyncio.to_thread(client.restore)
    deadline = time.monotonic() + 40
    while True:
        healthy = await asyncio.to_thread(
            chaos.healthy_paths, client.base_url, str(WORK / "public/ca.crt"),
        )
        if len(healthy) == 3:
            break
        if time.monotonic() > deadline:
            raise RuntimeError(f"All TLS backends must pass preflight; healthy: {healthy}")
        await asyncio.sleep(1)

    agent_log = (WORK / "agent.log").open("w")
    load_log = (WORK / "load.log").open("w")
    agent = await asyncio.create_subprocess_exec(
        "/binaries/tacacsrs-agentd", "--config", "/work/agent.json",
        "--service-mode", "both", "--listen-endpoint", ENDPOINT,
        "--socket-mode", "600", "--proxy-endpoint", "127.0.0.1:4949",
        "--proxy-credential-source", "unobfuscated", "-vv",
        stdout=agent_log, stderr=agent_log,
    )
    stop = asyncio.Event()
    monitor_task = None
    load_task = None
    experiment_task = None
    seen_connection = False
    cold_samples = 0
    samples = 0
    load_runs = 0
    load_nonzero_exits = 0

    async def statistics():
        return json.loads(await command(
            HEALTH, "--endpoint", ENDPOINT, "statistics", "--format", "json",
        ))[ROOT]

    async def load():
        nonlocal load_runs, load_nonzero_exits
        while not stop.is_set():
            process = await asyncio.create_subprocess_exec(
                "/binaries/tacon", "--server-addr", "127.0.0.1:4949", "--dedicated",
                "--validation-relaxation", "allow-plain-tcp-without-shared-secret",
                "batch", "/work/batch.json", stdout=load_log, stderr=load_log,
            )
            try:
                code = await process.wait()
                load_runs += 1
                load_nonzero_exits += code != 0
                report("load.batch.completed", exit_code=code, run=load_runs)
                if code not in (0, 1):
                    raise RuntimeError(f"Load client exited unexpectedly: {code}; inspect load.log")
            finally:
                await stop_process(process)

    async def monitor():
        nonlocal seen_connection, cold_samples, samples
        previous = None
        with (WORK / "statistics.jsonl").open("w", buffering=1) as output:
            while not stop.is_set():
                if agent.returncode is not None:
                    raise RuntimeError(f"Agent exited unexpectedly: {agent.returncode}")
                latest = await statistics()
                samples += 1
                output.write(json.dumps({"time": now(), "statistics": latest}) + "\n")
                state = endpoint_state(latest)
                seen_connection |= has_connected(latest)
                cold = seen_connection and all_cold(state)
                cold_samples += cold
                key = [(row["connected"], row["connecting"],
                        row["policy"].get("cold-reconnect-blocked-by")) for row in state]
                if key != previous:
                    report("endpoint.transition", all_cold=cold, endpoints=state)
                    previous = key
                await asyncio.sleep(1)

    try:
        deadline = time.monotonic() + 30
        while True:
            if agent.returncode is not None:
                raise RuntimeError(f"Agent exited during startup: {agent.returncode}")
            try:
                first = await statistics()
                if len(first["server"]) == 3:
                    break
            except RuntimeError as error:
                report("agent.startup.wait", error=str(error))
            if time.monotonic() > deadline:
                raise RuntimeError("Agent did not publish all three backends")
            await asyncio.sleep(0.25)
        await command(HEALTH, "--endpoint", ENDPOINT, "--check", "startup")
        await command(HEALTH, "--endpoint", ENDPOINT, "--check", "liveness")
        load_task = asyncio.create_task(load())
        monitor_task = asyncio.create_task(monitor())
        probe = partial(chaos.healthy_paths, client.base_url, str(WORK / "public/ca.crt"))
        experiment_task = asyncio.create_task(run_waves(settings, client, probe, report))
        done, _ = await asyncio.wait(
            (load_task, monitor_task, experiment_task), return_when=asyncio.FIRST_COMPLETED,
        )
        for task in done:
            task.result()
        if experiment_task not in done:
            raise RuntimeError("An observation task ended before the experiment")
        stop.set()
        load_task.cancel()
        try:
            await load_task
        except asyncio.CancelledError:
            pass
        await monitor_task
        last = await statistics()
        outcomes = counter_delta(
            first["tacacsrs:local-ingress"]["service-operation"],
            last["tacacsrs:local-ingress"]["service-operation"],
        )
        if not has_connected(last):
            raise RuntimeError("No upstream connection succeeded; the experiment is inconclusive")
        if not any(row["requests"] for row in outcomes):
            raise RuntimeError("No load reached agent ingress; inspect load.log")
        summary = {
            "scenario": settings["scenario"], "waves": len(settings["waves"]),
            "all_endpoints_cold_samples": cold_samples, "samples": samples,
            "reproduced": cold_samples > 0, "load_batches": load_runs,
            "load_nonzero_exits": load_nonzero_exits,
            "outcomes": outcomes,
            "admission": last["tacacsrs:local-ingress"]["admission"],
        }
        (WORK / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        report("experiment.completed", **summary)
        return 2 if summary["reproduced"] else 0
    finally:
        stop.set()
        for task in (load_task, monitor_task, experiment_task):
            if task is not None and not task.done():
                task.cancel()
        tasks = [task for task in (load_task, monitor_task, experiment_task) if task is not None]
        failures = [
            result for result in await asyncio.gather(*tasks, return_exceptions=True)
            if isinstance(result, Exception)
        ]
        for error in failures:
            report("background.task.failed", error=str(error))
        try:
            await asyncio.to_thread(client.restore)
        finally:
            await stop_process(agent)
            http.shutdown()
            http.server_close()
            thread.join()
            agent_log.close()
            load_log.close()
            events.close()
        if failures:
            raise ExceptionGroup("Experiment background tasks failed", failures)


if __name__ == "__main__":
    raise SystemExit(asyncio.run(run()))
