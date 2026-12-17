"""Inside the meter container, start independent agents and replay one fleet schedule."""

from contextlib import ExitStack
import json
from pathlib import Path
import time

import chaos
from jitter import agent_process, running, snapshot


def measure(config):
    with ExitStack() as stack:
        endpoints = [stack.enter_context(agent_process(
            config["mode"], config["raised"], device, config["window"]
        )) for device in range(config["devices"])]
        samples = stack.enter_context(open("/out/agent.jsonl", "w"))
        origin = time.monotonic()

        def sample():
            for device, endpoint in enumerate(endpoints):
                now, stats = snapshot(endpoint)
                print(json.dumps({"device": device, "elapsed": now - origin, "data": stats}),
                      file=samples)

        sample()
        with open("/out/schedule.csv") as schedule, open("/out/workload.csv", "w") as output:
            with running(["/binlab/examples/lab_traffic"], stdin=schedule, stdout=output) as driver:
                while driver.poll() is None:
                    if time.monotonic() - origin > config["seconds"] + 30:
                        raise TimeoutError("arrival replay did not drain")
                    time.sleep(0.25)
                    sample()
                if driver.returncode:
                    raise RuntimeError(f"driver exited with status {driver.returncode}")
        sample()


if __name__ == "__main__":
    client = chaos.Client("http://toxiproxy:8474")
    client.validate()
    try:
        config = json.loads(Path("/out/manifest.json").read_text())
        client.apply_baseline(config["region_rtt"], "off")
        measure(config)
    finally:
        client.restore()
