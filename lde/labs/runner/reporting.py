"""Summarize arrival replay artifacts independently of Docker."""

from collections import Counter
import csv
from html import escape
import json
import math
from pathlib import Path
import re
from statistics import median
from string import Template


def percentile(values, fraction):
    if not values:
        return None
    return round(values[math.ceil(fraction * len(values)) - 1] / 1000, 3)


def request_metrics(path, offered):
    counts = Counter()
    latency, lag = [], []
    with path.open() as stream:
        for row in csv.DictReader(stream):
            counts[row["outcome"]] += 1
            due = int(row["scheduled_us"])
            lag.append(int(row["started_us"]) - due)
            if row["outcome"] == "success":
                latency.append(int(row["finished_us"]) - due)
    if counts.total() != offered:
        raise RuntimeError("driver did not account for every scheduled request")
    latency.sort()
    return {
        "outcomes": dict(counts),
        "driver_p99_ms": percentile(sorted(lag), .99),
        "success_ms": {str(p): percentile(latency, p / 100) for p in (50, 90, 99, 99.9, 100)},
    }


def agent_metrics(path):
    regions = Counter()
    devices = {}
    with path.open() as stream:
        for line in stream:
            point = json.loads(line)
            stats = point["data"]
            device = point["device"]
            entry = devices.setdefault(device, {"peak_queue": 0, "regions": {}})
            admission = stats["tacacsrs:local-ingress"]["admission"]
            entry["peak_queue"] = max(entry["peak_queue"], sum(int(r["queued"]) for r in admission))
            entry["queue_full"] = sum(int(r["queue-full-rejections"]) for r in admission)
            for server in stats["server"]:
                name = server["name"]
                diag = server["tacacsrs:diagnostics"]
                record = entry["regions"].setdefault(name, {"peak_sockets": 0, "windows": []})
                record["sessions"] = int(server["statistics"]["sessions"])
                record["peak_sockets"] = max(record["peak_sockets"], int(diag["connected"]))
                record["windows"].extend(int(c["effective-window"]) for c in diag["connection"]
                                         if "effective-window" in c)
    for entry in devices.values():
        for name, record in entry["regions"].items():
            windows = record.pop("windows")
            record["median_window"] = median(windows) if windows else None
            regions[name] += record["sessions"]
    return {"regional_sessions": dict(regions), "devices": devices}


def report(directory, config):
    return {
        "mode": config["mode"], "window": config["window"], "seconds": config["seconds"],
        "devices_offered": config["devices"], "raised": config["raised"],
        **request_metrics(directory / "workload.csv", config["offered"]),
        **agent_metrics(directory / "agent.jsonl"),
    }


def backend_totals(log):
    nodes = {}
    for line in log.splitlines():
        match = re.search(r"(tacplus-\d+-\d+)-\d+\s*\|\s*processed=", line)
        if not match:
            continue
        node = nodes.setdefault(match[1], Counter())
        for key, value in re.findall(r"(\w+)=(\d+)", line):
            if key.startswith("peak_"):
                node[key] = max(node[key], int(value))
            else:
                node[key] += int(value)
    return nodes


def latency_cell(value, ceiling):
    if value is None:
        return '<td aria-label="No successful replies">—</td>'
    width = 100 * value / ceiling if ceiling else 0
    return f'<td class="latency" style="--width:{width:.1f}%">{value:.3f}</td>'


def comparison_row(index, result, ceiling):
    mode = escape(result["mode"])
    trial = f"{index}-{mode}"
    outcomes = result["outcomes"]
    ok = outcomes.get("success", 0)
    nodes = result["backends"].values()
    cells = [f'<th scope="row"><a href="{trial}/summary.json">{mode}</a> '
             f'<a class="settings" href="{trial}/manifest.json">Settings</a></th>']
    for value in (result["window"], ok, sum(outcomes.values()) - ok, result["driver_p99_ms"]):
        cells.append(f"<td>{escape(str(value))}</td>")
    for key in ("50", "99", "99.9"):
        cells.append(latency_cell(result["success_ms"][key], ceiling))
    for region in (1, 2, 3):
        cells.append(f'<td>{result["regional_sessions"][f"lde-region-{region}"]:,}</td>')
    peak = max((node["peak_processing"] for node in nodes), default="—")
    pauses = sum(node["pauses"] for node in nodes)
    match = "Yes" if result["counts_match"] else "No"
    cells.append(f"<td>{peak}</td><td>{pauses:,}</td><td>{match}</td>")
    return "<tr>" + "".join(cells) + "</tr>"


def comparison(folder, results):
    (folder / "comparison.json").write_text(json.dumps(results, indent=2))
    template = Template(Path(__file__).with_name("comparison.html").read_text(encoding="utf-8"))
    ceiling = max(r["success_ms"]["99.9"] or 0 for r in results)
    rows = [comparison_row(i, result, ceiling) for i, result in enumerate(results, 1)]
    first = results[0]
    page = template.substitute(
        rows="\n".join(rows), devices=first["devices_offered"], seconds=first["seconds"],
        rates="Raised" if first["raised"] else "Default", ceiling=ceiling,
    )
    (folder / "index.html").write_text(page, encoding="utf-8")
