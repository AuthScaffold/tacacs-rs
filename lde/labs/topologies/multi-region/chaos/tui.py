import argparse
from datetime import datetime
import random
from urllib.parse import quote

from textual import on
from textual.app import App, ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Button, Checkbox, Footer, Label, Select, Static

from chaos import (
    BACKEND_PROXIES,
    Client,
    LOAD_BANDS,
    MODES,
    PROXIES,
    REGION_BACKENDS,
    VIP_PROXIES,
    load_toxics,
    make_fault,
)


DEFECTS = {
    "latency": ("WAN latency", "latency"),
    "reset": ("Connection reset", "reset_peer"),
    "down": ("VIP disconnect", None),
    "stall": ("Silent stall", "timeout"),
    "bandwidth": ("Bandwidth limit", "bandwidth"),
}
MANAGED = (*VIP_PROXIES, *BACKEND_PROXIES)
SEVERITY_MODES = tuple(name for name in MODES if name != "steady")


def proxy_path(name):
    if name not in MANAGED:
        raise ValueError(f"Unmanaged proxy: {name}")
    return f"/proxies/{quote(name, safe='')}"


def read_states(client):
    states = client.request("GET", "/proxies")
    if not isinstance(states, dict):
        raise ValueError("Invalid Toxiproxy proxy list")
    managed = {name: states[name] for name in MANAGED if name in states}
    for name, state in managed.items():
        if (
            not isinstance(state, dict)
            or not isinstance(state.get("enabled"), bool)
            or not isinstance(state.get("toxics"), list)
        ):
            raise ValueError(f"Invalid Toxiproxy state for {name}")
    return managed


def is_injected_vip_toxic(toxic):
    return not toxic["name"].startswith("wan-")


def selected_vip_defect(state, kind):
    if kind == "down":
        return not state["enabled"]
    toxic_type = DEFECTS[kind][1]
    return any(
        is_injected_vip_toxic(t) and t["type"] == toxic_type
        for t in state["toxics"]
    )


def vip_status(state):
    if not state["enabled"]:
        return "disconnected", "VIP DISCONNECTED"
    if any(is_injected_vip_toxic(t) and t["toxicity"] > 0 for t in state["toxics"]):
        return "faulted", "VIP FAULTS ACTIVE"
    if any(t["name"].startswith("wan-") for t in state["toxics"]):
        return "clear", "HEALTHY (WAN RTT)"
    return "clear", "HEALTHY (RAW)"


def infer_load_band(state):
    for toxic in state["toxics"]:
        if toxic["type"] == "latency" and toxic["stream"] == "downstream":
            pair = (
                toxic["attributes"].get("latency", 0),
                toxic["attributes"].get("jitter", 0),
            )
            for band, expected in LOAD_BANDS.items():
                if pair == expected:
                    return band
            return "custom"
    return "off"


def set_vip_defect(client, region, kind, enabled, mode):
    path = proxy_path(region)
    state = read_states(client).get(region)
    if state is None:
        raise ValueError(f"Missing managed proxy: {region}")
    if kind == "down":
        client.request("POST", path, {"enabled": not enabled})
        return
    toxic_type = DEFECTS[kind][1]
    for toxic in state["toxics"]:
        if is_injected_vip_toxic(toxic) and toxic["type"] == toxic_type:
            client.request("DELETE", f"{path}/toxics/{quote(toxic['name'], safe='')}")
    if enabled:
        fault = make_fault(region, kind, MODES[mode], random.SystemRandom())
        for toxic in fault["toxics"]:
            toxic["name"] = f"tui-{kind}-{toxic['stream']}"
            client.request("POST", f"{path}/toxics", toxic)
        if kind == "reset" and state["enabled"]:
            client.request("POST", path, {"enabled": False})
            client.request("POST", path, {"enabled": True})


def set_backend_online(client, node, online):
    client.request("POST", proxy_path(node), {"enabled": online})


def set_backend_load(client, node, band):
    path = proxy_path(node)
    state = read_states(client).get(node)
    if state is None:
        raise ValueError(f"Missing backend proxy: {node}")
    for toxic in state["toxics"]:
        if toxic["name"] == "load-downstream":
            client.request("DELETE", f"{path}/toxics/load-downstream")
    if state["enabled"]:
        for toxic in load_toxics(band):
            client.request("POST", f"{path}/toxics", toxic)


class MultiRegionChaosTui(App):
    TITLE = "Multi-region TACACS+ LDE chaos"
    CSS = """
    Screen { layout: vertical; }
    #toolbar { height: 3; }
    #toolbar Label { width: auto; padding: 1 1 0 1; }
    #severity { width: 20; }
    #notice, #connection, #action { height: auto; padding: 0 1; }
    #connection { color: $text-muted; }
    #action { color: $warning; }
    #regions { height: 1fr; }
    .region { width: 1fr; min-width: 30; border: solid $primary; padding: 1; }
    .vip-btn { width: 100%; height: 4; margin-bottom: 1; }
    .node-btn { width: 100%; height: 3; margin-top: 1; }
    Button.clear { background: #16763b; color: white; }
    Button.faulted { background: #a64b00; color: white; }
    Button.disconnected { background: #b82020; color: white; }
    Button.unavailable { background: #454545; color: white; }
    .section-title { margin-top: 1; text-style: bold; }
    .details { height: auto; margin-top: 1; color: $text-muted; }
    """
    BINDINGS = [
        ("q", "quit", "Quit (keep faults)"),
        ("r", "refresh", "Refresh"),
    ]

    def __init__(self, client, mode="standard"):
        super().__init__()
        self.client = client
        self.mode = mode
        self.states = {}
        self.busy = False
        self.changing = False
        self.action_message = ""

    def compose(self) -> ComposeResult:
        with Horizontal(id="toolbar"):
            yield Label("VIP defect severity:")
            yield Select(
                [(name, name) for name in SEVERITY_MODES],
                value=self.mode,
                allow_blank=False,
                id="severity",
            )
        yield Static(
            "3 regional L4 VIPs x 3 tac_plus-ng backends. Stop chaos container for manual control.",
            id="notice",
        )
        yield Static("Connecting...", id="connection", markup=False)
        yield Static("", id="action", markup=False)
        with Horizontal(id="regions"):
            for r_idx, region in enumerate(VIP_PROXIES):
                with VerticalScroll(classes="region"):
                    yield Button(
                        f"{region}\nUNAVAILABLE",
                        id=f"vip-{r_idx}",
                        classes="vip-btn unavailable",
                    )
                    for kind, (label, _) in DEFECTS.items():
                        yield Checkbox(label, id=f"defect-{r_idx}-{kind}", disabled=True)
                    yield Label("Backend instances (click to drain/restore):", classes="section-title")
                    for n_idx, node in enumerate(REGION_BACKENDS[region]):
                        yield Button(
                            f"{node}: UNAVAILABLE",
                            id=f"node-{r_idx}-{n_idx}",
                            classes="node-btn unavailable",
                        )
                        yield Select(
                            [(f"load: {band}", band) for band in (*LOAD_BANDS, "custom")],
                            value="off",
                            allow_blank=False,
                            id=f"load-{r_idx}-{n_idx}",
                            disabled=True,
                        )
                    yield Static("", id=f"details-{r_idx}", classes="details", markup=False)
        yield Footer()

    def on_mount(self):
        self.set_interval(1.5, self.action_refresh)
        self.action_refresh()

    def action_refresh(self):
        if not self.busy:
            self.run_worker(lambda: self._sync(None), thread=True)

    def _sync(self, mutation):
        self.busy = True
        try:
            if mutation is not None:
                mutation()
            states = read_states(self.client)
            self.call_from_thread(self._render_states, states, None)
        except Exception as error:  # noqa: BLE001
            self.call_from_thread(self._render_states, None, str(error))
        finally:
            self.busy = False

    def _render_states(self, states, error):
        now = datetime.now().strftime("%H:%M:%S")
        if error is not None or states is None:
            self.query_one("#connection", Static).update(f"API error at {now}: {error}")
            return
        self.states = states
        self.query_one("#connection", Static).update(
            f"Connected to {self.client.base_url} (updated {now})"
        )
        self.query_one("#action", Static).update(self.action_message)
        self.changing = True
        try:
            for r_idx, region in enumerate(VIP_PROXIES):
                state = states.get(region)
                vip_btn = self.query_one(f"#vip-{r_idx}", Button)
                for cls in ("clear", "faulted", "disconnected", "unavailable"):
                    vip_btn.remove_class(cls)
                if state is None:
                    vip_btn.add_class("unavailable")
                    vip_btn.label = f"{region}\nMISSING"
                    continue
                cls, label = vip_status(state)
                vip_btn.add_class(cls)
                vip_btn.label = f"{region}\n{label}"
                for kind in DEFECTS:
                    box = self.query_one(f"#defect-{r_idx}-{kind}", Checkbox)
                    box.disabled = False
                    with box.prevent(Checkbox.Changed):
                        box.value = selected_vip_defect(state, kind)
                summary_lines = []
                for toxic in state["toxics"]:
                    summary_lines.append(
                        f"vip {toxic['name']} ({toxic['type']}): {toxic['attributes']}"
                    )
                for n_idx, node in enumerate(REGION_BACKENDS[region]):
                    n_state = states.get(node)
                    n_btn = self.query_one(f"#node-{r_idx}-{n_idx}", Button)
                    n_sel = self.query_one(f"#load-{r_idx}-{n_idx}", Select)
                    for cls in ("clear", "faulted", "disconnected", "unavailable"):
                        n_btn.remove_class(cls)
                    if n_state is None:
                        n_btn.add_class("unavailable")
                        n_btn.label = f"{node}: MISSING"
                        n_sel.disabled = True
                        continue
                    band = infer_load_band(n_state)
                    if not n_state["enabled"]:
                        n_btn.add_class("disconnected")
                        n_btn.label = f"{node}: MAINTENANCE (DOWN)"
                        n_sel.disabled = True
                    else:
                        n_btn.add_class("faulted" if band in ("burst", "overloaded") else "clear")
                        n_btn.label = f"{node}: ONLINE ({band})"
                        n_sel.disabled = False
                        with n_sel.prevent(Select.Changed):
                            n_sel.value = band
                self.query_one(f"#details-{r_idx}", Static).update("\n".join(summary_lines))
        finally:
            self.changing = False

    @on(Select.Changed, "#severity")
    def _on_severity(self, event: Select.Changed):
        if isinstance(event.value, str):
            self.mode = event.value

    @on(Button.Pressed)
    def _on_button(self, event: Button.Pressed):
        if self.busy or self.changing or not event.button.id:
            return
        parts = event.button.id.split("-")
        if parts[0] == "vip":
            region = VIP_PROXIES[int(parts[1])]
            state = self.states.get(region)
            if state is not None:
                down = state["enabled"]
                self.run_worker(
                    lambda: self._sync(lambda: set_vip_defect(self.client, region, "down", down, self.mode)),
                    thread=True,
                )
        elif parts[0] == "node":
            region = VIP_PROXIES[int(parts[1])]
            node = REGION_BACKENDS[region][int(parts[2])]
            state = self.states.get(node)
            if state is not None:
                online = not state["enabled"]
                self.run_worker(
                    lambda: self._sync(lambda: set_backend_online(self.client, node, online)),
                    thread=True,
                )

    @on(Checkbox.Changed)
    def _on_checkbox(self, event: Checkbox.Changed):
        if self.busy or self.changing or event.checkbox.disabled or not event.checkbox.id:
            return
        _, r_str, kind = event.checkbox.id.split("-", 2)
        region = VIP_PROXIES[int(r_str)]
        enabled = event.value
        mode = self.mode
        self.run_worker(
            lambda: self._sync(lambda: set_vip_defect(self.client, region, kind, enabled, mode)),
            thread=True,
        )

    @on(Select.Changed)
    def _on_load_select(self, event: Select.Changed):
        if self.busy or self.changing or event.select.disabled or not event.select.id or not event.select.id.startswith("load-"):
            return
        if not isinstance(event.value, str) or event.value not in LOAD_BANDS:
            return
        _, r_str, n_str = event.select.id.split("-")
        region = VIP_PROXIES[int(r_str)]
        node = REGION_BACKENDS[region][int(n_str)]
        band = event.value
        self.run_worker(
            lambda: self._sync(lambda: set_backend_load(self.client, node, band)),
            thread=True,
        )


def main():
    parser = argparse.ArgumentParser(description="Multi-region TACACS+ chaos TUI")
    parser.add_argument("--api", default="http://127.0.0.1:8474")
    parser.add_argument("--mode", choices=SEVERITY_MODES, default="standard")
    args = parser.parse_args()
    MultiRegionChaosTui(Client(args.api), mode=args.mode).run()


if __name__ == "__main__":
    main()
