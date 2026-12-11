import argparse
import asyncio
from datetime import datetime
import random
from urllib.parse import quote

from textual import on
from textual.app import App, ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Button, Checkbox, Footer, Label, Select, Static

from chaos import Client, MODES, PROXIES, make_fault


DEFECTS = {
    "latency": ("Latency", "latency"),
    "reset": ("Connection reset", "reset_peer"),
    "down": ("Disconnect", None),
    "stall": ("Silent stall", "timeout"),
    "bandwidth": ("Bandwidth limit", "bandwidth"),
}
NAMES = [proxy["name"] for proxy in PROXIES[:3]]


def proxy_path(name):
    if name not in NAMES:
        raise ValueError(f"Unmanaged proxy: {name}")
    return f"/proxies/{quote(name, safe='')}"


def read_states(client):
    states = client.request("GET", "/proxies")
    if not isinstance(states, dict):
        raise ValueError("Invalid Toxiproxy proxy list")
    managed = {name: states[name] for name in NAMES if name in states}
    for name, state in managed.items():
        if (
            not isinstance(state, dict)
            or not isinstance(state.get("enabled"), bool)
            or not isinstance(state.get("toxics"), list)
        ):
            raise ValueError(f"Invalid Toxiproxy state for {name}")
        for toxic in state["toxics"]:
            if (
                not isinstance(toxic, dict)
                or not isinstance(toxic.get("name"), str)
                or not isinstance(toxic.get("type"), str)
                or toxic.get("stream") not in ("upstream", "downstream")
                or not isinstance(toxic.get("toxicity"), (int, float))
                or not isinstance(toxic.get("attributes"), dict)
            ):
                raise ValueError(f"Invalid toxic state for {name}")
    return managed


def selected(state, kind):
    if kind == "down":
        return not state["enabled"]
    toxic_type = DEFECTS[kind][1]
    return any(toxic["type"] == toxic_type for toxic in state["toxics"])


def status(state):
    if not state["enabled"]:
        return "disconnected", "DISCONNECTED"
    if any(toxic["toxicity"] > 0 for toxic in state["toxics"]):
        return "faulted", "DEFECTS ACTIVE"
    return "clear", "NO DEFECTS"


def set_defect(client, name, kind, enabled, mode):
    path = proxy_path(name)
    state = read_states(client).get(name)
    if state is None:
        raise ValueError(f"Missing managed proxy: {name}")
    if kind == "down":
        client.request("POST", path, {"enabled": not enabled})
        return
    toxic_type = DEFECTS[kind][1]
    for toxic in state["toxics"]:
        if toxic["type"] == toxic_type:
            client.request("DELETE", f"{path}/toxics/{quote(toxic['name'], safe='')}")
    if enabled:
        fault = make_fault(name, kind, MODES[mode], random.SystemRandom())
        for toxic in fault["toxics"]:
            toxic["name"] = f"tui-{kind}-{toxic['stream']}"
            client.request("POST", f"{path}/toxics", toxic)
        if kind == "reset" and state["enabled"]:
            client.request("POST", path, {"enabled": False})
            client.request("POST", path, {"enabled": True})


class ChaosTui(App):
    TITLE = "LDE chaos"
    CSS = """
    Screen { layout: vertical; }
    #toolbar { height: 3; }
    #toolbar Label { width: auto; padding: 1 1 0 1; }
    #severity { width: 20; }
    #notice { height: auto; padding: 0 1; }
    #connection, #action { height: auto; padding: 0 1; }
    #connection { color: $text-muted; }
    #action { color: $warning; }
    #servers { height: 1fr; }
    .server { width: 1fr; min-width: 24; border: solid $primary; padding: 1; }
    .server Button { width: 100%; height: 5; margin-bottom: 1; }
    .server Button.clear { background: #16763b; color: white; }
    .server Button.faulted { background: #a64b00; color: white; }
    .server Button.disconnected { background: #b82020; color: white; }
    .server Button.unavailable { background: #454545; color: white; }
    .server Checkbox { width: 100%; }
    .details { height: auto; margin-top: 1; }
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
        self.pending_action = None
        self.stale = True
        self.action_message = ""

    def compose(self) -> ComposeResult:
        with Horizontal(id="toolbar"):
            yield Label("New defect severity:")
            yield Select(
                [(name, name) for name in MODES],
                value=self.mode, allow_blank=False, id="severity",
            )
        yield Static(
            "Live Toxiproxy state. Running chaos may overwrite manual choices. "
            "Stop the chaos container for exclusive control. Quit keeps faults.",
            id="notice",
        )
        yield Static("Connecting...", id="connection", markup=False)
        yield Static("", id="action", markup=False)
        with Horizontal(id="servers"):
            for index, name in enumerate(NAMES):
                with VerticalScroll(classes="server"):
                    yield Button(f"{name}\nUNAVAILABLE", id=f"server-{index}", classes="unavailable")
                    for kind, (label, _) in DEFECTS.items():
                        yield Checkbox(label, id=f"defect-{index}-{kind}", disabled=True)
                    yield Static("", id=f"details-{index}", classes="details", markup=False)
        yield Footer()

    def on_mount(self):
        self.set_interval(1, self.action_refresh)
        self.action_refresh()

    def action_refresh(self):
        self.start_sync()

    def start_sync(self, action=None):
        if not self.is_running:
            return
        if action:
            if self.changing:
                return
            self.changing = True
            self.action_message = "Applying change..."
        if self.busy:
            if action:
                self.pending_action = action
                self.render_states()
            return
        self.busy = True
        self.render_states()
        self.run_worker(self.sync_state(action))

    async def sync_state(self, action):
        try:
            if action:
                try:
                    await asyncio.to_thread(set_defect, self.client, *action)
                    self.action_message = "Change sent. Displaying live state."
                except (OSError, ValueError) as error:
                    self.action_message = f"Change failed (may be partially applied): {error}"
            try:
                self.states = await asyncio.to_thread(read_states, self.client)
                self.stale = False
                self.query_one("#connection", Static).update(
                    f"{self.client.base_url} | Updated {datetime.now():%H:%M:%S}"
                )
            except (OSError, ValueError) as error:
                self.stale = True
                self.query_one("#connection", Static).update(
                    f"API unavailable; last state is stale: {error}"
                )
        finally:
            self.busy = False
            self.changing = False
            if self.is_running:
                if self.pending_action:
                    pending, self.pending_action = self.pending_action, None
                    self.start_sync(pending)
                else:
                    self.render_states()

    def render_states(self):
        self.query_one("#action", Static).update(self.action_message)
        for index, name in enumerate(NAMES):
            state = self.states.get(name)
            button = self.query_one(f"#server-{index}", Button)
            available = state is not None and not self.stale
            color, text = status(state) if available else (
                "unavailable", "STALE / UNAVAILABLE" if self.stale else "MISSING PROXY"
            )
            button.label = f"{name}\n{text}"
            button.set_classes(color)
            button.disabled = self.changing or not available
            for kind in DEFECTS:
                checkbox = self.query_one(f"#defect-{index}-{kind}", Checkbox)
                with checkbox.prevent(Checkbox.Changed):
                    checkbox.value = selected(state, kind) if state else False
                checkbox.disabled = self.changing or not available
            details = []
            if state:
                for toxic in state["toxics"]:
                    details.append(
                        f"{toxic['type']} ({toxic['stream']}, "
                        f"toxicity {toxic['toxicity']:g})\n"
                        + ", ".join(f"{key}={value}" for key, value in toxic["attributes"].items())
                    )
            self.query_one(f"#details-{index}", Static).update(
                "\n\n".join(details) if details else (
                    "No configured toxics." if state else "No live state."
                )
            )

    @on(Select.Changed, "#severity")
    def severity_changed(self, event):
        self.mode = str(event.value)

    @on(Button.Pressed, ".server Button")
    def toggle_server(self, event):
        index = int(event.button.id.split("-")[1])
        name = NAMES[index]
        if not self.changing and not self.stale and name in self.states:
            self.start_sync((name, "down", self.states[name]["enabled"], self.mode))

    @on(Checkbox.Changed)
    def defect_changed(self, event):
        _, index, kind = event.checkbox.id.split("-", 2)
        name = NAMES[int(index)]
        if not self.changing and not self.stale and name in self.states:
            self.start_sync((name, kind, event.value, self.mode))


def main():
    parser = argparse.ArgumentParser(description="Monitor and control LDE Toxiproxy faults.")
    parser.add_argument("--api", default="http://127.0.0.1:8474")
    parser.add_argument("--mode", choices=MODES, default="standard")
    args = parser.parse_args()
    ChaosTui(Client(args.api), args.mode).run()


if __name__ == "__main__":
    main()
