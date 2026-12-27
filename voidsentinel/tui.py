"""
VOID SENTINEL - Hardened Interactive Terminal UI (TUI)
Author: CipherGhost
License: MIT

Keyboard-navigable terminal dashboard powered by Textual.
Calls the exact same hardened engine.py / security.py / detectors.py / report.py modules.

Security hardening:
  - Escapes ALL dynamic strings via rich.markup.escape (prevents markup/alert spoofing from DNS/process names)
  - Explicit Authorized Use confirmation screen before ANY live technique execution (e or Watch keys 1-5)
  - UTF-8 safe history loading + SHA-256 hash-chain integrity status indicator
  - Full Purple Team HTML report generation
"""

import json
from datetime import datetime
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Header, Footer, DataTable, RichLog, Static, Button, Label, ProgressBar
from textual.screen import Screen, ModalScreen
from textual.binding import Binding
from textual import work
from rich.markup import escape as rich_escape
from rich.text import Text

from . import engine
from . import report as report_mod
from . import security
from . import watch as watch_mod


STATUS_STYLE = {
    "detected": "bold green",
    "missed": "bold red",
    "unknown": "dim white",
}


class ConfirmAuthScreen(ModalScreen[bool]):
    """Requires explicit authorization confirmation before executing live tests."""

    BINDINGS = [Binding("escape,n", "cancel", "Cancel")]

    def __init__(self, action_label="execute live simulations"):
        super().__init__()
        self.action_label = action_label

    def compose(self) -> ComposeResult:
        with Vertical(id="auth-dialog"):
            yield Static("[bold yellow]AUTHORIZED USE & NO-LIABILITY DISCLAIMER[/]", id="auth-title")
            yield Static(
                f"You are about to [bold]{rich_escape(self.action_label)}[/] on this host.\n\n"
                "VOID SENTINEL runs only inert, reversible detection-validation checks.\n"
                "Proceed ONLY if you OWN this system or have explicit WRITTEN authorization.\n"
                "The author(s) assume no liability for misuse or alerts triggered.",
                id="auth-body",
            )
            with Horizontal(id="auth-buttons"):
                yield Button("I Agree (Authorized)", variant="success", id="auth-yes")
                yield Button("Cancel", variant="error", id="auth-no")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "auth-yes")

    def action_cancel(self) -> None:
        self.dismiss(False)


class HistoryScreen(Screen):
    """Shows past campaign scores and SHA-256 hash-chain integrity status."""

    BINDINGS = [Binding("escape,q", "app.pop_screen", "Back")]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Label("  Past Campaign History", id="history-title", classes="section-title")
        yield Static("", id="chain-status", classes="hint")
        table = DataTable(id="history-table")
        table.add_columns("Run ID", "Timestamp", "Techniques", "Detected", "Coverage")
        yield table
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#history-table", DataTable)
        chain_label = self.query_one("#chain-status", Static)
        history = []
        if engine.HISTORY_FILE.exists():
            try:
                history = json.loads(engine.HISTORY_FILE.read_text(encoding="utf-8"))
                chain_ok, chain_msg, _ = security.verify_history_chain(history)
                color = "green" if chain_ok else "bold red"
                chain_label.update(Text.from_markup(f"  [{color}]Integrity: {rich_escape(chain_msg)}[/]"))
            except Exception as e:
                chain_label.update(Text.from_markup(f"  [yellow]Could not read history: {rich_escape(str(e))}[/]"))
                history = []
        for h in reversed(history[-20:]):
            ts = str(h.get("timestamp", ""))[:19].replace("T", " ")
            table.add_row(
                rich_escape(str(h.get("run_id", "?"))),
                rich_escape(ts),
                str(h.get("total_techniques", 0)),
                str(h.get("detected", 0)),
                f"{h.get('coverage_pct', 0)}%",
            )
        if not history:
            self.query_one("#history-title", Label).update("  No runs yet. Go run a campaign first!")


class RunScreen(Screen):
    """Live-updating screen shown while a campaign executes."""

    BINDINGS = [Binding("escape,q", "app.pop_screen", "Back")]

    def __init__(self, techniques, execute: bool):
        super().__init__()
        self.techniques = techniques
        self.execute = execute
        self.results = []

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        mode = "EXECUTING (Authorized)" if self.execute else "DRY RUN (safe preview only)"
        yield Label(f"  {mode}", classes="section-title")
        yield ProgressBar(total=max(1, len(self.techniques)), id="progress", show_eta=False)
        yield RichLog(id="run-log", wrap=True, highlight=False, markup=True)
        yield Static("", id="summary")
        yield Footer()

    def on_mount(self) -> None:
        self.run_campaign()

    @work(thread=True)
    def run_campaign(self) -> None:
        log = self.query_one("#run-log", RichLog)
        progress = self.query_one("#progress", ProgressBar)

        for i, t in enumerate(self.techniques, 1):
            self.app.call_from_thread(
                log.write,
                f"[bold cyan]\\[{i}/{len(self.techniques)}][/] {rich_escape(t.id)} :: {rich_escape(t.name)}",
            )
            result = t.run(dry_run=not self.execute)
            self.results.append(result)

            if not self.execute:
                self.app.call_from_thread(
                    log.write,
                    f"  [dim]queued (dry run, integrity={rich_escape(t.integrity_status)})[/]",
                )
            elif result.execution_error and not result.executed:
                self.app.call_from_thread(
                    log.write,
                    f"  [bold red]BLOCKED:[/] {rich_escape(result.execution_error)}",
                )
            else:
                style = STATUS_STYLE.get(result.detection_status, "white")
                artifact = "[green]confirmed[/]" if result.artifact_confirmed else "[red]FAILED[/]"
                self.app.call_from_thread(
                    log.write,
                    f"  artifact={artifact}  detection=[{style}]{rich_escape(result.detection_status.upper())}[/{style}]  "
                    f"marker={rich_escape(result.marker)} ({result.duration_ms}ms)",
                )
                self.app.call_from_thread(
                    log.write,
                    f"  [dim]Blue: {rich_escape(result.detection_detail)}[/]",
                )
            self.app.call_from_thread(progress.advance, 1)

        summary = self.query_one("#summary", Static)
        if self.execute and self.results:
            entry = engine.save_run_to_history(self.results)
            try:
                history = json.loads(engine.HISTORY_FILE.read_text(encoding="utf-8"))
            except Exception:
                history = []
            report_dir = Path.home() / ".void_sentinel" / "reports"
            report_dir.mkdir(parents=True, exist_ok=True)
            report_path = report_dir / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
            report_mod.generate_html_report(self.results, history, report_path, purple_mode=True)

            color = "green" if entry["coverage_pct"] >= 70 else ("yellow" if entry["coverage_pct"] >= 40 else "red")
            self.app.call_from_thread(
                summary.update,
                Text.from_markup(
                    f"\n[bold {color}]Coverage score: {entry['coverage_pct']}%[/] "
                    f"({entry['detected']}/{entry['total_techniques']} detected)\n"
                    f"[dim]Report saved: {rich_escape(str(report_path))}[/]\n"
                    f"[dim]Press Escape to go back[/]"
                ),
            )
        elif not self.execute:
            self.app.call_from_thread(
                summary.update,
                Text.from_markup(
                    "\n[yellow]This was a dry run - nothing was executed.[/]\n"
                    "[dim]Go back and press 'e' to run authorized validation.[/]"
                ),
            )


class WatchScreen(Screen):
    """Live passive monitoring dashboard: packets, connections, and processes."""

    BINDINGS = [
        Binding("escape,q", "leave", "Stop & go back"),
    ] + [
        Binding(str(i), f"fire('{i}')", f"Fire technique {i}")
        for i in range(1, 6)
    ]

    def __init__(self, techniques):
        super().__init__()
        self.techniques = techniques[:5]
        self.session = watch_mod.WatchSession()
        self._last_pkt_count = 0
        self._last_conn_count = 0
        self._last_proc_count = 0

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(
            "[bold cyan]VOID WATCH[/]  [dim]Live packet / connection / process monitor (read-only)[/]",
            classes="banner",
        )
        with Horizontal():
            with Vertical():
                yield Label(" Live packet feed", classes="section-title")
                yield RichLog(id="pkt-log", wrap=False, highlight=False, markup=True, max_lines=300)
            with Vertical():
                yield Label(" New connections", classes="section-title")
                yield RichLog(id="conn-log", wrap=False, highlight=False, markup=True, max_lines=300)
        yield Label(" New processes", classes="section-title")
        yield RichLog(id="proc-log", wrap=False, highlight=False, markup=True, max_lines=120)
        yield Static("", id="watch-status")
        fire_hint = "  ".join(f"{i}={rich_escape(t.id)}" for i, t in enumerate(self.techniques, 1))
        yield Static(f"[dim]  {fire_hint}    esc = stop & back[/]", classes="hint")
        yield Footer()

    def on_mount(self) -> None:
        status = self.query_one("#watch-status", Static)
        self.session.start()

        warnings = []
        if not self.session.packets.available:
            warnings.append(f"packet capture unavailable ({rich_escape(self.session.packets.error or 'needs sudo/raw socket')})")
        if not self.session.connections.available:
            warnings.append("connection monitor unavailable (install: pip install psutil)")
        if not self.session.processes.available:
            warnings.append("process monitor unavailable (install: pip install psutil)")

        if warnings:
            status.update(Text.from_markup(f"[yellow]Note: {' | '.join(warnings)}[/]"))
        else:
            status.update(Text.from_markup("[green]All monitors live.[/] Press 1-5 to run an authorized test and watch it live."))

        self.set_interval(1.0, self.refresh_feeds)

    def refresh_feeds(self) -> None:
        pkt_log = self.query_one("#pkt-log", RichLog)
        conn_log = self.query_one("#conn-log", RichLog)
        proc_log = self.query_one("#proc-log", RichLog)

        pkt_events, _ = self.session.packets.snapshot()
        for e in pkt_events[self._last_pkt_count:]:
            style = "bold red" if e.flagged else "white"
            extra = f"  [bold red]! {rich_escape(e.detail)}[/]" if e.flagged else ""
            pkt_log.write(f"[dim]{rich_escape(e.timestamp)}[/] [{style}]{rich_escape(e.summary)}[/{style}]{extra}")
        self._last_pkt_count = len(pkt_events)

        conn_events = self.session.connections.snapshot()
        for e in conn_events[self._last_conn_count:]:
            style = "bold red" if e.flagged else "white"
            extra = f"  [bold red]! {rich_escape(e.detail)}[/]" if e.flagged else ""
            conn_log.write(f"[dim]{rich_escape(e.timestamp)}[/] [{style}]{rich_escape(e.summary)}[/{style}]{extra}")
        self._last_conn_count = len(conn_events)

        proc_events = self.session.processes.snapshot()
        for e in proc_events[self._last_proc_count:]:
            proc_log.write(f"[dim]{rich_escape(e.timestamp)}[/] {rich_escape(e.summary)}")
        self._last_proc_count = len(proc_events)

    def action_fire(self, key: str) -> None:
        idx = int(key) - 1
        if idx >= len(self.techniques):
            return
        t = self.techniques[idx]
        if not self.app.auth_confirmed:
            def _after_confirm(agreed: bool) -> None:
                if agreed:
                    self.app.auth_confirmed = True
                    self._start_fire(t)
            self.app.push_screen(ConfirmAuthScreen(f"run {t.id} ({t.name})"), _after_confirm)
            return
        self._start_fire(t)

    def _start_fire(self, t) -> None:
        pkt_log = self.query_one("#pkt-log", RichLog)
        pkt_log.write(f"[bold yellow]>>> Firing {rich_escape(t.id)} :: {rich_escape(t.name)} ...[/]")
        self.run_worker(lambda: self._fire_technique(t), thread=True)

    def _fire_technique(self, t) -> None:
        result = t.run(dry_run=False)
        pkt_log = self.query_one("#pkt-log", RichLog)
        if result.execution_error and not result.executed:
            msg = f"[bold red]>>> {rich_escape(t.id)} BLOCKED: {rich_escape(result.execution_error)}[/]"
        else:
            status = "[green]artifact confirmed[/]" if result.artifact_confirmed else "[red]artifact FAILED[/]"
            msg = f"[bold yellow]>>> {rich_escape(t.id)} finished: {status}, detection={rich_escape(result.detection_status)}[/]"
        self.app.call_from_thread(pkt_log.write, msg)

    def action_leave(self) -> None:
        self.session.stop()
        self.app.pop_screen()


class MainScreen(Screen):
    BINDINGS = [
        Binding("d", "dry_run", "Dry Run (safe)"),
        Binding("e", "execute", "Execute + Validate"),
        Binding("w", "watch", "Live Watch"),
        Binding("h", "history", "History"),
        Binding("q", "app.quit", "Quit"),
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static(
            "[bold cyan]VOID SENTINEL[/]  [dim]CipherGhost Series :: Purple Team Detection Validation[/]",
            classes="banner",
        )
        table = DataTable(id="technique-table", cursor_type="row")
        table.add_columns("ID", "Tactic", "Platform", "Integrity", "Name")
        yield table
        yield Static(
            "[dim]  d = dry run    e = execute + validate    w = live watch    h = history    q = quit[/]",
            classes="hint",
        )
        yield Footer()

    def on_mount(self) -> None:
        self.techniques = engine.load_techniques()
        table = self.query_one("#technique-table", DataTable)
        for t in self.techniques:
            table.add_row(
                rich_escape(t.id),
                rich_escape(t.tactic),
                rich_escape(t.platform),
                rich_escape(t.integrity_status),
                rich_escape(t.name),
            )
        self.title = "VOID SENTINEL"
        self.sub_title = f"{len(self.techniques)} techniques loaded"

    def action_dry_run(self) -> None:
        self.app.push_screen(RunScreen(self.techniques, execute=False))

    def action_execute(self) -> None:
        if not self.app.auth_confirmed:
            def _after_confirm(agreed: bool) -> None:
                if agreed:
                    self.app.auth_confirmed = True
                    self.app.push_screen(RunScreen(self.techniques, execute=True))
            self.app.push_screen(
                ConfirmAuthScreen(f"execute {len(self.techniques)} live simulations"),
                _after_confirm,
            )
            return
        self.app.push_screen(RunScreen(self.techniques, execute=True))

    def action_watch(self) -> None:
        self.app.push_screen(WatchScreen(self.techniques))

    def action_history(self) -> None:
        self.app.push_screen(HistoryScreen())


class VoidSentinelApp(App):
    CSS = """
    .banner { padding: 1 2; background: $boost; }
    .section-title { padding: 1 2; text-style: bold; }
    .hint { padding: 0 2; }
    DataTable { height: 1fr; }
    RichLog { height: 1fr; border: solid $accent; }
    #summary { padding: 1 2; }
    #auth-dialog { width: 72; height: auto; padding: 2 3; border: thick $warning; background: $surface; align: center middle; }
    #auth-title { margin-bottom: 1; }
    #auth-body { margin-bottom: 1; }
    #auth-buttons { height: auto; align: center middle; }
    #auth-buttons Button { margin: 0 1; }
    ConfirmAuthScreen { align: center middle; }
    """
    TITLE = "VOID SENTINEL"

    def __init__(self, start_in_watch=False):
        super().__init__()
        self.start_in_watch = start_in_watch
        self.auth_confirmed = False

    def on_mount(self) -> None:
        self.push_screen(MainScreen())
        if self.start_in_watch:
            techniques = engine.load_techniques()
            self.push_screen(WatchScreen(techniques))


def run_tui(start_in_watch=False):
    app = VoidSentinelApp(start_in_watch=start_in_watch)
    app.run()


if __name__ == "__main__":
    run_tui()
