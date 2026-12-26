"""
VOID SENTINEL - Desktop interface
"""

import json
import threading
import webbrowser
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, ttk

from . import engine, report


COLORS = {
    "bg": "#0f172a",
    "panel": "#111c31",
    "panel2": "#17243a",
    "text": "#e5eef9",
    "muted": "#97a8be",
    "blue": "#38bdf8",
    "green": "#34d399",
    "amber": "#fbbf24",
    "red": "#fb7185",
    "border": "#263650",
}


class VoidSentinelApp:
    def __init__(root, master):
        root.master = master
        root.running = False
        root.techniques = []
        root.selected_ids = set()
        root.last_report = None

        master.title("VOID SENTINEL")
        master.geometry("1180x760")
        master.minsize(980, 620)
        master.configure(bg=COLORS["bg"])

        root._configure_styles()
        root._build_layout()
        root.reload_techniques()

    def _configure_styles(root):
        style = ttk.Style(root.master)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=COLORS["bg"], foreground=COLORS["text"],
                        fieldbackground=COLORS["panel"], bordercolor=COLORS["border"])
        style.configure("TFrame", background=COLORS["bg"])
        style.configure("Panel.TFrame", background=COLORS["panel"])
        style.configure("TLabel", background=COLORS["bg"], foreground=COLORS["text"])
        style.configure("Muted.TLabel", background=COLORS["panel"], foreground=COLORS["muted"])
        style.configure("Header.TLabel", background=COLORS["panel"], foreground=COLORS["text"],
                        font=("Segoe UI", 20, "bold"))
        style.configure("Subtitle.TLabel", background=COLORS["panel"], foreground=COLORS["muted"],
                        font=("Segoe UI", 10))
        style.configure("TCombobox", fieldbackground=COLORS["panel2"],
                        background=COLORS["panel2"], foreground=COLORS["text"],
                        arrowcolor=COLORS["text"], padding=8)
        style.configure("TButton", padding=(12, 8), relief="flat")
        style.configure("Accent.TButton", background=COLORS["blue"], foreground="#082f49",
                        font=("Segoe UI", 10, "bold"))
        style.map("Accent.TButton", background=[("active", "#7dd3fc")])
        style.configure("Run.TButton", background=COLORS["green"], foreground="#052e22",
                        font=("Segoe UI", 10, "bold"))
        style.map("Run.TButton", background=[("active", "#6ee7b7")])
        style.configure("Treeview",
                        background=COLORS["panel2"], foreground=COLORS["text"],
                        fieldbackground=COLORS["panel2"], borderwidth=0,
                        rowheight=34)
        style.configure("Treeview.Heading",
                        background=COLORS["panel"], foreground=COLORS["muted"],
                        borderwidth=0, font=("Segoe UI", 9, "bold"), relief="flat")
        style.map("Treeview",
                  background=[("selected", "#1e3a5f")],
                  foreground=[("selected", "#ffffff")])
        style.configure("Horizontal.TProgressbar", background=COLORS["blue"],
                        troughcolor=COLORS["panel2"], bordercolor=COLORS["panel"],
                        lightcolor=COLORS["blue"], darkcolor=COLORS["blue"])

    def _build_layout(root):
        master = root.master

        header = ttk.Frame(master, style="Panel.TFrame", padding=(24, 16))
        header.pack(fill="x")
        ttk.Label(header, text="VOID SENTINEL", style="Header.TLabel").pack(side="left")
        ttk.Label(header, text="Detection Validation Engine", style="Subtitle.TLabel").pack(side="left", padx=(12, 0), pady=(5, 0))
        ttk.Label(header, text="AUTHORIZED USE ONLY", style="Subtitle.TLabel",
                  foreground=COLORS["amber"]).pack(side="right", pady=(5, 0))

        main = ttk.Frame(master, padding=(18, 16))
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=0)
        main.columnconfigure(1, weight=1)
        main.rowconfigure(0, weight=1)

        sidebar = ttk.Frame(main, style="Panel.TFrame", padding=16)
        sidebar.grid(row=0, column=0, sticky="ns", padx=(0, 14))

        ttk.Label(sidebar, text="CAMPAIGN SETUP", style="Muted.TLabel",
                  font=("Segoe UI", 9, "bold")).pack(anchor="w")

        ttk.Label(sidebar, text="Platform", style="Muted.TLabel").pack(anchor="w", pady=(14, 5))
        root.platform_var = tk.StringVar(value=("windows" if engine.platform.system() == "Windows" else "linux"))
        root.platform_combo = ttk.Combobox(sidebar, textvariable=root.platform_var,
                                           values=["windows", "linux"], state="readonly", width=20)
        root.platform_combo.pack()
        root.platform_combo.bind("<<ComboboxSelected>>", lambda _e: root.reload_techniques())

        ttk.Label(sidebar, text="MITRE tactic", style="Muted.TLabel").pack(anchor="w", pady=(14, 5))
        root.tactic_var = tk.StringVar(value="All tactics")
        root.tactic_combo = ttk.Combobox(sidebar, textvariable=root.tactic_var,
                                         values=["All tactics"], state="readonly", width=20)
        root.tactic_combo.pack()
        root.tactic_combo.bind("<<ComboboxSelected>>", lambda _e: root.reload_techniques())

        ttk.Label(sidebar, text="Mode", style="Muted.TLabel").pack(anchor="w", pady=(14, 5))
        root.mode_var = tk.BooleanVar(value=False)
        mode_frame = ttk.Frame(sidebar, style="Panel.TFrame")
        mode_frame.pack(fill="x")
        root.preview_check = tk.Checkbutton(mode_frame, text="Preview only (safe)",
                                            variable=root.mode_var,
                                            bg=COLORS["panel"], fg=COLORS["text"],
                                            selectcolor=COLORS["panel2"],
                                            activebackground=COLORS["panel"],
                                            activeforeground=COLORS["text"],
                                            highlightthickness=0, borderwidth=0)
        root.preview_check.pack(anchor="w")

        root.select_all_button = ttk.Button(sidebar, text="Select all",
                                            command=root.select_all, style="TButton")
        root.select_all_button.pack(fill="x", pady=(18, 6))
        root.clear_button = ttk.Button(sidebar, text="Clear selection",
                                        command=root.clear_selection, style="TButton")
        root.clear_button.pack(fill="x")

        root.run_button = ttk.Button(sidebar, text="Run validation",
                                     command=root.start_run, style="Run.TButton")
        root.run_button.pack(fill="x", pady=(18, 6))
        root.open_report_button = ttk.Button(sidebar, text="Open report",
                                             command=root.open_report, style="Accent.TButton",
                                             state="disabled")
        root.open_report_button.pack(fill="x")
        ttk.Button(sidebar, text="Open reports folder",
                   command=root.open_reports_folder).pack(fill="x", pady=(6, 0))

        content = ttk.Frame(main)
        content.grid(row=0, column=1, sticky="nsew")
        content.rowconfigure(1, weight=1)
        content.rowconfigure(3, weight=1)
        content.rowconfigure(4, weight=1)
        content.columnconfigure(0, weight=1)

        ttk.Label(content, text="Available techniques", font=("Segoe UI", 12, "bold")).grid(
            row=0, column=0, sticky="w", pady=(0, 8))

        technique_frame = ttk.Frame(content)
        technique_frame.grid(row=1, column=0, sticky="nsew")
        technique_frame.columnconfigure(0, weight=1)
        technique_frame.rowconfigure(0, weight=1)
        root.technique_tree = ttk.Treeview(
            technique_frame,
            columns=("selected", "id", "tactic", "name"),
            show="headings", selectmode="browse")
        for col, text, width in [
            ("selected", " ", 45),
            ("id", "MITRE ID", 110),
            ("tactic", "Tactic", 130),
            ("name", "Technique", 420),
        ]:
            root.technique_tree.heading(col, text=text)
            root.technique_tree.column(col, width=width, anchor="w",
                                       stretch=(col == "name"))
        root.technique_tree.grid(row=0, column=0, sticky="nsew")
        tree_scroll = ttk.Scrollbar(technique_frame, orient="vertical",
                                    command=root.technique_tree.yview)
        root.technique_tree.configure(yscrollcommand=tree_scroll.set)
        tree_scroll.grid(row=0, column=1, sticky="ns")
        root.technique_tree.bind("<ButtonRelease-1>", lambda _e: root.toggle_selected())

        root.progress = ttk.Progressbar(content, style="Horizontal.TProgressbar",
                                        mode="determinate")
        root.progress.grid(row=2, column=0, sticky="ew", pady=(10, 8))

        ttk.Label(content, text="Run results", font=("Segoe UI", 12, "bold")).grid(
            row=3, column=0, sticky="nw", pady=(0, 8))

        results_frame = ttk.Frame(content)
        results_frame.grid(row=4, column=0, sticky="nsew")
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)
        root.result_tree = ttk.Treeview(
            results_frame,
            columns=("id", "technique", "artifact", "detection", "time"),
            show="headings", selectmode="browse")
        for col, text, width in [
            ("id", "ID", 100),
            ("technique", "Technique", 330),
            ("artifact", "Artifact", 100),
            ("detection", "Detection", 100),
            ("time", "Time", 80),
        ]:
            root.result_tree.heading(col, text=text)
            root.result_tree.column(col, width=width, anchor="w",
                                    stretch=(col == "technique"))
        root.result_tree.grid(row=0, column=0, sticky="nsew")
        result_scroll = ttk.Scrollbar(results_frame, orient="vertical",
                                      command=root.result_tree.yview)
        root.result_tree.configure(yscrollcommand=result_scroll.set)
        result_scroll.grid(row=0, column=1, sticky="ns")

        root.status_var = tk.StringVar(value="Ready")
        status = ttk.Frame(master, style="Panel.TFrame", padding=(18, 8))
        status.pack(fill="x", side="bottom")
        ttk.Label(status, textvariable=root.status_var, style="Subtitle.TLabel",
                  background=COLORS["panel"]).pack(side="left")

    def reload_techniques(root):
        platform_name = root.platform_var.get()
        root.techniques = engine.load_techniques(platform_name)
        tactics = sorted(set(t.tactic for t in root.techniques))
        root.tactic_combo["values"] = ["All tactics"] + tactics
        if root.tactic_var.get() not in ["All tactics"] + tactics:
            root.tactic_var.set("All tactics")
        root.filter_techniques()

    def filter_techniques(root):
        tactic = root.tactic_var.get()
        for item in root.technique_tree.get_children():
            root.technique_tree.delete(item)
        visible = root.techniques
        if tactic != "All tactics":
            visible = [t for t in visible if t.tactic == tactic]
        root.visible_techniques = visible
        for technique in visible:
            checked = "\u2713" if technique.id in root.selected_ids else ""
            root.technique_tree.insert("", "end", iid=technique.id,
                                       values=(checked, technique.id,
                                               technique.tactic, technique.name))
        root.status_var.set(f"{len(root.selected_ids)} selected - {len(visible)} techniques available")

    def toggle_selected(root, technique_id=None):
        if technique_id is None:
            technique_id = root.technique_tree.focus()
        if not technique_id:
            return
        if technique_id in root.selected_ids:
            root.selected_ids.remove(technique_id)
        else:
            root.selected_ids.add(technique_id)
        root.filter_techniques()

    def select_all(root):
        for technique in getattr(root, "visible_techniques", []):
            root.selected_ids.add(technique.id)
        root.filter_techniques()

    def clear_selection(root):
        root.selected_ids.clear()
        root.filter_techniques()

    def start_run(root):
        if root.running:
            return
        techniques = [t for t in root.techniques if t.id in root.selected_ids]
        if not techniques:
            messagebox.showwarning("No techniques selected",
                                   "Double-click techniques or select them to build a campaign.")
            return

        if not root.mode_var.get():
            if not messagebox.askyesno(
                "Confirm authorized execution",
                "Run the selected inert simulations on this machine?\n\n"
                "Only continue if you own this system or are explicitly authorized to test it.",
            ):
                return

        root.running = True
        root.run_button.configure(state="disabled")
        root.open_report_button.configure(state="disabled")
        root.progress.configure(value=0)
        root.status_var.set("Starting campaign...")
        for item in root.result_tree.get_children():
            root.result_tree.delete(item)

        thread = threading.Thread(
            target=root._run_campaign,
            args=(techniques, root.mode_var.get()),
            daemon=True,
        )
        thread.start()

    def _run_campaign(root, techniques, preview):
        results = []
        for index, technique in enumerate(techniques, 1):
            root.master.after(0, root.status_var.set,
                              f"Running {index}/{len(techniques)} - {technique.id}")
            result = technique.run(dry_run=preview)
            results.append(result)
            root.master.after(0, root._add_result, result)
            root.master.after(0, root.progress.configure,
                              {"value": (index / len(techniques)) * 100})

        if preview:
            root.master.after(0, root._finish_preview)
        else:
            root.master.after(0, root._finish_execution, results)

    def _add_result(root, result):
        if result.artifact_detail.startswith("DRY RUN"):
            artifact = "Preview"
        else:
            artifact = "Confirmed" if result.artifact_confirmed else ("N/A" if not result.executed else "Failed")
        detection = result.detection_status.upper()
        root.result_tree.insert("", "end", values=(
            result.technique_id, result.name, artifact,
            detection, f"{result.duration_ms} ms"))

    def _finish_preview(root):
        root.running = False
        root.run_button.configure(state="normal")
        root.progress.configure(value=100)
        root.status_var.set("Preview complete - no commands executed")

    def _finish_execution(root, results):
        history_entry = engine.save_run_to_history(results)
        history = []
        if engine.HISTORY_FILE.exists():
            try:
                history = json.loads(engine.HISTORY_FILE.read_text())
            except json.JSONDecodeError:
                history = []

        report_dir = Path.home() / ".void_sentinel" / "reports"
        report_dir.mkdir(parents=True, exist_ok=True)
        report_path = report_dir / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        report.generate_html_report(results, history, report_path)
        root.last_report = report_path
        root.running = False
        root.run_button.configure(state="normal")
        root.open_report_button.configure(state="normal")
        root.progress.configure(value=100)
        root.status_var.set(
            f"Campaign complete - coverage {history_entry['coverage_pct']}% - "
            f"report saved"
        )

    def open_report(root):
        if root.last_report and root.last_report.exists():
            webbrowser.open(root.last_report.resolve().as_uri())
        else:
            messagebox.showinfo("No report", "Run a campaign first to create a report.")

    def open_reports_folder(root):
        folder = Path.home() / ".void_sentinel" / "reports"
        folder.mkdir(parents=True, exist_ok=True)
        webbrowser.open(folder.resolve().as_uri())


def launch_gui():
    root = tk.Tk()
    VoidSentinelApp(root)
    root.mainloop()
