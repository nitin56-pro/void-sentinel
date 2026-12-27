"""
VOID SENTINEL - Beginner-Friendly & Nmap-Simple Purple Team CLI
Author: CipherGhost
License: MIT

Super-simple one-word commands for anyone:
    void-sentinel              # Interactive step-by-step wizard
    void-sentinel start        # Interactive step-by-step wizard
    void-sentinel test         # Quick safe preview (dry run, zero risk)
    void-sentinel scan         # Quick live authorized check + opens HTML report
    void-sentinel full         # Full live authorized check + opens HTML report
    void-sentinel learn        # Plain-English guide (Red/Blue/Purple + MITRE + SIEM)
    void-sentinel check        # Security self-check (SHA-256 integrity + history + logs)
    void-sentinel list         # Show all available techniques
    void-sentinel tui          # Interactive terminal UI (optional: .[watch])
    void-sentinel watch        # Live packet / connection / process monitor
    void-sentinel gui          # Open Desktop GUI

Power-user / Nmap-style flags also supported:
    void-sentinel --profile quick --purple
    void-sentinel --tactic Discovery --execute --accept-terms --json out.json
    void-sentinel --technique T1082,T1016 --execute --open
    void-sentinel --info T1059.001
"""

import sys
import json
import shutil
import platform
import argparse
import webbrowser
from pathlib import Path
from datetime import datetime

from . import __version__
from . import engine
from . import report
from . import security


BANNER = r"""
 __   __  ____  ____  ____     ___  ____  _  _  ____  ____  __    __  __
(  ) / _)(_  _)(_  _)(_  _)   / __)(  __)( \( )(_  _)(_  _)(  )  (  \/  )
 )(  ) \  )(    )(   _)(_   ( (__  ) _)  )  (   )(    )(   )(__  (      )
(__)(____)(__)  (__) (____)   \___)(____)(_)\_) (__)  (__) (____) \__/\__/

          CipherGhost Series :: Purple Team Detection Validation v""" + __version__

DISCLAIMER = """
+------------------------------------------------------------------------+
|  AUTHORIZED USE & NO-LIABILITY DISCLAIMER                              |
|                                                                        |
|  VOID SENTINEL runs ONLY inert, reversible detection-validation checks |
|  for Purple Team (Red + Blue) testing. Run it strictly on systems you  |
|  OWN or have explicit WRITTEN authorization to test.                   |
|                                                                        |
|  You are solely responsible for your actions. The author(s) and        |
|  contributors assume NO LIABILITY for misuse, unauthorized testing,    |
|  service disruption, or security alerts triggered on target systems.   |
+------------------------------------------------------------------------+
"""

PROFILES = ["quick", "full", "purple", "persistence", "execution", "evasion", "credential", "discovery", "collection", "c2"]

EXAMPLES = """
simple commands (for everyone):
  void-sentinel                 Open interactive menu
  void-sentinel test            Safe quick preview (nothing executed)
  void-sentinel scan            Quick authorized test + open HTML report
  void-sentinel full            Full authorized test + open HTML report
  void-sentinel learn           Beginner guide (Red, Blue, Purple, MITRE)
  void-sentinel check           Verify file integrity (SHA-256) & readiness
  void-sentinel list            List all available tests
  void-sentinel tui             Interactive terminal UI (needs .[watch])
  void-sentinel watch           Live packet/connection/process monitor
  void-sentinel gui             Open the Desktop GUI

nmap-style flags (for power users):
  void-sentinel --profile quick --purple
  void-sentinel --info T1059.001
  void-sentinel --tactic Discovery --execute --accept-terms --json out.json
  void-sentinel --technique T1082,T1016 --execute --open
  void-sentinel --playbook --platform all
"""


def _confirm_disclaimer(accept_terms=False):
    """Requires explicit authorization confirmation before executing live tests."""
    print(DISCLAIMER)
    if accept_terms:
        print("Terms accepted via --accept-terms.\n")
        return True
    try:
        ans = input("Do you own or have written authorization to test this host? Type 'I AGREE' to continue: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        return False
    if ans.upper() != "I AGREE":
        print("Authorization not confirmed. Aborting safely (nothing was executed).")
        return False
    print()
    return True


def _print_technique_list(techniques):
    if not techniques:
        print("No techniques found for the selected filters.")
        return
    print(f"{'ID':<12}{'OS':<9}{'Tactic':<22}{'Integrity':<10}{'Name'}")
    print("-" * 96)
    for t in techniques:
        print(f"{t.id:<12}{t.platform:<9}{t.tactic:<22}{t.integrity_status:<10}{t.name}")
    print(f"\n{len(techniques)} technique(s) loaded.")


def _print_purple_card(t):
    print("=" * 76)
    print(f"{t.id}  |  {t.name}")
    print(f"OS: {t.platform}  |  Tactic: {t.tactic}  |  Risk: {t.risk_level}  |  Integrity: {t.integrity_status}")
    print("-" * 76)
    print("[RED TEAM - Simulation]")
    print(f"  {t.description}")
    print(f"  Safety note: {t.risk_note}")
    print("\n[BLUE TEAM - Detection & Defense]")
    if t.log_sources:
        print("  Log sources:")
        for src in t.log_sources:
            print(f"    - {src}")
    if t.siem_query:
        print(f"  SIEM query : {t.siem_query}")
    if t.mitigation:
        print(f"  Mitigation : {t.mitigation}")
    elif t.detection_hint:
        print(f"  Hint       : {t.detection_hint}")
    print("=" * 76 + "\n")


def _print_learn_guide():
    print("""
=== VOID SENTINEL — PLAIN-ENGLISH BEGINNER GUIDE ===

1. What does this tool do?
   It safely checks: "If an attacker tried a common trick on my computer,
   would my security logs catch it?" Every test uses dummy files/markers
   and cleans itself up right after running.

2. Red Team vs Blue Team vs Purple Team:
   - Red Team   : Plays the attacker (runs safe test patterns).
   - Blue Team  : Plays the defender (watches logs, alerts & SIEM).
   - Purple Team: Both together! Run a test -> check if logs caught it -> fix gaps.

3. What is MITRE ATT&CK?
   A free global list of real attacker techniques with ID codes:
     T1053.005  = Scheduled Task (Persistence)
     T1059.001  = Encoded PowerShell (Execution)
     T1547.001  = Windows Registry Run Key (Persistence)
     T1082      = System Info Discovery (Recon)
     T1552.001  = Searching Files for Passwords (Decoy folder only)

4. What do the verdicts mean?
   - DETECTED : Your local audit logs recorded the test activity!
   - MISSED   : Logs are active, but no matching event was recorded (gap to fix).
   - UNKNOWN  : Required logging (like Sysmon / auditd) is not installed or enabled.
                VOID SENTINEL never fakes a pass!

5. Quickest way to start:
   Step 1: void-sentinel check     (verify tool integrity & log readiness)
   Step 2: void-sentinel test      (100% safe preview — nothing runs)
   Step 3: void-sentinel scan      (live test + opens HTML report)
   Step 4: void-sentinel full      (all tests for your OS + HTML report)

Note: No software can guarantee being 100% unhackable. Always verify SHA-256
hashes with 'void-sentinel check', keep your OS updated, and only test systems
you own or have written permission to test.
""")


def _run_self_check():
    print("=== VOID SENTINEL — SECURITY & INTEGRITY SELF-CHECK ===\n")
    ok = True

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 9)
    print(f"[{'OK' if py_ok else 'FAIL'}] Python version : {py_ver} (requires >= 3.9)")
    ok = ok and py_ok

    print(f"[OK]   OS detected    : {platform.system()} ({engine.detect_platform()})")

    # Check YAML integrity manifest
    manifest = security.load_manifest()
    if not manifest:
        print("[WARN] Manifest       : techniques_manifest.json missing!")
        ok = False
    else:
        modified = 0
        unlisted = 0
        verified = 0
        for f in sorted(engine.TECHNIQUES_DIR.rglob("*.yaml")):
            status, detail = security.verify_technique_integrity(f, engine.TECHNIQUES_DIR)
            if status == "ok":
                verified += 1
            elif status == "modified":
                modified += 1
                print(f"[FAIL] {detail}")
                ok = False
            elif status == "unlisted":
                unlisted += 1
                print(f"[WARN] {detail}")
        if modified == 0 and unlisted == 0:
            print(f"[OK]   Technique YAML : {verified}/{verified} files match SHA-256 manifest.")
        else:
            print(f"[WARN] Technique YAML : {verified} ok, {modified} modified, {unlisted} unlisted.")

    # Check safety-policy validation across all YAML files
    loaded = engine.load_techniques("all")
    print(f"[OK]   Safety policy  : {len(loaded)} technique(s) passed schema & safety checks.")

    # Check tamper-evident history hash chain
    if engine.HISTORY_FILE.exists():
        try:
            history = json.loads(engine.HISTORY_FILE.read_text(encoding="utf-8"))
            chain_ok, chain_msg, _ = security.verify_history_chain(history)
            print(f"[{'OK' if chain_ok else 'FAIL'}] History chain  : {chain_msg}")
            ok = ok and chain_ok
        except Exception as e:
            print(f"[WARN] History file   : could not parse ({e})")
    else:
        print("[OK]   History chain  : no history file yet (will be hash-chained on first run).")

    # Check local telemetry readiness
    if platform.system() == "Windows":
        has_ps = shutil.which("powershell") is not None
        print(f"[{'OK' if has_ps else 'WARN'}] PowerShell     : {'available' if has_ps else 'not found'}")
        print("[INFO] Tip            : Enable Sysmon & PowerShell Script Block Logging (4104) for full Blue Team visibility.")
    else:
        has_auditd = shutil.which("ausearch") is not None
        print(f"[{'OK' if has_auditd else 'WARN'}] auditd tools   : {'ausearch found' if has_auditd else 'not installed (verdicts will report UNKNOWN)'}")

    print("\nOverall status:", "HEALTHY" if ok else "REVIEW WARNINGS ABOVE")


def _execute_campaign(
    target_platform=None,
    tactic=None,
    profile=None,
    technique_ids=None,
    execute=False,
    purple=False,
    open_report=False,
    json_path=None,
    accept_terms=False,
    allow_custom_yaml=False,
):
    techniques = engine.load_techniques(target_platform)
    techniques = engine.filter_techniques(
        techniques, tactic=tactic, profile=profile, ids=technique_ids
    )
    if not techniques:
        print("No techniques matched your platform/profile/tactic/ID filter.")
        print("Tip: run 'void-sentinel list --platform all' to see available IDs.")
        return

    if execute and target_platform == "all":
        print("Note: --platform all is for listing/playbook/dry-run. Switching execution to current OS.")
        techniques = engine.filter_techniques(
            engine.load_techniques(None), tactic=tactic, profile=profile, ids=technique_ids
        )
        if not techniques:
            print("No techniques available for the current OS with those filters.")
            return

    if execute and not _confirm_disclaimer(accept_terms=accept_terms):
        return

    mode = "EXECUTE (Live Authorized Test)" if execute else "DRY RUN (safe preview — run 'void-sentinel scan' or add --execute)"
    print(f"Mode     : {mode}")
    print(f"Profile  : {profile or 'custom/all'}")
    print(f"OS       : {target_platform or engine.detect_platform()}")
    print(f"Purple   : {'ON (Red + Blue guidance)' if purple else 'Standard'}")
    print(f"Queued   : {len(techniques)} technique(s)\n")

    results = []
    for i, t in enumerate(techniques, 1):
        print(f"[{i}/{len(techniques)}] {t.id:<10} :: {t.name} ... ", end="", flush=True)
        res = t.run(dry_run=not execute, allow_custom=allow_custom_yaml)
        results.append(res)
        if not execute:
            print(f"queued (dry run, integrity={t.integrity_status})")
            if purple:
                print(f"     [BLUE] Logs : {'; '.join(t.log_sources) if t.log_sources else 'n/a'}")
                if t.siem_query:
                    print(f"     [BLUE] SIEM : {t.siem_query}")
                if t.mitigation:
                    print(f"     [BLUE] Fix  : {t.mitigation}")
            continue

        if res.execution_error and not res.executed:
            print(f"BLOCKED ({res.execution_error})")
            continue

        status_str = {
            "detected": "DETECTED",
            "missed": "MISSED",
            "unknown": "UNKNOWN",
        }.get(res.detection_status, "?")
        artifact_str = "ok" if res.artifact_confirmed else "FAILED"
        print(f"artifact={artifact_str} detection={status_str} marker={res.marker} ({res.duration_ms}ms)")
        if purple or res.detection_status in ("missed", "unknown"):
            print(f"     [BLUE] {res.detection_detail}")
            if purple and res.siem_query:
                print(f"     [BLUE] SIEM : {res.siem_query}")

    if not execute:
        print("\nDry run complete — no commands were executed.")
        print("Next step: run 'void-sentinel scan' (or add --execute) to validate live logs and get a report.")
        return

    history_entry = engine.save_run_to_history(results)
    history = []
    if engine.HISTORY_FILE.exists():
        try:
            history = json.loads(engine.HISTORY_FILE.read_text(encoding="utf-8"))
        except Exception:
            history = []

    report_dir = Path.home() / ".void_sentinel" / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    report.generate_html_report(results, history, report_path, purple_mode=True)

    if json_path:
        saved_json = report.generate_json_report(results, json_path)
        print(f"JSON report : {saved_json}")

    print(f"\nCoverage    : {history_entry['coverage_pct']}% ({history_entry['detected']}/{history_entry['total_techniques']} detected)")
    print(f"Artifacts   : {history_entry['artifacts_confirmed']}/{history_entry['total_techniques']} confirmed")
    print(f"HTML report : {report_path}")

    if open_report:
        webbrowser.open(f"file://{report_path.resolve()}")


def _launch_tui(start_in_watch=False):
    """Launches the optional Textual TUI / Live Watch dashboard gracefully."""
    try:
        from . import tui
    except ImportError:
        print("\nTUI / Live Watch requires optional dependencies (textual, psutil, scapy).")
        print("Install them cleanly inside your venv with:")
        print('  pip install -e ".[watch]"')
        print("  (or on Kali/Linux: bash install.sh --with-watch)")
        return
    tui.run_tui(start_in_watch=start_in_watch)


def _interactive_wizard():
    """Friendly step-by-step interactive menu for normal users."""
    print(BANNER)
    print(DISCLAIMER)
    os_name = engine.detect_platform()
    print(f"Detected OS: {os_name.upper()}\n")
    print("Choose an option:")
    print("  1) Safe Preview       (void-sentinel test  — nothing runs)")
    print("  2) Quick Purple Scan  (void-sentinel scan  — live + HTML report)")
    print("  3) Full Purple Scan   (void-sentinel full  — all OS tests + report)")
    print("  4) Beginner Guide     (void-sentinel learn — Red/Blue/Purple/MITRE)")
    print("  5) Security Self-Check(void-sentinel check — SHA-256 integrity)")
    print("  6) Run by MITRE Tactic")
    print("  7) List all tests (Windows & Linux)")
    print("  8) Terminal UI / TUI  (void-sentinel tui   — optional .[watch])")
    print("  9) Live Watch Mode    (void-sentinel watch — packets/conns/procs)")
    print(" 10) Open Desktop GUI")
    print(" 11) Exit\n")

    try:
        choice = input("Select [1-11]: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nExiting.")
        return

    if choice == "1":
        _execute_campaign(profile="quick", purple=True, execute=False)
    elif choice == "2":
        _execute_campaign(profile="quick", purple=True, execute=True, open_report=True)
    elif choice == "3":
        _execute_campaign(profile="full", purple=True, execute=True, open_report=True)
    elif choice == "4":
        _print_learn_guide()
    elif choice == "5":
        _run_self_check()
    elif choice == "6":
        techs = engine.load_techniques(os_name)
        tactics = sorted({t.tactic for t in techs})
        print("\nAvailable tactics:", ", ".join(tactics))
        tactic = input("Enter tactic name: ").strip()
        exec_ans = input("Execute live? (y/N): ").strip().lower() == "y"
        _execute_campaign(tactic=tactic, purple=True, execute=exec_ans, open_report=exec_ans)
    elif choice == "7":
        _print_technique_list(engine.load_techniques("all"))
    elif choice == "8":
        _launch_tui(start_in_watch=False)
    elif choice == "9":
        _launch_tui(start_in_watch=True)
    elif choice == "10":
        from .gui import launch_gui
        launch_gui()
    else:
        print("Goodbye.")


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="void-sentinel",
        description="VOID SENTINEL - Simple, hardened, safe-by-design Purple Team detection validation",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"VOID SENTINEL {__version__}")

    # Nmap-style flags
    parser.add_argument("--gui", action="store_true", help="Launch the desktop GUI interface")
    parser.add_argument("--list", action="store_true", help="List available techniques")
    parser.add_argument("--info", metavar="ID", help="Show full Red + Blue playbook card for a technique ID")
    parser.add_argument("--playbook", action="store_true", help="Print full Blue Team playbook (logs, SIEM queries, fixes)")
    parser.add_argument("--profile", choices=PROFILES, default=None, help="Scan profile (quick, full, purple, discovery, etc.)")
    parser.add_argument("--platform", choices=["linux", "windows", "all"], default=None, help="Target platform (default: current OS)")
    parser.add_argument("--tactic", default=None, help="Filter by MITRE ATT&CK tactic")
    parser.add_argument("--technique", "-t", default=None, help="Comma-separated technique IDs or prefixes")
    parser.add_argument("--purple", action="store_true", help="Enable Purple Team output (Red + Blue guidance)")
    parser.add_argument("--execute", action="store_true", help="Actually execute simulations (default is safe dry-run)")
    parser.add_argument("--accept-terms", action="store_true", help="Accept authorized-use disclaimer non-interactively")
    parser.add_argument("--allow-custom-yaml", action="store_true", help="Allow running custom/unverified YAML techniques (use with caution)")
    parser.add_argument("--open", action="store_true", help="Open the HTML report in your browser when finished")
    parser.add_argument("--json", metavar="FILE", default=None, help="Also save results as structured JSON")

    # Simple one-word subcommands for normal users
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("start", help="Open the friendly interactive menu")
    sub.add_parser("wizard", help="Open the friendly interactive menu")
    sub.add_parser("test", help="Safe quick preview (nothing executed)")
    scan_p = sub.add_parser("scan", help="Quick authorized live check + open HTML report")
    scan_p.add_argument("--accept-terms", action="store_true")
    scan_p.add_argument("--json", metavar="FILE", default=None)
    full_p = sub.add_parser("full", help="Full authorized live check + open HTML report")
    full_p.add_argument("--accept-terms", action="store_true")
    full_p.add_argument("--json", metavar="FILE", default=None)
    sub.add_parser("learn", help="Plain-English guide to Red/Blue/Purple & MITRE ATT&CK")
    sub.add_parser("guide", help="Plain-English guide to Red/Blue/Purple & MITRE ATT&CK")
    sub.add_parser("check", help="Security & SHA-256 integrity self-check")
    sub.add_parser("tui", help="Launch interactive terminal UI (optional: .[watch])")
    sub.add_parser("watch", help="Launch live packet/connection/process monitor")
    sub.add_parser("gui", help="Launch the desktop GUI interface")
    list_p = sub.add_parser("list", help="List available techniques")
    list_p.add_argument("--platform", choices=["linux", "windows", "all"], default=None)

    info_p = sub.add_parser("info", help="Show Red + Blue playbook card for a technique")
    info_p.add_argument("technique_id", help="MITRE technique ID (e.g., T1059.001)")

    pb_p = sub.add_parser("playbook", help="Print Purple Team playbook for selected platform")
    pb_p.add_argument("--platform", choices=["linux", "windows", "all"], default=None)

    run_p = sub.add_parser("run", help="Run a detection validation campaign")
    run_p.add_argument("--execute", action="store_true")
    run_p.add_argument("--platform", choices=["linux", "windows", "all"], default=None)
    run_p.add_argument("--profile", choices=PROFILES, default=None)
    run_p.add_argument("--tactic", default=None)
    run_p.add_argument("--technique", "-t", default=None)
    run_p.add_argument("--purple", action="store_true")
    run_p.add_argument("--accept-terms", action="store_true")
    run_p.add_argument("--allow-custom-yaml", action="store_true")
    run_p.add_argument("--open", action="store_true")
    run_p.add_argument("--json", metavar="FILE", default=None)
    return parser


def main():
    parser = _build_parser()
    args = parser.parse_args()

    has_top_action = any([
        args.gui, args.list, args.info, args.playbook, args.profile,
        args.tactic, args.technique, args.execute, args.purple,
    ])

    if (args.command is None and not has_top_action) or args.command in ("start", "wizard"):
        _interactive_wizard()
        return

    if args.command == "tui":
        _launch_tui(start_in_watch=False)
        return

    if args.command == "watch":
        _launch_tui(start_in_watch=True)
        return

    if args.gui or args.command == "gui":
        from .gui import launch_gui
        launch_gui()
        return

    print(BANNER)

    if args.command in ("learn", "guide"):
        _print_learn_guide()
        return

    if args.command == "check":
        _run_self_check()
        return

    if args.command == "test":
        _execute_campaign(profile="quick", purple=True, execute=False)
        return

    if args.command == "scan":
        _execute_campaign(
            profile="quick",
            purple=True,
            execute=True,
            open_report=True,
            accept_terms=args.accept_terms,
            json_path=args.json,
        )
        return

    if args.command == "full":
        _execute_campaign(
            profile="full",
            purple=True,
            execute=True,
            open_report=True,
            accept_terms=args.accept_terms,
            json_path=args.json,
        )
        return

    if args.list or args.command == "list":
        techs = engine.load_techniques(args.platform)
        techs = engine.filter_techniques(techs, tactic=args.tactic, profile=args.profile, ids=args.technique)
        _print_technique_list(techs)
        return

    if args.info or args.command == "info":
        target_id = args.info or args.technique_id
        matches = engine.filter_techniques(engine.load_techniques("all"), ids=target_id)
        if not matches:
            print(f"No technique found matching '{target_id}'.")
            return
        for t in matches:
            _print_purple_card(t)
        return

    if args.playbook or args.command == "playbook":
        techs = engine.load_techniques(args.platform)
        techs = engine.filter_techniques(techs, tactic=args.tactic, profile=args.profile, ids=args.technique)
        if not techs:
            print("No techniques found for playbook.")
            return
        for t in techs:
            _print_purple_card(t)
        return

    _execute_campaign(
        target_platform=args.platform,
        tactic=args.tactic,
        profile=args.profile,
        technique_ids=args.technique,
        execute=args.execute,
        purple=args.purple,
        open_report=args.open,
        json_path=args.json,
        accept_terms=args.accept_terms,
        allow_custom_yaml=args.allow_custom_yaml,
    )


if __name__ == "__main__":
    main()
