"""
VOID SENTINEL - Nmap-Simple Purple Team CLI
Author: CipherGhost
License: MIT

Simple, intuitive commands for both Red Team and Blue Team:
    void-sentinel                                   # interactive wizard menu
    void-sentinel --list                            # list all techniques
    void-sentinel --profile quick --purple          # dry-run quick scan + Red/Blue details
    void-sentinel --profile quick --execute --open  # execute + validate + HTML report
    void-sentinel --info T1059.001                  # inspect Red + Blue playbook card
    void-sentinel --tactic Discovery --purple       # filter by MITRE tactic
    void-sentinel --technique T1082,T1016 --execute --accept-terms
"""

import sys
import json
import argparse
import webbrowser
from pathlib import Path
from datetime import datetime

from . import __version__
from . import engine
from . import report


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
examples:
  void-sentinel                                     Launch interactive wizard
  void-sentinel --list                              List techniques for current OS
  void-sentinel --list --platform all               List all Windows & Linux techniques
  void-sentinel --info T1059.001                    Show Red + Blue playbook card
  void-sentinel --profile quick --purple            Dry-run preview with Blue Team queries
  void-sentinel --profile quick --execute --open    Execute + HTML Purple Team report
  void-sentinel --tactic Discovery --execute --accept-terms --json out.json
  void-sentinel --technique T1082,T1016 --execute   Run specific technique IDs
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
    print(f"{'ID':<12}{'OS':<9}{'Tactic':<22}{'Profiles':<28}{'Name'}")
    print("-" * 102)
    for t in techniques:
        profs = ",".join(t.profiles[:3])
        print(f"{t.id:<12}{t.platform:<9}{t.tactic:<22}{profs:<28}{t.name}")
    print(f"\n{len(techniques)} technique(s) loaded.")


def _print_purple_card(t):
    print("=" * 76)
    print(f"{t.id}  |  {t.name}")
    print(f"OS: {t.platform}  |  Tactic: {t.tactic}  |  Risk: {t.risk_level}  |  Profiles: {', '.join(t.profiles)}")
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
):
    techniques = engine.load_techniques(target_platform)
    techniques = engine.filter_techniques(
        techniques, tactic=tactic, profile=profile, ids=technique_ids
    )
    if not techniques:
        print("No techniques matched your platform/profile/tactic/ID filter.")
        print("Tip: run 'void-sentinel --list --platform all' to see available IDs.")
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

    mode = "EXECUTE (Live Authorized Test)" if execute else "DRY RUN (safe preview — add --execute to run)"
    print(f"Mode     : {mode}")
    print(f"Profile  : {profile or 'custom/all'}")
    print(f"OS       : {target_platform or engine.detect_platform()}")
    print(f"Purple   : {'ON (Red + Blue guidance)' if purple else 'Standard'}")
    print(f"Queued   : {len(techniques)} technique(s)\n")

    results = []
    for i, t in enumerate(techniques, 1):
        print(f"[{i}/{len(techniques)}] {t.id:<10} :: {t.name} ... ", end="", flush=True)
        res = t.run(dry_run=not execute)
        results.append(res)
        if not execute:
            print("queued (dry run)")
            if purple:
                print(f"     [BLUE] Logs : {'; '.join(t.log_sources) if t.log_sources else 'n/a'}")
                if t.siem_query:
                    print(f"     [BLUE] SIEM : {t.siem_query}")
                if t.mitigation:
                    print(f"     [BLUE] Fix  : {t.mitigation}")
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
        print("Re-run with --execute (and --accept-terms for non-interactive use) to run and generate a report.")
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


def _interactive_wizard():
    """Friendly Nmap-style interactive launcher when run with no arguments."""
    print(BANNER)
    print(DISCLAIMER)
    os_name = engine.detect_platform()
    print(f"Detected OS: {os_name.upper()}\n")
    print("Choose an option:")
    print("  1) Quick Purple Team Preview (dry run — safe)")
    print("  2) Quick Purple Team Execute (run + HTML report)")
    print("  3) Full Purple Team Execute (all OS techniques + HTML report)")
    print("  4) Run by MITRE Tactic")
    print("  5) View Blue Team Playbook (SIEM queries & mitigations)")
    print("  6) List all techniques (Windows & Linux)")
    print("  7) Open Desktop GUI")
    print("  8) Exit\n")

    try:
        choice = input("Select [1-8]: ").strip()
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
        techs = engine.load_techniques(os_name)
        tactics = sorted({t.tactic for t in techs})
        print("\nAvailable tactics:", ", ".join(tactics))
        tactic = input("Enter tactic name: ").strip()
        exec_ans = input("Execute live? (y/N): ").strip().lower() == "y"
        _execute_campaign(tactic=tactic, purple=True, execute=exec_ans, open_report=exec_ans)
    elif choice == "5":
        for t in engine.load_techniques(os_name):
            _print_purple_card(t)
    elif choice == "6":
        _print_technique_list(engine.load_techniques("all"))
    elif choice == "7":
        from .gui import launch_gui
        launch_gui()
    else:
        print("Goodbye.")


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="void-sentinel",
        description="VOID SENTINEL - Nmap-simple, safe-by-design Purple Team detection validation engine",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"VOID SENTINEL {__version__}")

    # Nmap-style top-level shortcuts
    parser.add_argument("--gui", action="store_true", help="Launch the desktop GUI interface")
    parser.add_argument("--list", action="store_true", help="List available techniques")
    parser.add_argument("--info", metavar="ID", help="Show full Red + Blue playbook card for a technique ID")
    parser.add_argument("--playbook", action="store_true", help="Print full Blue Team playbook (logs, SIEM queries, fixes)")
    parser.add_argument("--profile", choices=PROFILES, default=None, help="Scan profile (e.g., quick, full, purple, discovery)")
    parser.add_argument("--platform", choices=["linux", "windows", "all"], default=None, help="Target platform (default: current OS)")
    parser.add_argument("--tactic", default=None, help="Filter by MITRE ATT&CK tactic (e.g., Discovery, Persistence)")
    parser.add_argument("--technique", "-t", default=None, help="Comma-separated technique IDs or prefixes (e.g., T1082,T1016)")
    parser.add_argument("--purple", action="store_true", help="Enable Purple Team output (Red simulation + Blue detection/SIEM)")
    parser.add_argument("--execute", action="store_true", help="Actually execute simulations (default is safe dry-run preview)")
    parser.add_argument("--accept-terms", action="store_true", help="Accept authorized-use disclaimer non-interactively")
    parser.add_argument("--open", action="store_true", help="Open the HTML report in your browser when finished")
    parser.add_argument("--json", metavar="FILE", default=None, help="Also save results as structured JSON")

    # Backwards-compatible subcommands
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("gui", help="Launch the desktop GUI interface")
    sub.add_parser("wizard", help="Launch interactive wizard menu")
    sub.add_parser("list", help="List available techniques")

    info_p = sub.add_parser("info", help="Show Red + Blue playbook card for a technique")
    info_p.add_argument("technique_id", help="MITRE technique ID (e.g., T1059.001)")

    pb_p = sub.add_parser("playbook", help="Print Purple Team playbook for selected platform")
    pb_p.add_argument("--platform", choices=["linux", "windows", "all"], default=None)

    run_p = sub.add_parser("run", help="Run a detection validation campaign")
    run_p.add_argument("--execute", action="store_true", help="Actually execute techniques (default is dry-run)")
    run_p.add_argument("--platform", choices=["linux", "windows", "all"], default=None)
    run_p.add_argument("--profile", choices=PROFILES, default=None)
    run_p.add_argument("--tactic", default=None)
    run_p.add_argument("--technique", "-t", default=None)
    run_p.add_argument("--purple", action="store_true")
    run_p.add_argument("--accept-terms", action="store_true")
    run_p.add_argument("--open", action="store_true")
    run_p.add_argument("--json", metavar="FILE", default=None)
    return parser


def main():
    parser = _build_parser()
    args = parser.parse_args()

    # Check whether user passed any top-level action flag
    has_top_action = any([
        args.gui, args.list, args.info, args.playbook, args.profile,
        args.tactic, args.technique, args.execute, args.purple,
    ])

    if args.command is None and not has_top_action:
        _interactive_wizard()
        return

    if args.gui or args.command == "gui":
        from .gui import launch_gui
        launch_gui()
        return

    if args.command == "wizard":
        _interactive_wizard()
        return

    print(BANNER)

    if args.list or args.command == "list":
        techs = engine.load_techniques(args.platform or "all" if args.platform == "all" else args.platform)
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
        plat = args.platform
        techs = engine.load_techniques(plat)
        techs = engine.filter_techniques(techs, tactic=args.tactic, profile=args.profile, ids=args.technique)
        if not techs:
            print("No techniques found for playbook.")
            return
        for t in techs:
            _print_purple_card(t)
        return

    # Run campaign (either via `run` subcommand or Nmap-style top-level flags)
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
    )


if __name__ == "__main__":
    main()
