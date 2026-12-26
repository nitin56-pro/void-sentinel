"""
VOID SENTINEL - CLI
Author: CipherGhost
License: MIT

One-command usage, addressing the #1 failure mode found in research
(Caldera needs Python+Node+Docker+Go+16GB RAM+4-6hr training course):

    python -m voidsentinel run            # dry-run, safe preview
    python -m voidsentinel run --execute   # actually run + validate + report
"""

import sys
import argparse
import webbrowser
from pathlib import Path
from datetime import datetime, timezone

from . import engine
from . import report


BANNER = r"""
 __   __  ____  ____  ____     ___  ____  _  _  ____  ____  __    __  __
(  ) / _)(_  _)(_  _)(_  _)   / __)(  __)( \( )(_  _)(_  _)(  )  (  \/  )
 )(  ) \  )(    )(   _)(_   ( (__  ) _)  )  (   )(    )(   )(__  (      )
(__)(____)(__)  (__) (____)   \___)(____)(_)\_) (__)  (__) (____) \__/\__/

              CipherGhost Series :: Detection Validation Engine
"""


def main():
    parser = argparse.ArgumentParser(
        prog="voidsentinel",
        description="VOID SENTINEL - safe adversary emulation that validates detection",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("gui", help="Open the easy-to-use desktop interface")

    run_p = sub.add_parser("run", help="Run a detection validation campaign")
    run_p.add_argument("--execute", action="store_true",
                        help="Actually execute techniques (default is dry-run preview)")
    run_p.add_argument("--platform", choices=["linux", "windows"], default=None,
                        help="Target platform (default: auto-detect current OS)")
    run_p.add_argument("--tactic", default=None,
                        help="Only run techniques matching this MITRE tactic")
    run_p.add_argument("--open", action="store_true",
                        help="Open the HTML report in your browser when done")

    list_p = sub.add_parser("list", help="List all available techniques")

    args = parser.parse_args()

    if args.command is None:
        from .gui import launch_gui
        launch_gui()
        return

    if args.command == "gui":
        from .gui import launch_gui
        launch_gui()
        return

    print(BANNER)

    if args.command == "list":
        techniques = engine.load_techniques()
        print(f"{'ID':<14}{'Tactic':<22}{'Name'}")
        print("-" * 70)
        for t in techniques:
            print(f"{t.id:<14}{t.tactic:<22}{t.name}")
        print(f"\n{len(techniques)} techniques loaded.")
        return

    if args.command == "run":
        techniques = engine.load_techniques(args.platform)
        if args.tactic:
            techniques = [t for t in techniques if t.tactic.lower() == args.tactic.lower()]

        if not techniques:
            print("No techniques found for this platform/filter.")
            return

        mode = "EXECUTE" if args.execute else "DRY RUN (use --execute to actually run)"
        print(f"Mode: {mode}")
        print(f"Techniques queued: {len(techniques)}\n")

        results = []
        for i, t in enumerate(techniques, 1):
            print(f"[{i}/{len(techniques)}] {t.id} :: {t.name} ... ", end="", flush=True)
            result = t.run(dry_run=not args.execute)
            results.append(result)
            if not args.execute:
                print("queued (dry run)")
                continue
            status_str = {
                "detected": "DETECTED",
                "missed": "MISSED",
                "unknown": "UNKNOWN",
            }.get(result.detection_status, "?")
            artifact_str = "ok" if result.artifact_confirmed else "FAILED"
            print(f"artifact={artifact_str} detection={status_str} ({result.duration_ms}ms)")

        if not args.execute:
            print("\nThis was a dry run - no commands were executed, no report generated.")
            print("Re-run with --execute to actually run the campaign and get a scored report.")
            return

        history_entry = engine.save_run_to_history(results)
        history = []
        if engine.HISTORY_FILE.exists():
            import json
            history = json.loads(engine.HISTORY_FILE.read_text())

        report_dir = Path.home() / ".void_sentinel" / "reports"
        report_dir.mkdir(parents=True, exist_ok=True)
        report_path = report_dir / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        report.generate_html_report(results, history, report_path)

        print(f"\nCoverage score: {history_entry['coverage_pct']}%")
        print(f"Report saved: {report_path}")

        if args.open:
            webbrowser.open(f"file://{report_path.resolve()}")
        return

    parser.print_help()


if __name__ == "__main__":
    main()
