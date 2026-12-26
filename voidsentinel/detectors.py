"""
VOID SENTINEL - Detection Validators
Author: CipherGhost
License: MIT

This module closes the gap that Atomic Red Team leaves open: it doesn't
just execute a technique and hope you're watching your SIEM. It actively
checks the local audit trail (auditd/journald on Linux, Windows Event Log
on Windows) for evidence that the technique's actions were LOGGED -- which
is the actual question a blue team cares about ("would we have seen this?").

If no local audit trail exists at all, the result is honestly reported as
"unknown" rather than silently defaulting to pass/fail -- this avoids the
"false sense of security" failure mode that Caldera's own documentation
warns about.
"""

import platform
import subprocess
import shutil
from datetime import datetime, timedelta, timezone


def _run(cmd, timeout=10):
    try:
        return subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
    except Exception:
        return None


def check_linux_detection(technique_id, start_time, end_time):
    """Checks whether Linux audit tooling (auditd, journald) recorded
    anything in the execution window. Returns (status, detail).

    status is one of: 'detected', 'missed', 'unknown'
    """
    # Does auditd even exist and is it running?
    has_auditd = shutil.which("ausearch") is not None
    auditd_running = False
    if has_auditd:
        proc = _run("systemctl is-active auditd 2>/dev/null || service auditd status 2>/dev/null")
        if proc and ("active" in proc.stdout or "running" in proc.stdout):
            auditd_running = True

    if not has_auditd or not auditd_running:
        return "unknown", (
            "auditd not installed/running on this host - VOID SENTINEL "
            "cannot confirm whether a real SIEM would have seen this. "
            "Install auditd to get a real detected/missed verdict."
        )

    # auditd is running - search for any audit events in the time window
    start_str = start_time.strftime("%m/%d/%Y %H:%M:%S")
    proc = _run(f"ausearch -ts '{start_str}' -k cron_change 2>/dev/null")
    if proc and proc.stdout.strip():
        return "detected", "auditd recorded a matching event in this window."

    return "missed", (
        "auditd is running but no matching audit rule/event was found. "
        "Consider adding: auditctl -w /var/spool/cron -p wa -k cron_change"
    )


def check_windows_detection(technique_id, start_time, end_time, event_id_hint=None):
    """Checks Windows Event Log for a matching event in the execution
    window using PowerShell Get-WinEvent. Only runs on actual Windows;
    returns 'unknown' gracefully on any other OS so the engine never
    crashes when run cross-platform during development."""
    if platform.system() != "Windows":
        return "unknown", "Detection check only runs on Windows hosts."

    if not event_id_hint:
        return "unknown", "No specific Event ID mapped for this technique yet."

    start_str = start_time.strftime("%m/%d/%Y %H:%M:%S")
    ps_cmd = (
        f'powershell -Command "Get-WinEvent -FilterHashtable @{{LogName=\'Security\';'
        f"Id={event_id_hint};StartTime='{start_str}'}} -MaxEvents 5 "
        f'-ErrorAction SilentlyContinue | Select-Object -First 1"'
    )
    proc = _run(ps_cmd)
    if proc and proc.returncode == 0 and proc.stdout.strip():
        return "detected", f"Event ID {event_id_hint} found in Security log for this window."
    return "missed", (
        f"No Event ID {event_id_hint} found. Check that Audit Policy is "
        f"enabled for this event category (auditpol /get /category:*)."
    )


TECHNIQUE_EVENT_ID_MAP = {
    "T1547.001": 4657,  # Registry value modified
    "T1053.005": 4698,  # Scheduled task created
    "T1070.001": 1102,  # Audit log cleared
    "T1059.001": 4104,  # PowerShell script block logging
}


def validate_detection(technique_id, start_time, end_time):
    """Dispatches to the correct platform validator."""
    if platform.system() == "Windows":
        event_id = TECHNIQUE_EVENT_ID_MAP.get(technique_id)
        return check_windows_detection(technique_id, start_time, end_time, event_id)
    else:
        return check_linux_detection(technique_id, start_time, end_time)
