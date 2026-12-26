"""
VOID SENTINEL - Hardened Detection Validators (Blue Team Telemetry Engine)
Author: CipherGhost
License: MIT

All subprocess invocations use argument lists (shell=False) plus strict
allowlist/regex validation from security.py to eliminate command injection.
"""

import platform
import subprocess
import shutil

from . import security


def _run_args(args, timeout=10):
    try:
        return subprocess.run(
            args, shell=False, capture_output=True, text=True, timeout=timeout
        )
    except Exception:
        return None


def check_linux_detection(technique_id, start_time, end_time, auditd_key=None):
    """Checks whether Linux auditd recorded matching events in the run window."""
    if auditd_key is not None:
        auditd_key = security.validate_auditd_key(auditd_key)

    ausearch = shutil.which("ausearch")
    auditd_running = False
    if ausearch:
        systemctl = shutil.which("systemctl")
        if systemctl:
            proc = _run_args([systemctl, "is-active", "auditd"])
            if proc and "active" in proc.stdout:
                auditd_running = True
        if not auditd_running:
            service = shutil.which("service")
            if service:
                proc = _run_args([service, "auditd", "status"])
                if proc and "running" in proc.stdout.lower():
                    auditd_running = True

    if not ausearch or not auditd_running:
        return "unknown", (
            "auditd not installed or not running on this host - VOID SENTINEL "
            "cannot confirm detection. Install/enable auditd for real verdicts."
        )

    start_str = start_time.strftime("%m/%d/%Y %H:%M:%S")
    if auditd_key:
        proc = _run_args([ausearch, "-ts", start_str, "-k", auditd_key])
        if proc and proc.stdout.strip():
            return "detected", f"auditd recorded event(s) matching key '{auditd_key}'."
        return "missed", (
            f"auditd is running, but no event matched key '{auditd_key}' in this window. "
            f"Verify your audit rules for {technique_id}."
        )

    proc = _run_args([ausearch, "-ts", start_str])
    if proc and proc.stdout.strip():
        return "detected", "auditd recorded events in this execution window."
    return "unknown", f"No auditd key configured for {technique_id}."


TECHNIQUE_EVENT_ID_MAP = {
    "T1547.001": [{"log": "Security", "id": 4657}, {"log": "Microsoft-Windows-Sysmon/Operational", "id": 13}],
    "T1053.005": [{"log": "Security", "id": 4698}, {"log": "Microsoft-Windows-Sysmon/Operational", "id": 1}],
    "T1070.001": [{"log": "Security", "id": 1102}, {"log": "Microsoft-Windows-Sysmon/Operational", "id": 1}],
    "T1059.001": [{"log": "Microsoft-Windows-PowerShell/Operational", "id": 4104}, {"log": "Microsoft-Windows-Sysmon/Operational", "id": 1}],
}


def check_windows_detection(technique_id, start_time, end_time, event_ids=None):
    """Checks allowlisted Windows Event Logs safely via shell=False."""
    if platform.system() != "Windows":
        return "unknown", "Detection check only runs on Windows hosts."

    raw_targets = event_ids or TECHNIQUE_EVENT_ID_MAP.get(technique_id) or []
    targets = [security.validate_event_entry(e) for e in raw_targets]
    if not targets:
        return "unknown", "No Event IDs mapped for this technique yet."

    start_str = start_time.strftime("%Y-%m-%dT%H:%M:%S")
    checked_logs = []
    accessible_logs = 0

    for entry in targets:
        log_name = entry["log"]
        event_id = entry["id"]
        checked_logs.append(f"{log_name} (ID {event_id})")

        ps_script = (
            f"$l = Get-WinEvent -ListLog '{log_name}' -ErrorAction SilentlyContinue; "
            f"if ($l -and $l.IsEnabled) {{ "
            f"Write-Output 'ENABLED'; "
            f"Get-WinEvent -FilterHashtable @{{LogName='{log_name}';Id={event_id};"
            f"StartTime=[datetime]'{start_str}'}} -MaxEvents 3 -ErrorAction SilentlyContinue "
            f"| Select-Object -First 1 -ExpandProperty Id }}"
        )
        proc = _run_args(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script], timeout=12)
        if not proc:
            continue
        out_lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if "ENABLED" in out_lines:
            accessible_logs += 1
            if str(event_id) in out_lines:
                return "detected", f"Matched Event ID {event_id} in '{log_name}' during this run window."

    if accessible_logs == 0:
        return "unknown", (
            f"None of the target logs were accessible/enabled ({', '.join(checked_logs)}). "
            "Run elevated or install/enable Sysmon & Script Block Logging for real verdicts."
        )

    return "missed", (
        f"Checked {', '.join(checked_logs)} - no matching event found. "
        "Review Audit Policy (auditpol /get /category:*), PowerShell logging, or Sysmon rules."
    )


def validate_detection(technique_id, start_time, end_time, auditd_key=None, event_ids=None):
    """Dispatches to the correct platform validator."""
    if platform.system() == "Windows":
        return check_windows_detection(technique_id, start_time, end_time, event_ids=event_ids)
    return check_linux_detection(technique_id, start_time, end_time, auditd_key=auditd_key)
