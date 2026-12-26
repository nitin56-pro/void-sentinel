"""
VOID SENTINEL - Hardened Core Execution Engine (Purple Team: Red + Blue)
Author: CipherGhost
License: MIT

Design principles:
  1. Zero heavy dependencies - pure stdlib + pyyaml only
  2. Self-validating - proves each artifact existed, not just exit code 0
  3. Safe-by-design - inert, reversible, auto-cleanup, safety-policy guarded
  4. Cryptographically random indicators - CSPRNG markers via secrets module
  5. Integrity-verified - SHA-256 manifest check + tamper-evident hash-chained history
  6. Purple Team ready - pairs Red simulations with Blue logs, SIEM queries & fixes
"""

import sys
import time
import uuid
import secrets
import string
import platform
import subprocess
import json
from datetime import datetime, timezone
from pathlib import Path

try:
    import yaml
except ImportError:
    print("Missing dependency. Run: pip install -r requirements.txt")
    sys.exit(1)

from . import security

TECHNIQUES_DIR = Path(__file__).parent / "techniques"
HISTORY_FILE = Path.home() / ".void_sentinel" / "history.json"


def random_suffix(n=6):
    """Generates a CSPRNG alphanumeric suffix so indicators differ every run."""
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def detect_platform():
    """Returns 'windows' or 'linux' based on the current OS."""
    return "windows" if platform.system() == "Windows" else "linux"


class TechniqueResult:
    def __init__(self, technique):
        self.technique_id = technique.id
        self.name = technique.name
        self.tactic = technique.tactic
        self.platform = technique.platform
        self.risk_level = technique.risk_level
        self.risk_note = technique.risk_note
        self.description = technique.description
        self.detection_hint = technique.detection_hint
        self.log_sources = list(technique.log_sources)
        self.siem_query = technique.siem_query
        self.mitigation = technique.mitigation
        self.integrity_status = technique.integrity_status
        self.marker = ""
        self.executed = False
        self.execution_error = None
        self.artifact_confirmed = False
        self.artifact_detail = ""
        self.detection_status = "unknown"  # detected / missed / unknown
        self.detection_detail = ""
        self.cleaned_up = False
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.duration_ms = 0

    def to_dict(self):
        return dict(self.__dict__)


class Technique:
    """Loads, validates, and executes one YAML-defined Purple Team technique."""

    def __init__(self, yaml_path):
        p = Path(yaml_path)
        if p.stat().st_size > security.MAX_YAML_BYTES:
            raise security.SecurityViolation(f"{p.name} exceeds maximum safe YAML size ({security.MAX_YAML_BYTES} bytes).")

        with open(p, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        security.validate_technique_data(data, p)

        self.id = data["id"]
        self.name = data["name"]
        self.tactic = data["tactic"]
        self.platform = data["platform"]
        self.description = (data.get("description") or "").strip()
        self.execution_steps = data["execution"]
        self.artifact_check = data["artifact_check"]
        self.detection_hint = (data.get("detection_hint") or "").strip()
        self.cleanup_steps = data.get("cleanup", [])
        self.risk_note = (data.get("risk_note") or "").strip()
        self.risk_level = data.get("risk_level", "low")
        self.profiles = [pr.lower() for pr in data.get("profiles", ["full", "purple"])]
        self.auditd_key = security.validate_auditd_key(data.get("auditd_key"))
        self.event_ids = [security.validate_event_entry(e) for e in data.get("event_ids", [])]
        self.log_sources = data.get("log_sources", [])
        self.siem_query = (data.get("siem_query") or "").strip()
        self.mitigation = (data.get("mitigation") or "").strip()
        self.yaml_path = p
        self.integrity_status, self.integrity_detail = security.verify_technique_integrity(
            p, TECHNIQUES_DIR
        )
        self._context = {}

    def _render(self, template):
        """Fills {{token}} placeholders after strict token validation."""
        security.validate_token_context(self._context)
        rendered = template
        for key, val in self._context.items():
            rendered = rendered.replace("{{" + key + "}}", str(val))
        security.check_command_safety(rendered)
        return rendered

    def run(self, dry_run=True, allow_custom=False):
        result = TechniqueResult(self)
        start = time.time()

        self._context = {
            "rand": random_suffix(6),
            "marker": f"vs_{random_suffix(8)}",
            "rand_port": str(49152 + secrets.randbelow(65000 - 49152 + 1)),
        }
        security.validate_token_context(self._context)
        result.marker = self._context["marker"]

        if dry_run:
            result.executed = True
            result.artifact_detail = "DRY RUN - no commands executed"
            result.detection_status = "unknown"
            result.detection_detail = "DRY RUN - run 'void-sentinel scan' (or add --execute) to validate live logs."
            result.duration_ms = int((time.time() - start) * 1000)
            return result

        # Refuse tampered or unverified YAML techniques unless explicitly allowed
        if self.integrity_status == "modified" and not allow_custom:
            result.executed = False
            result.execution_error = (
                f"Blocked: integrity check failed ({self.integrity_detail}). "
                "Re-download the clean repository or run 'void-sentinel check'."
            )
            result.detection_detail = result.execution_error
            result.duration_ms = int((time.time() - start) * 1000)
            return result

        if self.integrity_status == "unlisted" and not allow_custom:
            result.executed = False
            result.execution_error = (
                f"Blocked: unlisted custom YAML ({self.integrity_detail}). "
                "Inspect the file carefully and pass --allow-custom-yaml only if you trust it."
            )
            result.detection_detail = result.execution_error
            result.duration_ms = int((time.time() - start) * 1000)
            return result

        # --- 1. EXECUTE (Red Team simulation) ---
        try:
            for step in self.execution_steps:
                cmd = self._render(step)
                subprocess.run(
                    cmd, shell=True, capture_output=True, timeout=15, check=False
                )
            result.executed = True
        except Exception as e:
            result.executed = False
            result.execution_error = str(e)
            result.duration_ms = int((time.time() - start) * 1000)
            self._cleanup()
            result.cleaned_up = True
            return result

        # --- 2. VALIDATE ARTIFACT (Red Team proof) ---
        check_cmd = self._render(self.artifact_check["command"])
        try:
            proc = subprocess.run(
                check_cmd, shell=True, capture_output=True, timeout=10, text=True
            )
            expected = self._render(self.artifact_check.get("expect_in_output", ""))
            if expected:
                result.artifact_confirmed = expected in proc.stdout
            else:
                result.artifact_confirmed = proc.returncode == 0
            result.artifact_detail = proc.stdout.strip()[:300]
        except Exception as e:
            result.artifact_confirmed = False
            result.artifact_detail = f"Validation check failed: {e}"

        # --- 3. VALIDATE DETECTION (Blue Team telemetry check) ---
        try:
            from . import detectors
            run_end = datetime.now(timezone.utc)
            run_start = datetime.fromtimestamp(start, tz=timezone.utc)
            status, detail = detectors.validate_detection(
                self.id,
                run_start,
                run_end,
                auditd_key=self.auditd_key,
                event_ids=self.event_ids,
            )
            result.detection_status = status
            result.detection_detail = detail
        except Exception as e:
            result.detection_status = "unknown"
            result.detection_detail = f"Detection check error: {e}"

        # --- 4. CLEANUP (always reversible) ---
        self._cleanup()
        result.cleaned_up = True

        result.duration_ms = int((time.time() - start) * 1000)
        return result

    def _cleanup(self):
        for step in self.cleanup_steps:
            try:
                cmd = self._render(step)
                subprocess.run(cmd, shell=True, capture_output=True, timeout=10)
            except Exception:
                pass


def load_techniques(target_platform=None):
    """Discovers and validates YAML technique files for 'windows', 'linux', or 'all'."""
    if target_platform is None:
        platforms = [detect_platform()]
    elif target_platform == "all":
        platforms = ["linux", "windows"]
    else:
        platforms = [target_platform]

    techniques = []
    for plat in platforms:
        folder = TECHNIQUES_DIR / plat
        if not folder.exists():
            continue
        for f in sorted(folder.glob("*.yaml")):
            try:
                techniques.append(Technique(f))
            except Exception as e:
                print(f"Security/Load Warning: skipped {f.name}: {e}")
    return techniques


def filter_techniques(techniques, tactic=None, profile=None, ids=None):
    """Filters loaded techniques by tactic, profile, or comma-separated IDs/prefixes."""
    filtered = list(techniques)
    if tactic:
        t_low = tactic.strip().lower()
        filtered = [t for t in filtered if t_low in t.tactic.lower()]
    if profile:
        p_low = profile.strip().lower()
        if p_low != "all":
            filtered = [t for t in filtered if p_low in t.profiles]
    if ids:
        wanted = [x.strip().lower() for x in ids.split(",") if x.strip()]
        filtered = [
            t for t in filtered
            if any(t.id.lower() == w or t.id.lower().startswith(w) for w in wanted)
        ]
    return filtered


def save_run_to_history(results):
    """Appends this campaign's score to a tamper-evident hash-chained history.json."""
    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    history = []
    if HISTORY_FILE.exists():
        try:
            history = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        except Exception:
            history = []

    prev_hash = history[-1].get("entry_hash", "") if history else ""
    total = len(results)
    confirmed = sum(1 for r in results if r.artifact_confirmed)
    detected = sum(1 for r in results if r.detection_status == "detected")

    entry = {
        "run_id": str(uuid.uuid4())[:8],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_techniques": total,
        "artifacts_confirmed": confirmed,
        "detected": detected,
        "coverage_pct": round((detected / total) * 100, 1) if total else 0,
        "results": [r.to_dict() for r in results],
        "prev_hash": prev_hash,
    }
    entry["entry_hash"] = security.compute_history_hash(entry, prev_hash)
    history.append(entry)
    HISTORY_FILE.write_text(json.dumps(history, indent=2), encoding="utf-8")
    return entry
