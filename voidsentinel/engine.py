"""
VOID SENTINEL - Core Execution Engine (Purple Team: Red + Blue)
Author: CipherGhost
License: MIT

Design principles:
  1. Zero heavy dependencies - pure stdlib + pyyaml only
  2. Self-validating - every technique proves its artifact existed, not just exit code 0
  3. Safe-by-design - every technique is inert, reversible, and cleans up automatically
  4. Randomized indicators - unique marker per run for anti-fingerprinting & log correlation
  5. Purple Team ready - pairs every Red simulation with Blue log sources, SIEM queries, and mitigations
"""

import sys
import time
import uuid
import random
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

TECHNIQUES_DIR = Path(__file__).parent / "techniques"
HISTORY_FILE = Path.home() / ".void_sentinel" / "history.json"


def random_suffix(n=6):
    """Generates a random alphanumeric suffix so indicators differ every run."""
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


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
    """Loads and represents one YAML-defined Purple Team technique."""

    def __init__(self, yaml_path):
        with open(yaml_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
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
        self.profiles = [p.lower() for p in data.get("profiles", ["full", "purple"])]
        self.auditd_key = data.get("auditd_key")
        self.event_ids = data.get("event_ids", [])
        self.log_sources = data.get("log_sources", [])
        self.siem_query = (data.get("siem_query") or "").strip()
        self.mitigation = (data.get("mitigation") or "").strip()
        self.yaml_path = Path(yaml_path)
        self._context = {}

    def _render(self, template):
        """Fills {{token}} placeholders in commands with per-run random values."""
        for key, val in self._context.items():
            template = template.replace("{{" + key + "}}", str(val))
        return template

    def run(self, dry_run=True):
        result = TechniqueResult(self)
        start = time.time()

        self._context["rand"] = random_suffix()
        self._context["marker"] = f"vs_{random_suffix(8)}"
        self._context["rand_port"] = str(random.randint(49152, 65000))
        result.marker = self._context["marker"]

        if dry_run:
            result.executed = True
            result.artifact_detail = "DRY RUN - no commands executed"
            result.detection_status = "unknown"
            result.detection_detail = "DRY RUN - pass --execute (with authorization) to validate live logs."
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
            # Still attempt cleanup if anything partial was created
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
            cmd = self._render(step)
            try:
                subprocess.run(cmd, shell=True, capture_output=True, timeout=10)
            except Exception:
                pass


def load_techniques(target_platform=None):
    """Discovers YAML technique files for 'windows', 'linux', or 'all'."""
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
                print(f"Warning: failed to load {f.name}: {e}")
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
    """Appends this campaign's score to ~/.void_sentinel/history.json."""
    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    history = []
    if HISTORY_FILE.exists():
        try:
            history = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        except Exception:
            history = []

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
    }
    history.append(entry)
    HISTORY_FILE.write_text(json.dumps(history, indent=2), encoding="utf-8")
    return entry
