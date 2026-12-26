"""
VOID SENTINEL - Core Execution Engine
Author: CipherGhost
License: MIT

This engine does what most open-source adversary emulation tools don't:
it VALIDATES that each simulated technique actually left the expected
artifact behind, instead of just reporting "command exited with code 0".

Design principles (derived from analyzing why tools like Caldera and
Atomic Red Team create friction or false confidence):
  1. Zero heavy dependencies - pure stdlib + pyyaml only
  2. Self-validating - every technique proves it worked, not just ran
  3. Safe-by-design - every technique is reversible and non-destructive
  4. Randomized indicators - no fixed signature across runs
  5. Cross-platform - Linux techniques fully testable, Windows via same engine
"""

import os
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
    print("Missing dependency. Run: pip install pyyaml --break-system-packages")
    sys.exit(1)

TECHNIQUES_DIR = Path(__file__).parent / "techniques"
HISTORY_FILE = Path.home() / ".void_sentinel" / "history.json"


def random_suffix(n=6):
    """Generates a random alphanumeric suffix so indicators differ every run.
    This directly addresses the 'known agent signature' failure mode:
    a static filename/registry-key/process-name gets fingerprinted by
    defenders after the first public release. A randomized suffix means
    every execution leaves a slightly different footprint, same as how
    real adversaries vary their tooling between campaigns."""
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=n))


class TechniqueResult:
    def __init__(self, technique_id, name, tactic, platform_name):
        self.technique_id = technique_id
        self.name = name
        self.tactic = tactic
        self.platform = platform_name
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
        return self.__dict__


class Technique:
    """Loads and represents one YAML-defined technique."""

    def __init__(self, yaml_path):
        with open(yaml_path, "r") as f:
            data = yaml.safe_load(f)
        self.id = data["id"]
        self.name = data["name"]
        self.tactic = data["tactic"]
        self.platform = data["platform"]
        self.description = data.get("description", "")
        self.execution_steps = data["execution"]
        self.artifact_check = data["artifact_check"]
        self.detection_hint = data.get("detection_hint", "")
        self.cleanup_steps = data.get("cleanup", [])
        self.risk_note = data.get("risk_note", "")
        self._context = {}

    def _render(self, template):
        """Fills {{token}} placeholders in commands with per-run random values."""
        for key, val in self._context.items():
            template = template.replace("{{" + key + "}}", str(val))
        return template

    def run(self, dry_run=True):
        result = TechniqueResult(self.id, self.name, self.tactic, self.platform)
        start = time.time()

        # Every run gets a fresh random token - this is the anti-fingerprinting
        # mechanism. Whatever the technique creates (file, reg key, task name)
        # includes this token so it's never the same twice.
        self._context["rand"] = random_suffix()
        self._context["marker"] = f"vs_{random_suffix(8)}"
        self._context["rand_port"] = str(random.randint(49152, 65000))

        if dry_run:
            result.executed = True
            result.artifact_detail = "DRY RUN - no commands executed"
            result.detection_status = "unknown"
            result.duration_ms = int((time.time() - start) * 1000)
            return result

        # --- 1. EXECUTE ---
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
            return result

        # --- 2. VALIDATE ARTIFACT (the step most tools skip) ---
        # This is the core fix for Atomic Red Team's main weakness: we don't
        # just trust that the command succeeded, we independently check that
        # the expected evidence actually exists on disk/registry/process list.
        check_cmd = self._render(self.artifact_check["command"])
        try:
            proc = subprocess.run(
                check_cmd, shell=True, capture_output=True, timeout=10, text=True
            )
            expected = self.artifact_check.get("expect_in_output", "")
            if expected:
                result.artifact_confirmed = expected in proc.stdout
            else:
                result.artifact_confirmed = proc.returncode == 0
            result.artifact_detail = proc.stdout.strip()[:300]
        except Exception as e:
            result.artifact_confirmed = False
            result.artifact_detail = f"Validation check failed: {e}"

        # --- 2b. CHECK DETECTION (did local audit tooling actually log this?) ---
        try:
            from . import detectors
            run_end = datetime.now(timezone.utc)
            run_start = datetime.fromtimestamp(start, tz=timezone.utc)
            status, detail = detectors.validate_detection(self.id, run_start, run_end)
            result.detection_status = status
            result.detection_detail = detail
        except Exception as e:
            result.detection_status = "unknown"
            result.detection_detail = f"Detection check error: {e}"

        # --- 3. CLEANUP (always, even if validation failed) ---
        for step in self.cleanup_steps:
            cmd = self._render(step)
            try:
                subprocess.run(cmd, shell=True, capture_output=True, timeout=10)
            except Exception:
                pass
        result.cleaned_up = True

        result.duration_ms = int((time.time() - start) * 1000)
        return result


def load_techniques(target_platform=None):
    """Discovers all YAML technique files for the given platform
    (or current platform if none specified)."""
    if target_platform is None:
        target_platform = "windows" if platform.system() == "Windows" else "linux"
    folder = TECHNIQUES_DIR / target_platform
    techniques = []
    if not folder.exists():
        return techniques
    for f in sorted(folder.glob("*.yaml")):
        try:
            techniques.append(Technique(f))
        except Exception as e:
            print(f"Warning: failed to load {f.name}: {e}")
    return techniques


def save_run_to_history(results):
    """Appends this campaign's score to a local history file so the
    dashboard can show trend-over-time -- this is the 'addictive' hook:
    users come back to see if their detection coverage improved."""
    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    history = []
    if HISTORY_FILE.exists():
        try:
            history = json.loads(HISTORY_FILE.read_text())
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
    HISTORY_FILE.write_text(json.dumps(history, indent=2))
    return entry
