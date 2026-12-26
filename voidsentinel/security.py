"""
VOID SENTINEL - Security Hardening & Integrity Verification Module
Author: CipherGhost
License: MIT

Protects the tool itself from accidental misuse or tampered technique files:
  1. Strict regex validation for template tokens (marker, rand, rand_port)
  2. Strict allowlist validation for Windows Event Logs, Event IDs, and auditd keys
  3. Safety policy guard blocking destructive / malicious commands inside YAML files
  4. SHA-256 integrity manifest verification for built-in technique YAMLs
  5. Hash-chained tamper-evident verification for ~/.void_sentinel/history.json
"""

import hashlib
import json
import re
from pathlib import Path

MANIFEST_FILE = Path(__file__).parent / "techniques_manifest.json"
MAX_YAML_BYTES = 64 * 1024

ALLOWED_WINDOWS_LOGS = frozenset({
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Sysmon/Operational",
})

TOKEN_PATTERNS = {
    "rand": re.compile(r"^[a-z0-9]{6}$"),
    "marker": re.compile(r"^vs_[a-z0-9]{8}$"),
    "rand_port": re.compile(r"^(?:49[1-9]\d{2}|5\d{4}|6[0-4]\d{3}|65000)$"),
}

AUDITD_KEY_PATTERN = re.compile(r"^[a-zA-Z0-9_]{1,40}$")
TECHNIQUE_ID_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# Patterns that must never appear in a safe-by-design detection validation YAML
BLOCKED_COMMAND_PATTERNS = [
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f\s+/(?:\s|$|\*)", re.I), "Recursive delete of root filesystem"),
    (re.compile(r"\bmkfs\b", re.I), "Filesystem format command"),
    (re.compile(r"\bdd\s+if=.*\bof=/dev/", re.I), "Raw disk overwrite"),
    (re.compile(r"\bformat\s+[a-z]:", re.I), "Windows drive format"),
    (re.compile(r"\bwevtutil\s+cl\s+[\"']?(security|system|application)[\"']?", re.I), "Attempt to clear real Windows event log"),
    (re.compile(r"\breg\s+delete\s+[\"']?HKLM\\", re.I), "Attempt to delete HKLM system registry key"),
    (re.compile(r"\b(curl|wget)\b.*\|\s*(sh|bash|zsh)", re.I), "Remote pipe-to-shell execution"),
    (re.compile(r"\b(invoke-expression|iex\s*\()", re.I), "Dynamic PowerShell code execution"),
    (re.compile(r"\bmimikatz\b", re.I), "Credential dumping tool reference"),
    (re.compile(r"\breg\s+save\s+.*\\sam\b", re.I), "SAM hive dumping"),
    (re.compile(r"/etc/shadow", re.I), "Attempt to access /etc/shadow"),
    (re.compile(r"\bnc\b.*-e\s+", re.I), "Reverse shell pattern"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", re.I), "Fork bomb pattern"),
]


class SecurityViolation(ValueError):
    """Raised when a technique file, token, or detector parameter fails safety checks."""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_token_context(context):
    """Ensures generated template tokens match strict safe character sets."""
    for key, value in context.items():
        pat = TOKEN_PATTERNS.get(key)
        if pat and not pat.match(str(value)):
            raise SecurityViolation(f"Invalid token value for '{key}'.")
    return True


def validate_auditd_key(key):
    if key is None:
        return None
    key_str = str(key).strip()
    if not AUDITD_KEY_PATTERN.match(key_str):
        raise SecurityViolation(f"Unsafe auditd_key '{key_str}'.")
    return key_str


def validate_event_entry(entry):
    if not isinstance(entry, dict):
        raise SecurityViolation("event_ids entry must be a mapping with 'log' and 'id'.")
    log_name = str(entry.get("log", "Security")).strip()
    if log_name not in ALLOWED_WINDOWS_LOGS:
        raise SecurityViolation(f"Disallowed Windows Event Log name: '{log_name}'.")
    event_id = entry.get("id")
    if not isinstance(event_id, int) or not (1 <= event_id <= 65535):
        raise SecurityViolation(f"Invalid Windows Event ID: '{event_id}'.")
    return {"log": log_name, "id": event_id}


def check_command_safety(command):
    """Blocks destructive or malicious command patterns inside YAML definitions."""
    text = str(command)
    for pattern, reason in BLOCKED_COMMAND_PATTERNS:
        if pattern.search(text):
            raise SecurityViolation(f"Blocked unsafe command ({reason}): {text[:80]}")
    return True


def validate_technique_data(data, yaml_path):
    """Validates YAML schema and safety policy before any execution can occur."""
    if not isinstance(data, dict):
        raise SecurityViolation(f"{yaml_path.name}: YAML root must be a mapping.")

    required = ("id", "name", "tactic", "platform", "execution", "artifact_check")
    for field in required:
        if field not in data:
            raise SecurityViolation(f"{yaml_path.name}: missing required field '{field}'.")

    tid = str(data["id"]).strip()
    if not TECHNIQUE_ID_PATTERN.match(tid):
        raise SecurityViolation(f"{yaml_path.name}: invalid MITRE technique ID '{tid}'.")

    if data["platform"] not in ("linux", "windows"):
        raise SecurityViolation(f"{yaml_path.name}: platform must be 'linux' or 'windows'.")

    if not isinstance(data["execution"], list) or not data["execution"]:
        raise SecurityViolation(f"{yaml_path.name}: 'execution' must be a non-empty list.")

    for cmd in data["execution"]:
        check_command_safety(cmd)

    artifact = data["artifact_check"]
    if not isinstance(artifact, dict) or "command" not in artifact:
        raise SecurityViolation(f"{yaml_path.name}: 'artifact_check.command' is required.")
    check_command_safety(artifact["command"])

    for cmd in data.get("cleanup", []):
        check_command_safety(cmd)

    if data.get("auditd_key") is not None:
        validate_auditd_key(data["auditd_key"])

    for entry in data.get("event_ids", []):
        validate_event_entry(entry)

    return True


def load_manifest():
    if not MANIFEST_FILE.exists():
        return {}
    try:
        data = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
        return data.get("files", {})
    except Exception:
        return {}


def build_manifest(techniques_dir):
    """Generates SHA-256 manifest mapping relative YAML path -> digest."""
    files = {}
    base = Path(techniques_dir)
    for f in sorted(base.rglob("*.yaml")):
        rel = f.relative_to(base).as_posix()
        files[rel] = sha256_file(f)
    payload = {
        "algorithm": "sha256",
        "note": "Integrity manifest for built-in VOID SENTINEL technique definitions.",
        "files": files,
    }
    MANIFEST_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def verify_technique_integrity(yaml_path, techniques_dir):
    """Returns ('ok'|'modified'|'unlisted'|'no_manifest', detail)."""
    manifest = load_manifest()
    if not manifest:
        return "no_manifest", "No integrity manifest found."
    rel = Path(yaml_path).resolve().relative_to(Path(techniques_dir).resolve()).as_posix()
    expected = manifest.get(rel)
    if expected is None:
        return "unlisted", f"Custom/unlisted technique file: {rel}"
    actual = sha256_file(yaml_path)
    if actual != expected:
        return "modified", f"SHA-256 mismatch for {rel} (possible tampering)."
    return "ok", f"SHA-256 verified for {rel}"


def compute_history_hash(entry, prev_hash=""):
    """Computes tamper-evident SHA-256 hash chaining for history.json entries."""
    clean = {k: v for k, v in entry.items() if k not in ("entry_hash",)}
    clean["prev_hash"] = prev_hash
    canonical = json.dumps(clean, sort_keys=True, separators=(",", ":"))
    return sha256_text(canonical)


def verify_history_chain(history):
    """Verifies tamper-evident hash chain across saved run history entries.

    Legacy entries written before hash chaining existed are skipped safely.
    """
    prev_hash = ""
    checked = 0
    for idx, entry in enumerate(history):
        if "entry_hash" not in entry:
            continue
        checked += 1
        if entry.get("prev_hash", "") != prev_hash:
            return False, f"History chain break at entry #{idx + 1} (prev_hash mismatch).", checked
        expected = compute_history_hash(entry, prev_hash)
        if entry.get("entry_hash") != expected:
            return False, f"History entry #{idx + 1} hash mismatch (possible tampering).", checked
        prev_hash = entry["entry_hash"]
    return True, f"{checked} hash-chained history entry/entries verified.", checked
