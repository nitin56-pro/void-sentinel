# How to Use VOID SENTINEL (Beginner Guide)

This guide is written so **anyone** can install, understand, and safely use **VOID SENTINEL** — even on day one in cybersecurity.

---

## 1. What does VOID SENTINEL do?

It safely answers one simple question:

> *"If an attacker tried a common trick on my system, would my security logs catch it?"*

- It **never** uses real malware or destructive payloads.
- It **always** uses dummy temporary files/entries with unique random markers (`vs_xxxxxxxx`).
- It **always** cleans up after itself — even if a check fails.
- It helps **both teams** (**Purple Team**):
  - **Red Team** runs safe, reversible test patterns and confirms each artifact existed.
  - **Blue Team** checks real audit logs, gets copyable SIEM queries, and sees concrete fixes.

---

## 2. Install (1 command — no errors!)

Requires **Python 3.9+**.

### Linux / Kali / Ubuntu / macOS
```bash
git clone https://github.com/nitin56-pro/void-sentinel.git && cd void-sentinel && bash install.sh
```

> **Why `bash install.sh`?** Newer Kali/Ubuntu/Debian systems block raw `pip install` with `externally-managed-environment` (PEP 668). `install.sh` automatically creates a safe `.venv` inside the folder, installs everything cleanly, and puts a `void-sentinel` launcher in `~/.local/bin/` so you never have to activate the venv manually!

### Windows (PowerShell)
```powershell
git clone https://github.com/nitin56-pro/void-sentinel.git; cd void-sentinel; .\install.ps1
```
You can also **double-click `start.bat`** anytime to launch the menu.

### Manual / Fallback Options
- **Using `pipx` (Kali / Ubuntu):**
  ```bash
  sudo apt install -y pipx
  pipx install -e .
  pipx ensurepath
  ```
- **Manual `venv` (if you prefer doing it yourself):**
  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  pip install -e .
  ```
- **No install at all (if `python3-yaml` is already installed on Kali):**
  ```bash
  python3 -m voidsentinel check
  python3 -m voidsentinel test
  ```

---

## 3. Simple Commands (Start Here)

| Command | What it does | Safe? |
|---|---|---|
| `void-sentinel` | Opens the friendly interactive menu | Yes |
| `void-sentinel learn` | Plain-English guide (Red/Blue/Purple, MITRE ATT&CK, verdicts) | Yes |
| `void-sentinel check` | Security self-check (SHA-256 file integrity + history + logs) | Yes |
| `void-sentinel test` | Safe quick preview (shows what would run — **nothing executes**) | Yes |
| `void-sentinel scan` | Runs a quick authorized test & opens the HTML report | Authorized only |
| `void-sentinel full` | Runs all tests for your OS & opens the HTML report | Authorized only |
| `void-sentinel list` | Shows all tests for your OS (add `--platform all` for both) | Yes |
| `void-sentinel gui` | Opens the Desktop GUI | Yes |

### Recommended First-Time Walkthrough
```bash
void-sentinel check      # 1. Verify SHA-256 integrity & readiness
void-sentinel learn      # 2. Understand terms in plain English
void-sentinel test       # 3. Preview what will run (zero risk)
void-sentinel scan       # 4. Type 'I AGREE' on an authorized machine -> view report
```

---

## 4. Reading Your Report

After running `void-sentinel scan` or `void-sentinel full`, a self-contained HTML report is saved in:
- **Windows:** `C:\Users\<you>\.void_sentinel\reports\`
- **Linux:** `~/.void_sentinel/reports/`

Each test shows one of three honest verdicts:
- **`DETECTED`** — Your local audit logs recorded a matching event during the test window.
- **`MISSED`** — Logging is enabled, but no matching event was recorded (a real gap to fix!).
- **`UNKNOWN`** — Required logging (for example `auditd` on Linux or `Sysmon` / PowerShell Script Block Logging on Windows) is not enabled or accessible. **VOID SENTINEL never fakes a pass.**

Click any technique inside the HTML report to expand:
- **Red Team panel:** Description, random marker used, artifact proof, cleanup status, safety note.
- **Blue Team panel:** Log sources, copyable SIEM query hint, and mitigation steps.

---

## 5. Power-User / Automation Flags

```bash
# Inspect one MITRE ATT&CK technique in full
void-sentinel --info T1059.001

# Run only one tactic and export JSON for SIEM/CI
void-sentinel --tactic Discovery --execute --accept-terms --json discovery.json

# Run specific IDs
void-sentinel --technique T1082,T1016 --execute --open

# Print the entire Blue Team playbook (Windows + Linux)
void-sentinel --playbook --platform all
```

---

## 6. Understanding the Built-In Security Protections

VOID SENTINEL includes multiple safeguards to protect users from tampering or misuse:
- **SHA-256 Integrity Manifest (`techniques_manifest.json`):** Refuses to execute built-in YAML files if they are modified or tampered with.
- **YAML Safety Policy:** Blocks destructive/malicious patterns (e.g., `rm -rf /`, `format`, `wevtutil cl Security`, `curl | sh`, `Invoke-Expression`, `/etc/shadow`, reverse shells).
- **Safe Detector Calls:** Uses allowlisted Windows Event Logs, strict integer Event IDs, regex-validated `auditd` keys, and `shell=False` argument lists.
- **CSPRNG Markers:** Uses Python's `secrets` module for unpredictable per-run markers.
- **Tamper-Evident History:** Hash-chains `~/.void_sentinel/history.json` entries (verified by `void-sentinel check`).
- **CSP-Locked Reports:** HTML reports include a strict Content Security Policy (`default-src 'none'`) and escape all dynamic output.

> **Important honesty note:** No software can guarantee being 100% unhackable. Always download from the official repository, run `void-sentinel check` before testing, keep your OS patched, and only test systems you own or have written authorization to test.

---

## 7. Troubleshooting

- **`void-sentinel` command not found:** Run `pip install -e .` again, or use `python -m voidsentinel`.
- **Verdict says `UNKNOWN` on Windows:** Enable PowerShell Script Block Logging (Event ID `4104`), Audit Policy (`auditpol`), or install Sysmon, and run from an elevated terminal if inspecting Security logs.
- **Verdict says `UNKNOWN` on Linux:** Install and start `auditd` and add audit rules matching the technique keys (run `void-sentinel --playbook` to see each rule).
- **Integrity warning in `void-sentinel check`:** Re-clone the official repository before executing tests, or only use `--allow-custom-yaml` for custom YAML files you wrote and audited yourself.
