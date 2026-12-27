# VOID SENTINEL

**Simple, hardened, safe-by-design Purple Team (Red + Blue) detection validation engine.**

Author: **CipherGhost** · Version: **0.3.0** · License: MIT (with attribution) · Part of the VOID CIPHER / CipherGhost Series

> New here? Start with the full beginner guide: **[docs/HOW_TO_USE.md](./docs/HOW_TO_USE.md)**

---

## Install (1 command — works on Kali, Ubuntu & Windows)

### Linux / Kali / Ubuntu / macOS
```bash
git clone https://github.com/nitin56-pro/void-sentinel.git && cd void-sentinel && bash install.sh
```
`install.sh` automatically creates a local `.venv` (avoiding Kali/Debian PEP 668 `externally-managed-environment` errors!) and sets up the global `void-sentinel` launcher in `~/.local/bin/`.

### Windows (PowerShell)
```powershell
git clone https://github.com/nitin56-pro/void-sentinel.git; cd void-sentinel; .\install.ps1
```
After installing on Windows, you can also just **double-click `start.bat`** anytime.

### Manual / Zero-Install Fallbacks
- **Using `pipx` (Kali/Ubuntu):** `sudo apt install -y pipx && pipx install -e .`
- **No install (run directly):**
  ```bash
  # Kali/Ubuntu: sudo apt install -y python3-yaml  (usually pre-installed)
  python3 -m voidsentinel check
  python3 -m voidsentinel test
  ```

Pure Python + one dependency (`pyyaml`).

---

## How to Use (Simple Commands for Everyone)

| Command | What it does | Risk |
|---|---|---|
| `void-sentinel` | Open the friendly interactive menu | None |
| `void-sentinel learn` | Plain-English guide (Red/Blue/Purple, MITRE ATT&CK, verdicts) | None |
| `void-sentinel check` | Security self-check (SHA-256 manifest, safety policy, history chain, logs) | None |
| `void-sentinel test` | Safe quick preview — **nothing executes** | None |
| `void-sentinel scan` | Quick authorized test + opens Purple Team HTML report | Authorized only |
| `void-sentinel full` | Full authorized test + opens Purple Team HTML report | Authorized only |
| `void-sentinel list` | List all available tests (`--platform all` for Windows & Linux) | None |
| `void-sentinel tui` | Interactive Terminal UI (optional `.[watch]` extras) | None (prompts before live runs) |
| `void-sentinel watch` | Live Watch mode (packets, connections, processes — read-only) | None (prompts before firing keys `1`–`5`) |
| `void-sentinel gui` | Open the Desktop GUI | None |

### Optional: Interactive Terminal UI (`tui`) & Live Watch (`watch`)

Want a live, Wireshark-inspired terminal monitor for packets, new connections, and new processes (powered by `textual`, `psutil`, and `scapy`)?

```bash
# Linux / Kali / Ubuntu (adds optional watch deps inside .venv)
bash install.sh --with-watch

# Windows (PowerShell)
.\install.ps1 -WithWatch

# Or inside an existing venv:
pip install -e ".[watch]"

void-sentinel tui      # Full keyboard-navigable terminal UI (d/e/w/h/q)
void-sentinel watch    # Jump straight into Live Watch mode
```

*Note: On Linux, packet capture needs raw socket access (`sudo` or `cap_net_raw`). Without it, Watch mode gracefully keeps the connection and process monitors running.*

### Power-User / Nmap-Style Flags

```bash
void-sentinel --info T1059.001
void-sentinel --profile quick --purple
void-sentinel --tactic Discovery --execute --accept-terms --json discovery.json
void-sentinel --technique T1082,T1016 --execute --open
void-sentinel --playbook --platform all
```

Every live execution displays an **Authorized Use & No-Liability Disclaimer** and requires typing `I AGREE` (or passing `--accept-terms` for automation).

---

## Security & Hardening Built Into VOID SENTINEL

To protect users against tampered techniques, injection bugs, and accidental misuse:

- **SHA-256 Integrity Manifest** (`voidsentinel/techniques_manifest.json`) — verifies every built-in technique YAML before execution; modified or unlisted YAMLs are blocked by default.
- **Safety Policy Guard** (`voidsentinel/security.py`) — rejects destructive/malicious patterns (`rm -rf /`, real log clears like `wevtutil cl Security`, `curl | sh`, `Invoke-Expression`, `/etc/shadow`, reverse shells, etc.).
- **Strict Input Validation** — `shell=False` argument lists in `detectors.py`, allowlisted Windows Event Logs, strict integer Event IDs, and regex-validated `auditd` keys & CSPRNG (`secrets`) tokens.
- **Tamper-Evident History** — SHA-256 hash-chained `~/.void_sentinel/history.json` entries verified by `void-sentinel check`.
- **CSP-Locked HTML Reports** — strict `Content-Security-Policy: default-src 'none'` + full HTML escaping, zero external requests, works offline.

*Honest note: no software can guarantee being 100% unhackable. Always verify with `void-sentinel check`, pull only from trusted sources, keep your OS patched, and never execute untrusted custom YAML files.*

---

## Built for Both Teams (Purple Team)

- **Red Team:** 17 safe, inert, reversible MITRE ATT&CK simulations with CSPRNG markers (`{{marker}}`, `{{rand}}`, `{{rand_port}}`), independent artifact confirmation, and guaranteed cleanup.
- **Blue Team:** Multi-log telemetry validation (Windows `Security`, `PowerShell/Operational`, `Sysmon/Operational`, Linux `auditd`), honest `DETECTED` / `MISSED` / `UNKNOWN` verdicts, copyable SIEM queries, mitigations, trend dashboard, and `--json` export.

---

## Included Techniques (17 Safe Simulations)

### Windows (8)
| ID | Tactic | Technique |
|---|---|---|
| `T1053.005` | Persistence | Scheduled Task Persistence (disabled decoy task) |
| `T1547.001` | Persistence | Registry Run Key Persistence (`HKCU` only) |
| `T1059.001` | Execution | PowerShell Encoded Command (harmless marker write) |
| `T1070.001` | Defense Evasion | Event Log Clear Pattern (custom decoy log only) |
| `T1564.001` | Defense Evasion | Hidden File Attribute (`attrib +h` on temp file) |
| `T1082` | Discovery | System Information Discovery (`whoami`/`hostname`/`ver`) |
| `T1016` | Discovery | Network Configuration Discovery (`ipconfig`/`route`) |
| `T1552.001` | Credential Access | Credentials In Files Search (decoy `%TEMP%` folder only) |

### Linux (9)
| ID | Tactic | Technique |
|---|---|---|
| `T1053.003` | Persistence | Cron Job Persistence (harmless marker cron) |
| `T1059.004` | Execution | Temporary Shell Script Execution (`/tmp` echo script) |
| `T1070.002` | Defense Evasion | Log File Clearing Pattern (decoy `/tmp` log truncate) |
| `T1564.001` | Defense Evasion | Hidden Dotfile Staging (decoy `/tmp` dotfile) |
| `T1082.001` | Discovery | Privilege & System Discovery (`id`/`uname`/`sudo -n -l`) |
| `T1016` | Discovery | Network Configuration Discovery (`ip`/`ss`) |
| `T1552.001` | Credential Access | Credentials In Files Search (decoy `/tmp` folder only) |
| `T1005` | Collection | Local Data Staging Archive (dummy `/tmp` `.tar.gz`) |
| `T1071.001` | Command and Control | C2 Beacon Pattern (`127.0.0.1` loopback only) |

---

## Authorized Use & Disclaimer

**VOID SENTINEL is strictly for authorized security testing, education, and defensive detection validation on systems you own or have explicit written permission to test.**

You are solely responsible for your actions. The author(s) and contributors assume **no liability** for misuse, unauthorized testing, or security alerts triggered on target systems. See [LICENSE](./LICENSE).

---

*VOID SENTINEL — CipherGhost Series. If you fork this, keep the attribution.*
