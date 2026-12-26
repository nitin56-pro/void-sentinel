# VOID SENTINEL

**Nmap-simple, safe-by-design Purple Team (Red + Blue) detection validation engine.**

Author: **CipherGhost** · Version: **0.2.0** · License: MIT (with attribution) · Part of the VOID CIPHER / CipherGhost Series

---

## Why VOID SENTINEL?

Most free adversary emulation tools suffer from one of three problems:

| Problem | Typical Tool | What VOID SENTINEL Does Instead |
|---|---|---|
| Setup friction | Complex multi-service stacks (Docker, Go, Node, GBs of RAM) | Pure Python + one dependency (`pyyaml`). Install & run in under 2 minutes. |
| Blind execution | Runs a test and leaves you guessing if it worked or got caught | **Self-validates** the expected artifact first, then checks real local audit logs (`auditd` / Windows Event Log / PowerShell Operational / Sysmon). |
| One-sided tooling | Only helps Red Team execute | Built for **Purple Team**: every test pairs a safe Red simulation with Blue log sources, SIEM query hints, and mitigation steps. |

If no audit logging is available, VOID SENTINEL honestly reports **`UNKNOWN`** instead of faking a pass.

---

## Install (one command)

```bash
git clone https://github.com/nitin56-pro/void-sentinel.git
cd void-sentinel
pip install -e .
```

After installing, run **`void-sentinel`** directly from anywhere — just like `nmap`!
*(You can also run `python -m voidsentinel` without installing.)*

---

## Nmap-Simple Usage

```bash
# Interactive wizard menu (great for beginners)
void-sentinel

# Launch the desktop GUI
void-sentinel --gui

# List all available techniques (Windows & Linux)
void-sentinel --list --platform all

# Inspect a full Red + Blue playbook card for any technique
void-sentinel --info T1059.001

# Quick Purple Team dry-run preview (nothing is executed)
void-sentinel --profile quick --purple

# Execute a quick authorized test & open the HTML Purple Team report
void-sentinel --profile quick --execute --open

# Filter by MITRE tactic or specific IDs + export JSON for Blue Team
void-sentinel --tactic Discovery --execute --accept-terms --json report.json
void-sentinel --technique T1082,T1016 --execute

# Full Blue Team playbook (all log sources, SIEM queries & mitigations)
void-sentinel --playbook --platform all
```

Every live run requires explicit authorization confirmation (interactive `I AGREE` prompt or `--accept-terms` for automation).

---

## What Both Teams Get

- **Red Team:** Safe, inert, reversible MITRE ATT&CK-mapped simulations with per-run randomized markers (`{{rand}}`, `{{marker}}`, `{{rand_port}}`), independent artifact confirmation, automatic cleanup (even on failure), and timing metrics.
- **Blue Team:** Multi-log detection validation (Windows `Security`, `PowerShell/Operational`, `Sysmon/Operational`, and Linux `auditd` per-technique keys), honest `DETECTED` / `MISSED` / `UNKNOWN` verdicts, copyable SIEM query snippets, actionable mitigations, trend tracking (`~/.void_sentinel/history.json`), self-contained HTML reports (`~/.void_sentinel/reports/`), and `--json` export.

---

## Included Techniques (17 Safe Simulations)

### Windows (8)
| ID | Tactic | Technique | Profile |
|---|---|---|---|
| `T1053.005` | Persistence | Scheduled Task Persistence (disabled decoy task) | `quick`, `full`, `persistence`, `purple` |
| `T1547.001` | Persistence | Registry Run Key Persistence (`HKCU` only) | `quick`, `full`, `persistence`, `purple` |
| `T1059.001` | Execution | PowerShell Encoded Command (harmless marker write) | `quick`, `full`, `execution`, `purple` |
| `T1070.001` | Defense Evasion | Event Log Clear Pattern (custom decoy log only) | `full`, `evasion`, `purple` |
| `T1564.001` | Defense Evasion | Hidden File Attribute (`attrib +h` on temp file) | `full`, `evasion`, `purple` |
| `T1082` | Discovery | System Information Discovery (`whoami`/`hostname`/`ver`) | `quick`, `full`, `discovery`, `purple` |
| `T1016` | Discovery | Network Configuration Discovery (`ipconfig`/`route`) | `full`, `discovery`, `purple` |
| `T1552.001` | Credential Access | Credentials In Files Search (decoy `%TEMP%` folder only) | `full`, `credential`, `purple` |

### Linux (9)
| ID | Tactic | Technique | Profile |
|---|---|---|---|
| `T1053.003` | Persistence | Cron Job Persistence (harmless marker cron) | `quick`, `full`, `persistence`, `purple` |
| `T1059.004` | Execution | Temporary Shell Script Execution (`/tmp` echo script) | `quick`, `full`, `execution`, `purple` |
| `T1070.002` | Defense Evasion | Log File Clearing Pattern (decoy `/tmp` log truncate) | `full`, `evasion`, `purple` |
| `T1564.001` | Defense Evasion | Hidden Dotfile Staging (decoy `/tmp` dotfile) | `full`, `evasion`, `purple` |
| `T1082.001` | Discovery | Privilege & System Discovery (`id`/`uname`/`sudo -n -l`) | `quick`, `full`, `discovery`, `purple` |
| `T1016` | Discovery | Network Configuration Discovery (`ip`/`ss`) | `full`, `discovery`, `purple` |
| `T1552.001` | Credential Access | Credentials In Files Search (decoy `/tmp` folder only) | `quick`, `full`, `credential`, `purple` |
| `T1005` | Collection | Local Data Staging Archive (dummy `/tmp` `.tar.gz`) | `full`, `collection`, `purple` |
| `T1071.001` | Command and Control | C2 Beacon Pattern (`127.0.0.1` loopback only) | `full`, `c2`, `purple` |

---

## Adding Your Own Technique

Drop a YAML file into `voidsentinel/techniques/linux/` or `voidsentinel/techniques/windows/` — no code changes needed. Include `id`, `name`, `tactic`, `platform`, `execution`, `artifact_check`, `cleanup`, plus optional Purple Team fields (`risk_level`, `profiles`, `auditd_key` or `event_ids`, `log_sources`, `siem_query`, `mitigation`).

---

## Authorized Use & Disclaimer

**VOID SENTINEL is strictly for authorized security testing, education, and defensive detection validation on systems you own or have explicit written permission to test.**

Every technique is intentionally inert, reversible, and non-destructive — never real malware or exploits. However, **you are solely responsible for how you use this tool**. The author(s) and contributors assume **no liability** for misuse, unauthorized testing, policy violations, or security alerts generated on target systems. See [LICENSE](./LICENSE).

---

*VOID SENTINEL — CipherGhost Series. If you fork this, keep the attribution.*
