# VOID SENTINEL

**A safe-by-design detection validation engine for red and blue teams.**

Author: **CipherGhost** · License: MIT · Part of the VOID CIPHER / CipherGhost Series

---

## Why this exists

Most free adversary emulation tools fail one of three ways:

| Problem | Example | What VOID SENTINEL does instead |
|---|---|---|
| Setup friction | Caldera needs Python + Node.js + Docker + Go + 16GB RAM and a 4-6 hour training course before you're productive | Pure Python + one dependency (`pyyaml`). Running in under 2 minutes. |
| Blind execution | Atomic Red Team runs a technique and leaves you to manually check your SIEM — you never actually know if it worked | Every technique **self-validates**: it independently confirms the expected artifact exists before even asking "was this detected" |
| Fingerprintable | Caldera's default agents are well-known to EDR vendors, so repeated use gets flagged by the tool itself, not the technique | Every run injects a random marker/suffix into filenames, registry keys, and task names — no two runs look identical |

VOID SENTINEL also never defaults to a false "pass". If there's no local audit tooling (auditd on Linux, appropriate audit policy on Windows) to check against, it honestly reports **UNKNOWN** rather than quietly assuming detection worked. That one decision is the difference between a tool that gives real signal and one that gives you a false sense of security — which is the single most-cited failure mode of commercial BAS platforms too.

## What it is / is not

**It is:** a detection-validation and purple-team tool. It simulates the *indicators* (file writes, registry changes, scheduled tasks, log clears) that real attack techniques leave behind, so you can test whether your SIEM/EDR/auditd setup actually catches them.

**It is not:** a vulnerability scanner, an exploitation framework, or a replacement for a real penetration test. It never uses real malware, never exploits a vulnerability, and never performs a destructive action. Every technique is reversible and cleans up after itself automatically, even on failure.

## Install

```bash
git clone https://github.com/nitin56-pro/void-sentinel.git
cd void-sentinel
python3 -m pip install --user .
```

After installation, make sure the Python user bin directory is in `PATH`
(usually `~/.local/bin`). Then run it like a normal Linux command:

```bash
voidsentinel
voidsentinel gui
voidsentinel list
voidsentinel run
```

## Usage

### Easy desktop interface

```bash
python -m voidsentinel gui
```

Or simply run `python -m voidsentinel` without a command. The desktop interface lets you:

- choose the current Windows or Linux platform,
- filter techniques by MITRE tactic,
- select individual techniques or run them all,
- use **Preview only** to safely preview a campaign without executing commands,
- confirm authorized execution from the interface,
- follow live progress and view artifact/detection results,
- open the generated HTML report or reports folder.

### Command line

```bash
# See what's available
python -m voidsentinel list

# Preview what would run (nothing is executed)
python -m voidsentinel run

# Actually run the campaign, validate, and generate a scored report
python -m voidsentinel run --execute --open

# Only test one MITRE tactic
python -m voidsentinel run --execute --tactic Persistence
```

Each run produces:
- A console summary (artifact confirmed? detected? how long did it take?)
- A saved history entry in `~/.void_sentinel/history.json`
- A self-contained HTML dashboard in `~/.void_sentinel/reports/` with a MITRE ATT&CK tactic breakdown and a coverage trend graph across all your past runs

## Adding your own technique

Drop a new YAML file into `voidsentinel/techniques/linux/` or `voidsentinel/techniques/windows/`. No code changes needed. See any existing file for the required fields: `id`, `name`, `tactic`, `platform`, `execution`, `artifact_check`, `cleanup`.

Every command template can use `{{rand}}`, `{{marker}}`, and `{{rand_port}}` — these are generated fresh on every single run specifically so the tool never leaves a static, fingerprintable signature.

## Included techniques (MVP)

| ID | Tactic | Platform |
|---|---|---|
| T1053.003 | Persistence | Linux |
| T1070.002 | Defense Evasion | Linux |
| T1071.001 | Command and Control | Linux |
| T1082.001 | Discovery | Linux |
| T1552.001 | Credential Access | Linux |
| T1547.001 | Persistence | Windows |
| T1053.005 | Persistence | Windows |
| T1059.001 | Execution | Windows |
| T1070.001 | Defense Evasion | Windows |

More techniques are easy to add — see above.

## Roadmap ideas

- SIEM integration hooks (Splunk/Elastic query templates per technique)
- A `--compare` mode to diff two historical runs
- Community technique submissions via pull request
- Optional Slack/Discord webhook when coverage drops between runs

## Safety & legal

Run this only on systems you own or are explicitly authorized to test. Every technique here is intentionally inert (it proves a *pattern*, not a real exploit) but the project assumes no liability for misuse. See LICENSE.

---

*VOID SENTINEL — CipherGhost Series. If you fork this, keep the attribution.*
