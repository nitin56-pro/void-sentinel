"""
VOID SENTINEL - Purple Team Report Generator (HTML + JSON)
Author: CipherGhost
License: MIT

Generates a self-contained, offline-friendly HTML dashboard showing:
  - Overall Detection Coverage + honest UNKNOWN reporting
  - Coverage by MITRE ATT&CK tactic
  - Red Team results (artifact proof, random marker, cleanup, timing)
  - Blue Team guidance (log sources, copyable SIEM query, mitigation advice)
  - Coverage trend across past runs
"""

import html
import json
from pathlib import Path
from datetime import datetime, timezone


def _esc(val):
    return html.escape(str(val if val is not None else ""))


def _status_badge(status):
    colors = {
        "detected": ("#0F6E56", "#E1F5EE", "DETECTED"),
        "missed": ("#993C1D", "#FAECE7", "MISSED"),
        "unknown": ("#4B5563", "#F3F4F6", "UNKNOWN"),
    }
    fg, bg, label = colors.get(status, colors["unknown"])
    return (
        f'<span style="background:{bg};color:{fg};padding:3px 10px;'
        f'border-radius:6px;font-size:11px;font-weight:700;letter-spacing:0.3px;">{label}</span>'
    )


def generate_json_report(results, output_path):
    """Writes a structured JSON report suitable for Blue Team pipelines / SIEM ingestion."""
    total = len(results)
    detected = sum(1 for r in results if r.detection_status == "detected")
    missed = sum(1 for r in results if r.detection_status == "missed")
    unknown = sum(1 for r in results if r.detection_status == "unknown")
    confirmed = sum(1 for r in results if r.artifact_confirmed)

    payload = {
        "tool": "VOID SENTINEL",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "disclaimer": (
            "Authorized security testing and detection validation only. "
            "No liability is assumed for unauthorized use or misuse."
        ),
        "summary": {
            "total": total,
            "detected": detected,
            "missed": missed,
            "unknown": unknown,
            "artifacts_confirmed": confirmed,
            "coverage_pct": round((detected / total) * 100, 1) if total else 0,
        },
        "results": [r.to_dict() for r in results],
    }
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out


def generate_html_report(results, history, output_path, purple_mode=True):
    total = len(results)
    detected = sum(1 for r in results if r.detection_status == "detected")
    missed = sum(1 for r in results if r.detection_status == "missed")
    unknown = sum(1 for r in results if r.detection_status == "unknown")
    confirmed = sum(1 for r in results if r.artifact_confirmed)
    coverage = round((detected / total) * 100, 1) if total else 0

    tactics = {}
    for r in results:
        tactics.setdefault(r.tactic, {"total": 0, "detected": 0})
        tactics[r.tactic]["total"] += 1
        if r.detection_status == "detected":
            tactics[r.tactic]["detected"] += 1

    tactic_rows = ""
    for tactic, d in sorted(tactics.items()):
        pct = round((d["detected"] / d["total"]) * 100) if d["total"] else 0
        color = "#0F6E56" if pct >= 70 else ("#854F0B" if pct >= 40 else "#993C1D")
        tactic_rows += f"""
        <div style="margin-bottom:14px;">
          <div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px;">
            <span style="font-weight:600;">{_esc(tactic)}</span>
            <span style="color:{color};font-weight:600;">{pct}% ({d['detected']}/{d['total']})</span>
          </div>
          <div style="background:#EFEFEF;height:8px;border-radius:4px;overflow:hidden;">
            <div style="background:{color};width:{pct}%;height:100%;"></div>
          </div>
        </div>"""

    technique_rows = ""
    purple_cards = ""
    for r in results:
        cleanup_txt = "Cleaned" if r.cleaned_up else "Dry Run / Pending"
        technique_rows += f"""
        <tr style="border-bottom:1px solid #eee;">
          <td style="padding:10px;font-family:monospace;font-size:12px;">{_esc(r.technique_id)}</td>
          <td style="padding:10px;font-size:13px;">{_esc(r.name)}</td>
          <td style="padding:10px;font-size:12px;color:#555;">{_esc(r.tactic)}</td>
          <td style="padding:10px;">{_status_badge(r.detection_status)}</td>
          <td style="padding:10px;font-size:12px;">{"&#10003;" if r.artifact_confirmed else "&#10007;"}</td>
          <td style="padding:10px;font-size:12px;color:#555;">{_esc(cleanup_txt)}</td>
          <td style="padding:10px;font-size:12px;color:#555;">{int(r.duration_ms)}ms</td>
        </tr>"""

        if purple_mode:
            logs_html = "".join(f"<li>{_esc(src)}</li>" for src in (r.log_sources or []))
            if not logs_html:
                logs_html = "<li>No specific log sources mapped.</li>"
            siem_html = (
                f'<pre class="code">{_esc(r.siem_query)}</pre>'
                if r.siem_query else '<p class="muted">No SIEM query snippet provided.</p>'
            )
            purple_cards += f"""
            <details class="pcard" {"open" if r.detection_status == "missed" else ""}>
              <summary>
                <span class="pid">{_esc(r.technique_id)}</span>
                <span class="pname">{_esc(r.name)}</span>
                <span class="ptactic">{_esc(r.tactic)} &middot; {_esc(r.platform)}</span>
                {_status_badge(r.detection_status)}
              </summary>
              <div class="pgrid">
                <div class="pbox red">
                  <h4>Red Team (Simulation &amp; Proof)</h4>
                  <p>{_esc(r.description)}</p>
                  <p><strong>Marker:</strong> <code>{_esc(r.marker or "n/a")}</code> &middot;
                     <strong>Artifact:</strong> {"Confirmed" if r.artifact_confirmed else "Not confirmed"} &middot;
                     <strong>Cleanup:</strong> {_esc(cleanup_txt)}</p>
                  <p class="muted"><strong>Safety note:</strong> {_esc(r.risk_note)}</p>
                </div>
                <div class="pbox blue">
                  <h4>Blue Team (Detection &amp; Defense)</h4>
                  <p><strong>Verdict detail:</strong> {_esc(r.detection_detail)}</p>
                  <p><strong>Log sources:</strong></p>
                  <ul>{logs_html}</ul>
                  <p><strong>SIEM query hint:</strong></p>
                  {siem_html}
                  <p><strong>Mitigation:</strong> {_esc(r.mitigation or r.detection_hint)}</p>
                </div>
              </div>
            </details>"""

    history_trend = ""
    if history:
        points = history[-10:]
        max_pct = max((h.get("coverage_pct", 0) for h in points), default=100) or 100
        bars = ""
        for h in points:
            pct = h.get("coverage_pct", 0)
            height = max(4, int((pct / max_pct) * 80))
            bars += (
                f'<div style="display:flex;flex-direction:column;align-items:center;gap:4px;">'
                f'<div style="width:24px;height:{height}px;background:#185FA5;border-radius:3px 3px 0 0;"></div>'
                f'<span style="font-size:10px;color:#888;">{_esc(pct)}%</span></div>'
            )
        history_trend = f"""
        <div style="margin-top:30px;">
          <h3 style="font-size:15px;margin-bottom:12px;">Coverage trend (last {len(points)} runs)</h3>
          <div style="display:flex;gap:10px;align-items:flex-end;height:100px;border-bottom:1px solid #ddd;padding-bottom:4px;">
            {bars}
          </div>
        </div>"""

    purple_section = ""
    if purple_mode:
        purple_section = f"""
  <div class="card">
    <h2>Purple Team Playbook (Red Action + Blue Defense)</h2>
    <p class="muted" style="margin-top:-8px;margin-bottom:16px;">Click any technique to expand Red Team proof and Blue Team log sources, SIEM queries, and mitigations.</p>
    {purple_cards}
  </div>"""

    score_color = "#0F6E56" if coverage >= 70 else ("#854F0B" if coverage >= 40 else "#993C1D")
    page_html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">
<title>VOID SENTINEL - Purple Team Detection Report</title>
<style>
  body {{ font-family: -apple-system, 'Segoe UI', Roboto, sans-serif; background:#F5F7FA; margin:0; padding:36px 20px; color:#1F2937; }}
  .wrap {{ max-width: 980px; margin:0 auto; }}
  .header {{ text-align:center; margin-bottom:28px; }}
  .header h1 {{ font-size:28px; margin:0 0 6px; letter-spacing:2px; color:#0F172A; }}
  .header p {{ color:#64748B; font-size:13px; margin:0; }}
  .notice {{ background:#FEF3C7; border:1px solid #F59E0B; color:#92400E; padding:10px 14px; border-radius:8px; font-size:12px; margin-bottom:22px; }}
  .score-card {{ background:#fff; border-radius:12px; padding:28px; text-align:center; box-shadow:0 1px 4px rgba(0,0,0,0.06); margin-bottom:22px; }}
  .score-big {{ font-size:52px; font-weight:700; color:{score_color}; }}
  .score-label {{ color:#64748B; font-size:12px; letter-spacing:1px; margin-top:4px; }}
  .stat-row {{ display:flex; justify-content:center; flex-wrap:wrap; gap:32px; margin-top:20px; }}
  .stat {{ text-align:center; }}
  .stat-num {{ font-size:22px; font-weight:700; }}
  .stat-label {{ font-size:11px; color:#64748B; text-transform:uppercase; letter-spacing:0.5px; }}
  .card {{ background:#fff; border-radius:12px; padding:24px; box-shadow:0 1px 4px rgba(0,0,0,0.06); margin-bottom:22px; overflow-x:auto; }}
  .card h2 {{ font-size:16px; margin:0 0 14px; color:#0F172A; }}
  table {{ width:100%; border-collapse:collapse; }}
  th {{ text-align:left; padding:10px; font-size:11px; color:#64748B; text-transform:uppercase; border-bottom:2px solid #E5E7EB; }}
  .pcard {{ border:1px solid #E5E7EB; border-radius:8px; margin-bottom:10px; padding:0; overflow:hidden; }}
  .pcard summary {{ cursor:pointer; display:flex; align-items:center; gap:12px; padding:12px 14px; background:#F8FAFC; font-size:13px; list-style:none; }}
  .pcard summary:hover {{ background:#F1F5F9; }}
  .pid {{ font-family:monospace; font-weight:700; color:#0F172A; min-width:86px; }}
  .pname {{ font-weight:600; flex:1; }}
  .ptactic {{ color:#64748B; font-size:12px; }}
  .pgrid {{ display:grid; grid-template-columns:1fr 1fr; gap:14px; padding:14px; border-top:1px solid #E5E7EB; }}
  @media (max-width:760px) {{ .pgrid {{ grid-template-columns:1fr; }} }}
  .pbox {{ padding:12px; border-radius:8px; font-size:12.5px; line-height:1.5; }}
  .pbox h4 {{ margin:0 0 8px; font-size:12px; text-transform:uppercase; letter-spacing:0.6px; }}
  .pbox.red {{ background:#FFF5F5; border:1px solid #FECACA; }}
  .pbox.red h4 {{ color:#991B1B; }}
  .pbox.blue {{ background:#EFF6FF; border:1px solid #BFDBFE; }}
  .pbox.blue h4 {{ color:#1E40AF; }}
  .pbox ul {{ margin:4px 0 8px; padding-left:18px; }}
  .code {{ background:#0F172A; color:#E2E8F0; padding:8px 10px; border-radius:6px; font-size:11.5px; overflow-x:auto; white-space:pre-wrap; word-break:break-word; }}
  .muted {{ color:#64748B; font-size:12px; }}
  .footer {{ text-align:center; color:#94A3B8; font-size:11px; margin-top:26px; line-height:1.6; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <h1>VOID SENTINEL</h1>
    <p>Purple Team Detection Validation Report &middot; Generated {datetime.now().strftime('%Y-%m-%d %H:%M')}</p>
  </div>

  <div class="notice">
    <strong>Authorized Use Only:</strong> Generated strictly for defensive detection validation on authorized systems.
    The project and its authors assume no liability for unauthorized use or misuse.
  </div>

  <div class="score-card">
    <div class="score-big">{coverage}%</div>
    <div class="score-label">DETECTION COVERAGE</div>
    <div class="stat-row">
      <div class="stat"><div class="stat-num">{total}</div><div class="stat-label">Techniques</div></div>
      <div class="stat"><div class="stat-num" style="color:#0F6E56;">{detected}</div><div class="stat-label">Detected</div></div>
      <div class="stat"><div class="stat-num" style="color:#993C1D;">{missed}</div><div class="stat-label">Missed</div></div>
      <div class="stat"><div class="stat-num" style="color:#4B5563;">{unknown}</div><div class="stat-label">Unknown</div></div>
      <div class="stat"><div class="stat-num">{confirmed}/{total}</div><div class="stat-label">Artifacts Confirmed</div></div>
    </div>
    {history_trend}
  </div>

  <div class="card">
    <h2>Coverage by MITRE ATT&amp;CK Tactic</h2>
    {tactic_rows}
  </div>

  <div class="card">
    <h2>Technique Summary</h2>
    <table>
      <tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Detection</th><th>Artifact</th><th>Cleanup</th><th>Time</th></tr>
      {technique_rows}
    </table>
  </div>

  {purple_section}

  <div class="footer">
    VOID SENTINEL &middot; CipherGhost Series &middot; Safe-by-design Purple Team detection validation<br>
    Use only on systems you own or have explicit written permission to test.
  </div>
</div>
</body></html>"""

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page_html, encoding="utf-8")
    return out
