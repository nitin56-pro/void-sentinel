"""
VOID SENTINEL - Report Generator
Author: CipherGhost
License: MIT

Generates a single self-contained HTML dashboard: a score, a tactic-by-tactic
breakdown, and a trend line across past runs. This is the gamification layer
that none of the existing free BAS tools have -- a reason to come back and
re-run the campaign after you've fixed a detection gap.
"""

import json
from pathlib import Path
from datetime import datetime


def _status_badge(status):
    colors = {
        "detected": ("#0F6E56", "#E1F5EE", "DETECTED"),
        "missed": ("#993C1D", "#FAECE7", "MISSED"),
        "unknown": ("#5E5E5E", "#EFEFEF", "UNKNOWN"),
    }
    fg, bg, label = colors.get(status, colors["unknown"])
    return f'<span style="background:{bg};color:{fg};padding:3px 10px;border-radius:6px;font-size:12px;font-weight:600;">{label}</span>'


def generate_html_report(results, history, output_path):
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
            <span style="font-weight:600;">{tactic}</span>
            <span style="color:{color};font-weight:600;">{pct}% ({d['detected']}/{d['total']})</span>
          </div>
          <div style="background:#EFEFEF;height:8px;border-radius:4px;overflow:hidden;">
            <div style="background:{color};width:{pct}%;height:100%;"></div>
          </div>
        </div>"""

    technique_rows = ""
    for r in results:
        technique_rows += f"""
        <tr style="border-bottom:1px solid #eee;">
          <td style="padding:10px;font-family:monospace;font-size:12px;">{r.technique_id}</td>
          <td style="padding:10px;font-size:13px;">{r.name}</td>
          <td style="padding:10px;font-size:12px;color:#666;">{r.tactic}</td>
          <td style="padding:10px;">{_status_badge(r.detection_status)}</td>
          <td style="padding:10px;font-size:12px;">{"&#10003;" if r.artifact_confirmed else "&#10007;"}</td>
          <td style="padding:10px;font-size:12px;color:#666;">{r.duration_ms}ms</td>
        </tr>"""

    history_trend = ""
    if history:
        points = history[-10:]
        max_pct = max((h.get("coverage_pct", 0) for h in points), default=100) or 100
        bars = ""
        for i, h in enumerate(points):
            pct = h.get("coverage_pct", 0)
            height = max(4, int((pct / max_pct) * 80))
            bars += f'<div style="display:flex;flex-direction:column;align-items:center;gap:4px;"><div style="width:24px;height:{height}px;background:#185FA5;border-radius:3px 3px 0 0;"></div><span style="font-size:10px;color:#888;">{pct}%</span></div>'
        history_trend = f"""
        <div style="margin-top:30px;">
          <h3 style="font-size:16px;margin-bottom:12px;">Coverage trend (last {len(points)} runs)</h3>
          <div style="display:flex;gap:10px;align-items:flex-end;height:100px;border-bottom:1px solid #ddd;padding-bottom:4px;">
            {bars}
          </div>
        </div>"""

    html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8">
<title>VOID SENTINEL - Detection Report</title>
<style>
  body {{ font-family: -apple-system, 'Segoe UI', sans-serif; background:#F7F7F5; margin:0; padding:40px 20px; color:#222; }}
  .wrap {{ max-width: 900px; margin:0 auto; }}
  .header {{ text-align:center; margin-bottom:36px; }}
  .header h1 {{ font-size:28px; margin-bottom:4px; letter-spacing:2px; }}
  .header p {{ color:#888; font-size:13px; }}
  .score-card {{ background:#fff; border-radius:12px; padding:30px; text-align:center; box-shadow:0 1px 4px rgba(0,0,0,0.06); margin-bottom:24px; }}
  .score-big {{ font-size:56px; font-weight:700; color:{'#0F6E56' if coverage >= 70 else '#854F0B' if coverage >= 40 else '#993C1D'}; }}
  .score-label {{ color:#888; font-size:13px; margin-top:4px; }}
  .stat-row {{ display:flex; justify-content:center; gap:40px; margin-top:20px; }}
  .stat {{ text-align:center; }}
  .stat-num {{ font-size:22px; font-weight:600; }}
  .stat-label {{ font-size:11px; color:#888; text-transform:uppercase; letter-spacing:0.5px; }}
  .card {{ background:#fff; border-radius:12px; padding:24px; box-shadow:0 1px 4px rgba(0,0,0,0.06); margin-bottom:24px; }}
  .card h2 {{ font-size:16px; margin-bottom:16px; }}
  table {{ width:100%; border-collapse:collapse; }}
  th {{ text-align:left; padding:10px; font-size:11px; color:#888; text-transform:uppercase; border-bottom:2px solid #eee; }}
  .footer {{ text-align:center; color:#aaa; font-size:11px; margin-top:30px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <h1>VOID SENTINEL</h1>
    <p>Detection Validation Report &middot; Generated {datetime.now().strftime('%Y-%m-%d %H:%M')}</p>
  </div>

  <div class="score-card">
    <div class="score-big">{coverage}%</div>
    <div class="score-label">DETECTION COVERAGE</div>
    <div class="stat-row">
      <div class="stat"><div class="stat-num">{total}</div><div class="stat-label">Techniques Run</div></div>
      <div class="stat"><div class="stat-num" style="color:#0F6E56;">{detected}</div><div class="stat-label">Detected</div></div>
      <div class="stat"><div class="stat-num" style="color:#993C1D;">{missed}</div><div class="stat-label">Missed</div></div>
      <div class="stat"><div class="stat-num" style="color:#5E5E5E;">{unknown}</div><div class="stat-label">Unknown</div></div>
      <div class="stat"><div class="stat-num">{confirmed}/{total}</div><div class="stat-label">Artifacts Confirmed</div></div>
    </div>
    {history_trend}
  </div>

  <div class="card">
    <h2>Coverage by MITRE ATT&amp;CK tactic</h2>
    {tactic_rows}
  </div>

  <div class="card">
    <h2>Technique results</h2>
    <table>
      <tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Status</th><th>Artifact</th><th>Time</th></tr>
      {technique_rows}
    </table>
  </div>

  <div class="footer">
    VOID SENTINEL &middot; CipherGhost Series &middot; MIT Licensed &middot; Safe-by-design detection validation
  </div>
</div>
</body></html>"""

    Path(output_path).write_text(html)
    return output_path
