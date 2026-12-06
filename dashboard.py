"""Self-contained interactive HTML SOC dashboard generator for Aegis Log IDS."""

from __future__ import annotations

import html

from detectors import AnalysisSummary


def render_html_dashboard(summary: AnalysisSummary, source_label: str) -> str:
    """Render an interactive dark-theme HTML security report."""
    sev = summary.severity_counts
    total_alerts = len(summary.alerts)

    ip_rows = "\n".join(
        f"<tr><td><code>{html.escape(str(item['ip']))}</code></td>"
        f"<td><strong>{item['risk_score']}</strong></td>"
        f"<td>{item['alert_count']}</td>"
        f"<td>{html.escape(', '.join(item['rules']))}</td></tr>"
        for item in summary.ip_risk_ranking
    ) or '<tr><td colspan="4">No suspicious source IPs detected.</td></tr>'

    alert_rows = "\n".join(
        f'<tr data-sev="{html.escape(a.severity)}">'
        f'<td><span class="badge sev-{html.escape(a.severity.lower())}">{html.escape(a.severity)}</span></td>'
        f"<td><code>{html.escape(a.rule_id)}</code></td>"
        f"<td>{html.escape(a.title)}</td>"
        f"<td><code>{html.escape(a.source_ip)}</code></td>"
        f"<td>{html.escape(a.timestamp)}</td>"
        f"<td><code>{html.escape(a.evidence)}</code></td>"
        f"</tr>"
        for a in summary.alerts
    ) or '<tr><td colspan="6">No security alerts triggered.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Aegis Log IDS — Security Report</title>
  <style>
    :root {{
      --bg: #0b1020; --card: #121a30; --border: #243052; --text: #e5ecff; --muted: #93a4cc;
      --crit: #ff4d6d; --high: #ff8c42; --med: #ffd166; --low: #4cc9f0; --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 28px; }}
    .wrap {{ max-width: 1180px; margin: 0 auto; }}
    h1 {{ margin: 0 0 6px; font-size: 26px; }}
    .sub {{ color: var(--muted); margin-bottom: 24px; font-size: 14px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; margin-bottom: 24px; }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }}
    .kpi-label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; }}
    .kpi-val {{ font-size: 28px; font-weight: 700; margin-top: 6px; }}
    .section {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; margin-bottom: 22px; overflow-x: auto; }}
    .section h2 {{ margin: 0 0 14px; font-size: 17px; }}
    .filters {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }}
    .btn {{ background: #1a2442; color: var(--text); border: 1px solid var(--border); padding: 6px 12px; border-radius: 8px; cursor: pointer; font-size: 13px; }}
    .btn.active {{ border-color: var(--accent); color: var(--accent); }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; }}
    code {{ background: #0f172a; padding: 2px 6px; border-radius: 5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }}
    .sev-critical {{ background: rgba(255,77,109,.18); color: var(--crit); }}
    .sev-high {{ background: rgba(255,140,66,.18); color: var(--high); }}
    .sev-medium {{ background: rgba(255,209,102,.18); color: var(--med); }}
    .sev-low {{ background: rgba(76,201,240,.18); color: var(--low); }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Aegis Log IDS — Blue-Team Security Report</h1>
    <div class="sub">Source: <code>{html.escape(source_label)}</code> | Lines: {summary.total_lines} | Parsed Events: {summary.parsed_events}</div>
    <div class="grid">
      <div class="card"><div class="kpi-label">Total Alerts</div><div class="kpi-val">{total_alerts}</div></div>
      <div class="card"><div class="kpi-label">Critical</div><div class="kpi-val" style="color:var(--crit)">{sev.get('CRITICAL', 0)}</div></div>
      <div class="card"><div class="kpi-label">High</div><div class="kpi-val" style="color:var(--high)">{sev.get('HIGH', 0)}</div></div>
      <div class="card"><div class="kpi-label">Medium</div><div class="kpi-val" style="color:var(--med)">{sev.get('MEDIUM', 0)}</div></div>
      <div class="card"><div class="kpi-label">Flagged IPs</div><div class="kpi-val" style="color:var(--accent)">{len(summary.ip_risk_ranking)}</div></div>
    </div>

    <div class="section">
      <h2>Top Suspicious Source IPs</h2>
      <table>
        <thead><tr><th>Source IP</th><th>Risk Score</th><th>Alert Count</th><th>Triggered Rules</th></tr></thead>
        <tbody>{ip_rows}</tbody>
      </table>
    </div>

    <div class="section">
      <h2>Alert Timeline</h2>
      <div class="filters">
        <button class="btn active" onclick="filterSev('ALL', this)">All</button>
        <button class="btn" onclick="filterSev('CRITICAL', this)">Critical</button>
        <button class="btn" onclick="filterSev('HIGH', this)">High</button>
        <button class="btn" onclick="filterSev('MEDIUM', this)">Medium</button>
      </div>
      <table id="alerts">
        <thead><tr><th>Severity</th><th>Rule</th><th>Threat</th><th>Source IP</th><th>Timestamp</th><th>Evidence</th></tr></thead>
        <tbody>{alert_rows}</tbody>
      </table>
    </div>
  </div>
  <script>
    function filterSev(sev, btn) {{
      document.querySelectorAll('.filters .btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('#alerts tbody tr').forEach(tr => {{
        const rowSev = tr.getAttribute('data-sev');
        tr.style.display = (!rowSev || sev === 'ALL' || rowSev === sev) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""
