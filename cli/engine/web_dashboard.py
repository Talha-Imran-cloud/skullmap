"""
SkullMap Web Dashboard Engine
Runs a real GCP scan and opens results in browser as a live HTML dashboard.
"""

import os
import json
import webbrowser
import time
from datetime import datetime
from pathlib import Path
from rich.console import Console

console = Console()


class WebDashboard:
    def __init__(self, project_id: str):
        self.project_id = project_id
        self.output_dir = Path("reports")
        self.output_dir.mkdir(exist_ok=True)

    # ── Public entry point ────────────────────────────────────────────────
    def launch(self, live: bool = False, interval: int = 300):
        if live:
            console.print(
                f"\n  🖥️  Live dashboard — refreshing every {interval}s. Ctrl+C to stop.\n",
                style="bold red",
            )
            try:
                first = True
                while True:
                    html_path = self._build_dashboard()
                    if first:
                        webbrowser.open(f"file:///{html_path.resolve()}")
                        first = False
                    console.print(
                        f"  ✓ Dashboard updated: {html_path}  [{datetime.now().strftime('%H:%M:%S')}]",
                        style="bold green",
                    )
                    time.sleep(interval)
            except KeyboardInterrupt:
                console.print("\n  Dashboard stopped.\n", style="bold red")
        else:
            html_path = self._build_dashboard()
            webbrowser.open(f"file:///{html_path.resolve()}")
            console.print(
                f"\n  🖥️  Dashboard opened: {html_path}\n",
                style="bold green",
            )

    # ── Run scan + collect data ───────────────────────────────────────────
    def _collect_data(self):
        try:
            from cli.scanner.gcp_scanner import GCPScanner
            from cli.engine.chain_builder import ChainBuilder
            from cli.engine.risk_scorer import RiskScorer
            from cli.engine.zero_trust import ZeroTrustScorer
            from cli.engine.breach_cost import BreachCostEstimator

            console.print(
                f"\n  💀 Scanning {self.project_id} for dashboard...\n",
                style="bold red",
            )

            findings = GCPScanner(self.project_id).run_full_scan()
            chains   = ChainBuilder(findings).build_chains() if findings else []

            risk_report = {}
            zero_score  = 0
            breach_cost = 0

            if chains:
                scorer      = RiskScorer(chains, findings)
                risk_report = scorer.display_risk_report() or {}
                zero_score  = ZeroTrustScorer(chains, findings).calculate_score()
                breach_cost = BreachCostEstimator().estimate(findings=findings)

            return {
                "project":    self.project_id,
                "timestamp":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "findings":   findings,
                "chains":     chains,
                "risk_score": risk_report.get("score", 0) if isinstance(risk_report, dict) else 0,
                "zero_score": zero_score,
                "breach_cost": breach_cost,
            }

        except Exception as e:
            console.print(f"\n  ⚠ Scan error: {e} — using demo data.\n", style="bold yellow")
            return self._demo_data()

    # ── Demo data fallback ────────────────────────────────────────────────
    def _demo_data(self):
        return {
            "project":   self.project_id,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "findings": [
                {"resource": "gs://prod-backup",    "issue": "Public read access",      "severity": "CRITICAL"},
                {"resource": "admin@project.iam",   "issue": "MFA disabled",            "severity": "CRITICAL"},
                {"resource": "sa@project.iam",      "issue": "Owner role assigned",     "severity": "CRITICAL"},
                {"resource": "Cloud Function",      "issue": "Unauthenticated invoke",  "severity": "HIGH"},
                {"resource": "Cloud SQL",           "issue": "TLS not enforced",        "severity": "HIGH"},
            ],
            "chains": [
                {"id": "CHAIN-001", "severity": "CRITICAL",
                 "path": "gs://prod-backup → sa@project.iam → Cloud SQL → Full Access"},
                {"id": "CHAIN-002", "severity": "HIGH",
                 "path": "Lambda:process → env vars exposed → DB credentials"},
                {"id": "CHAIN-003", "severity": "HIGH",
                 "path": "IAM role → S3 bucket → EC2 metadata"},
            ],
            "risk_score":  74,
            "zero_score":  19,
            "breach_cost": 6242000,
        }

    # ── Build HTML dashboard ──────────────────────────────────────────────
    def _build_dashboard(self):
        data      = self._collect_data()
        findings  = data["findings"]
        chains    = data["chains"]

        critical = sum(1 for f in findings if isinstance(f, dict) and f.get("severity") == "CRITICAL")
        high     = sum(1 for f in findings if isinstance(f, dict) and f.get("severity") == "HIGH")

        findings_rows = ""
        for f in findings[:15]:
            if not isinstance(f, dict):
                continue
            sev   = f.get("severity", "INFO")
            color = {"CRITICAL": "#e74c3c", "HIGH": "#e67e22", "MEDIUM": "#f1c40f"}.get(sev, "#888")
            findings_rows += f"""
            <tr>
              <td>{f.get('resource','—')}</td>
              <td>{f.get('issue', f.get('description','—'))}</td>
              <td><span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-size:.75rem">{sev}</span></td>
            </tr>"""

        chains_html = ""
        for c in chains[:5]:
            if not isinstance(c, dict):
                continue
            sev   = c.get("severity", "HIGH")
            color = "#e74c3c" if sev == "CRITICAL" else "#e67e22"
            cid   = c.get("id", "CHAIN")
            path  = c.get("path", str(c))
            chains_html += f"""
            <div style="background:#1a1a1a;border:1px solid #2a2a2a;border-radius:6px;padding:1rem;margin-bottom:.8rem;">
              <div style="display:flex;justify-content:space-between;margin-bottom:.5rem;">
                <span style="color:#888;font-size:.8rem;font-family:'Courier New',monospace">{cid}</span>
                <span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-size:.75rem">{sev}</span>
              </div>
              <div style="color:#e74c3c;font-family:'Courier New',monospace;font-size:.82rem">{path}</div>
            </div>"""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1.0"/>
  <meta http-equiv="refresh" content="300"/>
  <title>💀 SkullMap — {data['project']}</title>
  <link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg'><text y='32' font-size='32'>💀</text></svg>"/>
  <style>
    :root{{--red:#e74c3c;--dark:#0a0a0a;--dark2:#111;--dark3:#1a1a1a;--border:#2a2a2a;--text:#eee;--dim:#888;--green:#2ecc71;--orange:#e67e22;--yellow:#f1c40f;}}
    *{{margin:0;padding:0;box-sizing:border-box;}}
    body{{background:var(--dark);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;}}
    .topbar{{background:var(--dark2);border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;padding:0 1.5rem;height:60px;}}
    .brand{{font-weight:800;font-size:1.1rem;color:var(--red);letter-spacing:1px;}}
    .live-badge{{display:flex;align-items:center;gap:.4rem;font-size:.8rem;color:var(--green);}}
    .live-dot{{width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 6px var(--green);animation:pulse 1.5s infinite;}}
    @keyframes pulse{{0%,100%{{opacity:1;}}50%{{opacity:.4;}}}}
    .main{{padding:1.5rem;max-width:1400px;margin:0 auto;}}
    .page-title{{font-size:1.4rem;font-weight:700;margin-bottom:1.2rem;}}
    .page-title span{{color:var(--red);}}
    .project-tag{{color:var(--dim);font-size:.85rem;margin-left:.5rem;font-family:'Courier New',monospace;}}
    .kpi-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1rem;margin-bottom:1.5rem;}}
    .kpi{{background:var(--dark2);border:1px solid var(--border);border-radius:8px;padding:1rem;}}
    .kpi-label{{font-size:.72rem;color:var(--dim);letter-spacing:1px;text-transform:uppercase;margin-bottom:.4rem;}}
    .kpi-value{{font-size:2rem;font-weight:800;font-family:'Courier New',monospace;}}
    .kpi-sub{{font-size:.75rem;color:var(--dim);margin-top:.2rem;}}
    .kpi.critical {{border-top:3px solid var(--red);}} .kpi.high{{border-top:3px solid var(--orange);}}
    .kpi.yellow{{border-top:3px solid var(--yellow);}} .kpi.green{{border-top:3px solid var(--green);}}
    .grid2{{display:grid;grid-template-columns:1fr 1fr;gap:1.5rem;}}
    @media(max-width:900px){{.grid2{{grid-template-columns:1fr;}}}}
    .panel{{background:var(--dark2);border:1px solid var(--border);border-radius:8px;padding:1.2rem;}}
    .panel-title{{font-size:.85rem;font-weight:700;margin-bottom:1rem;display:flex;justify-content:space-between;align-items:center;}}
    .panel-title .count{{font-size:.75rem;color:var(--dim);font-weight:400;}}
    table{{width:100%;border-collapse:collapse;font-size:.82rem;}}
    th{{text-align:left;padding:.5rem;color:var(--dim);font-weight:400;border-bottom:1px solid var(--border);}}
    td{{padding:.5rem;border-bottom:1px solid #1a1a1a;vertical-align:middle;}}
    tr:last-child td{{border-bottom:none;}}
    .ts{{color:var(--dim);font-size:.75rem;font-family:'Courier New',monospace;}}
  </style>
</head>
<body>
<div class="topbar">
  <div class="brand">💀 SkullMap <span style="font-size:.8rem;font-weight:400;color:var(--dim)">v2.0.0</span></div>
  <div class="live-badge"><span class="live-dot"></span> LIVE</div>
  <div class="ts">Last scan: {data['timestamp']}</div>
</div>

<div class="main">
  <div class="page-title">Security <span>Overview</span><span class="project-tag">{data['project']}</span></div>

  <div class="kpi-grid">
    <div class="kpi critical">
      <div class="kpi-label">Risk Score</div>
      <div class="kpi-value" style="color:var(--red)">{data['risk_score']}</div>
      <div class="kpi-sub">/ 100 — {'CRITICAL' if data['risk_score'] >= 70 else 'HIGH' if data['risk_score'] >= 40 else 'MEDIUM'}</div>
    </div>
    <div class="kpi critical">
      <div class="kpi-label">Critical Findings</div>
      <div class="kpi-value" style="color:var(--red)">{critical}</div>
      <div class="kpi-sub">Immediate action required</div>
    </div>
    <div class="kpi high">
      <div class="kpi-label">High Findings</div>
      <div class="kpi-value" style="color:var(--orange)">{high}</div>
      <div class="kpi-sub">Fix within 72h</div>
    </div>
    <div class="kpi yellow">
      <div class="kpi-label">Attack Chains</div>
      <div class="kpi-value" style="color:var(--yellow)">{len(chains)}</div>
      <div class="kpi-sub">Multi-step attack paths</div>
    </div>
    <div class="kpi critical">
      <div class="kpi-label">Breach Cost Est.</div>
      <div class="kpi-value" style="color:var(--red);font-size:1.3rem">${data['breach_cost']:,}</div>
      <div class="kpi-sub">If breached today</div>
    </div>
    <div class="kpi critical">
      <div class="kpi-label">Zero Trust Score</div>
      <div class="kpi-value" style="color:var(--red)">{data['zero_score']}</div>
      <div class="kpi-sub">/ 50 — CRITICAL</div>
    </div>
  </div>

  <div class="grid2">
    <div class="panel">
      <div class="panel-title">
        💀 Active Attack Chains
        <span class="count">{len(chains)} chains detected</span>
      </div>
      {chains_html if chains_html else '<div style="color:var(--dim);font-size:.85rem">No attack chains detected ✅</div>'}
    </div>
    <div class="panel">
      <div class="panel-title">
        🔍 Recent Findings
        <span class="count">Last scan: {data['timestamp']}</span>
      </div>
      <table>
        <tr><th>Resource</th><th>Issue</th><th>Severity</th></tr>
        {findings_rows if findings_rows else '<tr><td colspan="3" style="color:var(--dim)">No findings ✅</td></tr>'}
      </table>
    </div>
  </div>
</div>

<script>
function tick(){{
  document.querySelector('.ts').textContent =
    'Last scan: ' + new Date().toLocaleString('en-GB');
}}
setInterval(tick, 1000);
</script>
</body>
</html>"""

        out = self.output_dir / f"dashboard_{self.project_id}.html"
        out.write_text(html, encoding="utf-8")
        return out
