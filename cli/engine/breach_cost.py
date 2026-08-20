"""
Breach Cost Estimator — calculates financial impact of a security breach.
Speaks management language: dollars, fines, downtime.
"""
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table

console = Console()

# ── Cost models ───────────────────────────────────────────────────────────────
COST_PER_RECORD = {
    "PII":         180,   # USD per record (IBM 2023 report)
    "Financial":   220,
    "Healthcare":  429,
    "Generic":     150,
}

GDPR_MAX_FINE      = 20_000_000       # €20M or 4% global revenue
DOWNTIME_PER_HOUR  = 100_000          # USD average enterprise
FORENSICS_BASE     = 50_000
PR_CRISIS_BASE     = 75_000
LEGAL_BASE         = 120_000
NOTIFICATION_COST  = 5                 # USD per affected user

SEVERITY_MULTIPLIERS = {
    "CRITICAL": 2.0,
    "HIGH":     1.5,
    "MEDIUM":   1.0,
    "LOW":      0.5,
}

INDUSTRY_FINE_RISK = {
    "healthcare": {"gdpr": True,  "hipaa": True,  "fine_mult": 2.0},
    "finance":    {"gdpr": True,  "pci":   True,  "fine_mult": 1.8},
    "tech":       {"gdpr": True,  "fine_mult": 1.3},
    "retail":     {"gdpr": True,  "pci":   True,  "fine_mult": 1.5},
    "generic":    {"gdpr": False, "fine_mult": 1.0},
}


class BreachCostEstimator:

    def estimate(
        self,
        findings:       list,
        records_at_risk: int  = 500_000,
        data_type:      str   = "PII",
        industry:       str   = "tech",
        downtime_hours: int   = 24,
        project_id:     str   = "your-project",
    ) -> dict:

        ind      = INDUSTRY_FINE_RISK.get(industry.lower(), INDUSTRY_FINE_RISK["generic"])
        cpr      = COST_PER_RECORD.get(data_type, COST_PER_RECORD["Generic"])

        # Finding severity multiplier
        sev_scores = [SEVERITY_MULTIPLIERS.get(f.get("severity","MEDIUM"), 1.0) for f in findings]
        avg_mult   = sum(sev_scores) / len(sev_scores) if sev_scores else 1.0

        # Cost breakdown
        data_breach_cost   = int(records_at_risk * cpr * avg_mult)
        downtime_cost      = downtime_hours * DOWNTIME_PER_HOUR
        forensics_cost     = int(FORENSICS_BASE * avg_mult)
        pr_cost            = int(PR_CRISIS_BASE * avg_mult)
        legal_cost         = int(LEGAL_BASE * avg_mult)
        notification_cost  = records_at_risk * NOTIFICATION_COST
        gdpr_fine          = int(GDPR_MAX_FINE * ind["fine_mult"] * avg_mult) if ind.get("gdpr") else 0

        total = (
            data_breach_cost + downtime_cost + forensics_cost +
            pr_cost + legal_cost + notification_cost + gdpr_fine
        )

        criticals = sum(1 for f in findings if f.get("severity") == "CRITICAL")
        highs     = sum(1 for f in findings if f.get("severity") == "HIGH")

        if total > 10_000_000:
            risk_label, risk_color = "CATASTROPHIC", "red"
        elif total > 5_000_000:
            risk_label, risk_color = "CRITICAL",     "red"
        elif total > 1_000_000:
            risk_label, risk_color = "SEVERE",       "orange3"
        elif total > 500_000:
            risk_label, risk_color = "HIGH",         "yellow"
        else:
            risk_label, risk_color = "MODERATE",     "green"

        return {
            "total":             total,
            "risk_label":        risk_label,
            "risk_color":        risk_color,
            "data_breach_cost":  data_breach_cost,
            "downtime_cost":     downtime_cost,
            "forensics_cost":    forensics_cost,
            "pr_cost":           pr_cost,
            "legal_cost":        legal_cost,
            "notification_cost": notification_cost,
            "gdpr_fine":         gdpr_fine,
            "records_at_risk":   records_at_risk,
            "data_type":         data_type,
            "industry":          industry,
            "downtime_hours":    downtime_hours,
            "criticals":         criticals,
            "highs":             highs,
            "avg_multiplier":    round(avg_mult, 2),
        }

    def display(
        self,
        findings:        list = None,
        records_at_risk: int  = 500_000,
        data_type:       str  = "PII",
        industry:        str  = "tech",
        downtime_hours:  int  = 24,
        project_id:      str  = "your-project",
    ):
        if findings is None:
            findings = [
                {"severity": "CRITICAL"},
                {"severity": "CRITICAL"},
                {"severity": "HIGH"},
                {"severity": "MEDIUM"},
            ]

        r = self.estimate(
            findings, records_at_risk, data_type,
            industry, downtime_hours, project_id
        )
        c = r["risk_color"]

        console.print(Panel.fit(
            f"[bold red]💰 Breach Cost Estimator[/bold red]\n"
            f"[dim]Project: {project_id}  |  Industry: {industry.title()}[/dim]\n"
            f"[dim]Data type: {data_type}  |  Records at risk: {records_at_risk:,}[/dim]",
            border_style="red"
        ))

        # Big total
        console.print(Panel(
            f"[bold {c}]💀 Estimated Breach Cost[/bold {c}]\n\n"
            f"[bold white]${r['total']:,.0f}[/bold white]\n\n"
            f"[{c}]{r['risk_label']} FINANCIAL RISK[/{c}]",
            border_style=c
        ))

        # Breakdown table
        table = Table(
            title="💸 Cost Breakdown",
            border_style="red",
            show_lines=True,
        )
        table.add_column("Cost Category",    style="white",  width=28)
        table.add_column("Amount (USD)",     style="bold",   width=18)
        table.add_column("Notes",            style="dim",    width=35)

        rows = [
            ("Data Breach Liability",  r["data_breach_cost"],  f"{r['records_at_risk']:,} records × ${COST_PER_RECORD.get(data_type,150)}/record"),
            ("Downtime Cost",          r["downtime_cost"],     f"{r['downtime_hours']}h × $100K/hr"),
            ("Digital Forensics",      r["forensics_cost"],    "Investigation & incident response"),
            ("PR & Crisis Comms",      r["pr_cost"],           "Reputation management"),
            ("Legal Fees",             r["legal_cost"],        "Lawyers, lawsuits, settlements"),
            ("User Notification",      r["notification_cost"], f"{r['records_at_risk']:,} users × $5/user"),
        ]
        if r["gdpr_fine"]:
            rows.append(("GDPR Fine",  r["gdpr_fine"], "Up to €20M or 4% global revenue"))

        for label, amount, note in rows:
            pct = int(amount / r["total"] * 100) if r["total"] else 0
            table.add_row(label, f"${amount:,.0f}", f"{note}  ({pct}%)")

        table.add_row(
            "[bold]TOTAL RISK[/bold]",
            f"[bold red]${r['total']:,.0f}[/bold red]",
            f"[bold {c}]{r['risk_label']}[/bold {c}]"
        )

        console.print(table)

        # Prevention cost (always much lower)
        prevention = int(r["total"] * 0.02)
        console.print(Panel(
            f"[bold green]💡 Cost to FIX now:[/bold green]  [bold white]~${prevention:,.0f}[/bold white]\n"
            f"[bold red]💀 Cost if breached:[/bold red]  [bold white]${r['total']:,.0f}[/bold white]\n\n"
            f"[white]Fixing now is [bold green]{int(r['total']/max(prevention,1))}x CHEAPER[/bold green] "
            f"than getting breached![/white]",
            title="[bold yellow]📊 Fix vs Breach Cost[/bold yellow]",
            border_style="yellow"
        ))

        # Management summary (copy-paste for reports)
        console.print(Panel(
            "[bold white]Executive Summary (for management report):[/bold white]\n\n"
            f"Our current security posture carries an estimated breach risk of "
            f"[bold red]${r['total']:,.0f}[/bold red]. "
            f"We have [red]{r['criticals']} critical[/red] and "
            f"[orange3]{r['highs']} high[/orange3] severity findings. "
            f"Immediate remediation investment of ~${prevention:,.0f} would "
            f"reduce this risk by an estimated 85%.",
            title="[bold cyan]📋 Management Report Snippet[/bold cyan]",
            border_style="cyan"
        ))
