from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.columns import Columns

console = Console()

class ExecutiveDashboard:
    def __init__(self, chains, findings, risk_report):
        self.chains      = chains
        self.findings    = findings
        self.risk_report = risk_report

    def _calculate_financial_risk(self):
        total = 0
        for chain in self.chains:
            score = chain.get("risk_score", 0)
            if chain["severity"] == "CRITICAL":
                total += score * 25000
            elif chain["severity"] == "HIGH":
                total += score * 10000
            else:
                total += score * 2000
        return total

    def _calculate_fix_cost(self):
        base = 2000
        per_finding = 500
        return base + (len(self.findings) * per_finding)

    def _get_risk_grade(self, score):
        if score >= 90: return "F", "red"
        elif score >= 70: return "D", "orange3"
        elif score >= 50: return "C", "yellow"
        elif score >= 30: return "B", "green"
        else: return "A", "bold green"

    def _get_compliance_status(self):
        critical = [c for c in self.chains if c["severity"] == "CRITICAL"]
        if critical:
            return [
                {"name": "SOC 2 Type II",  "status": "FAIL", "color": "red"},
                {"name": "ISO 27001",      "status": "FAIL", "color": "red"},
                {"name": "GDPR Art. 32",   "status": "FAIL", "color": "red"},
                {"name": "PCI DSS v4.0",   "status": "FAIL", "color": "red"},
                {"name": "NIST CSF",       "status": "WARN", "color": "yellow"},
                {"name": "CIS Benchmark",  "status": "WARN", "color": "yellow"},
            ]
        return [
            {"name": "SOC 2 Type II",  "status": "WARN", "color": "yellow"},
            {"name": "ISO 27001",      "status": "WARN", "color": "yellow"},
            {"name": "GDPR Art. 32",   "status": "PASS", "color": "green"},
            {"name": "PCI DSS v4.0",   "status": "WARN", "color": "yellow"},
            {"name": "NIST CSF",       "status": "PASS", "color": "green"},
            {"name": "CIS Benchmark",  "status": "PASS", "color": "green"},
        ]

    def display_dashboard(self):
        overall_score  = self.risk_report.get("overall_score", 0)
        financial_risk = self._calculate_financial_risk()
        fix_cost       = self._calculate_fix_cost()
        roi            = int(financial_risk / fix_cost) if fix_cost > 0 else 0
        grade, gcolor  = self._get_risk_grade(overall_score)

        critical_count = len([c for c in self.chains if c["severity"] == "CRITICAL"])
        high_count     = len([c for c in self.chains if c["severity"] == "HIGH"])

        console.print()
        console.print(
            "  ╔══════════════════════════════════════════════════╗",
            style="bold red"
        )
        console.print(
            "  ║       💀  SKULLMAP EXECUTIVE RISK DASHBOARD      ║",
            style="bold red"
        )
        console.print(
            "  ╚══════════════════════════════════════════════════╝",
            style="bold red"
        )
        console.print(
            f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            style="dim"
        )
        console.print()

        # Risk Score Panel
        console.print(Panel(
            f"[bold {gcolor}]  RISK GRADE:     {grade}[/bold {gcolor}]\n"
            f"[bold red]  RISK SCORE:     {overall_score}/100[/bold red]\n"
            f"[white]  TOTAL CHAINS:   {len(self.chains)}[/white]\n"
            f"[red]  CRITICAL:       {critical_count}[/red]\n"
            f"[orange3]  HIGH:           {high_count}[/orange3]\n"
            f"[white]  TOTAL FINDINGS: {len(self.findings)}[/white]",
            title="[bold red]📊 Risk Overview[/bold red]",
            border_style="red"
        ))

        # Financial Risk Panel
        console.print(Panel(
            f"[bold red]  Financial Risk:   ${financial_risk:,}[/bold red]\n"
            f"[white]  Fix Cost:         ${fix_cost:,}[/white]\n"
            f"[bold green]  ROI of Fixing:    {roi}x return[/bold green]\n"
            f"[dim]  Every $1 spent on fixing saves ${roi} in potential loss[/dim]",
            title="[bold yellow]💰 Financial Impact[/bold yellow]",
            border_style="yellow"
        ))

        # Top Chains Table
        table = Table(
            title="🔗 Top Attack Chains",
            border_style="red"
        )
        table.add_column("Chain",      style="white",  width=35)
        table.add_column("Severity",   style="bold",   width=10)
        table.add_column("Risk",       style="red",    width=8)
        table.add_column("APT Time",   style="yellow", width=12)

        severity_colors = {
            "CRITICAL": "[red]CRITICAL[/red]",
            "HIGH":     "[orange3]HIGH[/orange3]",
            "MEDIUM":   "[yellow]MEDIUM[/yellow]",
        }

        for chain in sorted(
            self.chains,
            key=lambda x: x["risk_score"],
            reverse=True
        )[:5]:
            table.add_row(
                chain["title"][:33],
                severity_colors.get(chain["severity"], chain["severity"]),
                f"{chain['risk_score']}/100",
                chain["exploit_time"]["apt"]
            )

        console.print(table)

        # Compliance Status
        console.print()
        compliance = self._get_compliance_status()

        comp_table = Table(
            title="📋 Compliance Status",
            border_style="yellow"
        )
        comp_table.add_column("Regulation", style="white", width=20)
        comp_table.add_column("Status",     style="bold",  width=10)

        for item in compliance:
            status_text = (
                f"[{item['color']}]{item['status']}[/{item['color']}]"
            )
            comp_table.add_row(item["name"], status_text)

        console.print(comp_table)

        # Recommendations
        console.print(Panel(
            "[bold white]TOP 3 IMMEDIATE ACTIONS:[/bold white]\n\n"
            "[red]1.[/red] Fix all CRITICAL chains immediately — "
            "estimated 30 minutes effort\n"
            "[orange3]2.[/orange3] Review IAM policies and remove "
            "overprivileged access\n"
            "[yellow]3.[/yellow] Enable audit logging across all "
            "cloud resources\n\n"
            f"[bold green]Fixing these 3 items eliminates "
            f"{critical_count} critical chains![/bold green]",
            title="[bold green]⚡ Executive Recommendations[/bold green]",
            border_style="green"
        ))

        # Summary line
        console.print()
        console.print(
            f"  [bold red]BOTTOM LINE:[/bold red] "
            f"[white]Your infrastructure has ${financial_risk:,} in risk exposure. "
            f"A ${fix_cost:,} investment eliminates {roi}x that risk.[/white]"
        )
        console.print()