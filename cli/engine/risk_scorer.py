from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, BarColumn, TextColumn

console = Console()

class RiskScorer:
    def __init__(self, chains, findings):
        self.chains = chains
        self.findings = findings

    def calculate_overall_risk(self):
        if not self.chains:
            return 0

        scores = [c["risk_score"] for c in self.chains]
        overall = max(scores)
        return overall

    def get_risk_level(self, score):
        if score >= 90:
            return "CRITICAL", "red"
        elif score >= 70:
            return "HIGH", "orange3"
        elif score >= 50:
            return "MEDIUM", "yellow"
        else:
            return "LOW", "green"

    def calculate_compliance_blast(self):
        blast = []
        critical_chains = [c for c in self.chains if c["severity"] == "CRITICAL"]

        if critical_chains:
            blast.extend([
                {"regulation": "SOC 2 Type II",   "status": "FAIL", "control": "CC6.1 - Logical Access"},
                {"regulation": "ISO 27001",        "status": "FAIL", "control": "A.9.2 - Access Management"},
                {"regulation": "GDPR Article 32",  "status": "FAIL", "control": "Data Protection"},
                {"regulation": "PCI DSS v4.0",     "status": "FAIL", "control": "Requirement 7 - Access Control"},
            ])

        high_chains = [c for c in self.chains if c["severity"] == "HIGH"]
        if high_chains:
            blast.extend([
                {"regulation": "NIST CSF",         "status": "WARN", "control": "PR.AC - Access Control"},
                {"regulation": "CIS Benchmark",    "status": "WARN", "control": "CIS GCP 1.x"},
            ])

        return blast

    def get_attack_timer(self, chain):
        times = chain["exploit_time"]
        return {
            "beginner":     {"label": "Script Kiddie",  "time": times["beginner"],     "color": "green"},
            "intermediate": {"label": "Intermediate",   "time": times["intermediate"], "color": "yellow"},
            "apt":          {"label": "APT Group",      "time": times["apt"],          "color": "red"},
        }

    def display_risk_report(self):
        overall = self.calculate_overall_risk()
        level, color = self.get_risk_level(overall)

        # Overall risk panel
        console.print(Panel.fit(
            f"[bold {color}]OVERALL RISK: {level}[/bold {color}]\n"
            f"[white]Risk Score: {overall}/100[/white]\n"
            f"[white]Total Chains: {len(self.chains)}[/white]\n"
            f"[white]Total Findings: {len(self.findings)}[/white]",
            title="💀 SkullMap Risk Report",
            border_style=color
        ))

        # Attack timer per chain
        console.print("\n[bold yellow]⏱ Attack Simulation Timer[/bold yellow]")
        for chain in self.chains:
            console.print(f"\n  [bold]{chain['title']}[/bold]")
            timer = self.get_attack_timer(chain)
            for key, val in timer.items():
                console.print(
                    f"    [{val['color']}]{val['label']:<20}[/{val['color']}] "
                    f"→ [bold]{val['time']}[/bold]"
                )

        # Compliance blast radius
        console.print("\n[bold yellow]📋 Compliance Blast Radius[/bold yellow]")
        blast = self.calculate_compliance_blast()

        for item in blast:
            status_color = "red" if item["status"] == "FAIL" else "yellow"
            console.print(
                f"  [{status_color}]{item['status']}[/{status_color}] "
                f"[white]{item['regulation']:<20}[/white] "
                f"[dim]{item['control']}[/dim]"
            )

        return {
            "overall_score": overall,
            "risk_level": level,
            "chains": len(self.chains),
            "findings": len(self.findings),
            "compliance": blast
        }