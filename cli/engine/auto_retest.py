import time
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

class AutoRetest:
    def __init__(self, project_id, cloud="gcp"):
        self.project_id  = project_id
        self.cloud       = cloud
        self.before_scan = []
        self.after_scan  = []
        self.results     = []

    def run_before_scan(self):
        console.print(Panel.fit(
            "[bold red]💀 AutoRetest — BEFORE Fix Scan[/bold red]\n"
            f"[white]Project: {self.project_id}[/white]\n"
            f"[white]Cloud: {self.cloud.upper()}[/white]\n"
            f"[dim]Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]",
            border_style="red"
        ))

        findings = self._run_scan()
        self.before_scan = findings
        self._save_snapshot("before", findings)

        console.print(
            f"\n  [bold red]BEFORE: {len(findings)} findings found[/bold red]\n"
        )
        return findings

    def run_after_scan(self):
        console.print(Panel.fit(
            "[bold green]💀 AutoRetest — AFTER Fix Scan[/bold green]\n"
            f"[white]Project: {self.project_id}[/white]\n"
            f"[white]Cloud: {self.cloud.upper()}[/white]\n"
            f"[dim]Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]",
            border_style="green"
        ))

        findings = self._run_scan()
        self.after_scan = findings
        self._save_snapshot("after", findings)

        console.print(
            f"\n  [bold green]AFTER: {len(findings)} findings found[/bold green]\n"
        )
        return findings

    def _run_scan(self):
        if self.cloud == "gcp":
            from cli.scanner.gcp_scanner import GCPScanner
            scanner = GCPScanner(self.project_id)
            return scanner.run_full_scan()
        elif self.cloud == "aws":
            from cli.scanner.aws_scanner import AWSScanner
            scanner = AWSScanner()
            return scanner.run_full_scan()
        elif self.cloud == "azure":
            from cli.scanner.azure_scanner import AzureScanner
            scanner = AzureScanner(self.project_id)
            return scanner.run_full_scan()
        elif self.cloud == "oracle":
            from cli.scanner.oracle_scanner import OracleScanner
            scanner = OracleScanner()
            return scanner.run_full_scan()
        return []

    def _save_snapshot(self, label, findings):
        import json
        import os

        os.makedirs("reports", exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename  = f"reports/retest_{label}_{self.project_id}_{timestamp}.json"

        with open(filename, "w") as f:
            json.dump(findings, f, indent=2)

        console.print(
            f"  [dim]Snapshot saved: {filename}[/dim]"
        )

    def compare_results(self):
        console.print(Panel.fit(
            "[bold yellow]🔄 AutoRetest — Comparison Report[/bold yellow]\n"
            f"[white]Project: {self.project_id}[/white]",
            border_style="yellow"
        ))

        before_types = {f["type"]: f for f in self.before_scan}
        after_types  = {f["type"]: f for f in self.after_scan}

        resolved = []
        new_issues = []
        persisting = []

        # Find resolved issues
        for ftype, finding in before_types.items():
            if ftype not in after_types:
                resolved.append(finding)

        # Find new issues
        for ftype, finding in after_types.items():
            if ftype not in before_types:
                new_issues.append(finding)

        # Find persisting issues
        for ftype, finding in after_types.items():
            if ftype in before_types:
                persisting.append(finding)

        self.results = {
            "resolved":   resolved,
            "new_issues": new_issues,
            "persisting": persisting,
        }

        self._display_comparison(resolved, new_issues, persisting)
        return self.results

    def _display_comparison(self, resolved, new_issues, persisting):
        # Summary panel
        total_before = len(self.before_scan)
        total_after  = len(self.after_scan)
        improvement  = total_before - total_after

        imp_color = (
            "green"  if improvement > 0 else
            "red"    if improvement < 0 else
            "yellow"
        )

        console.print(Panel(
            f"[white]Before Fix:  {total_before} findings[/white]\n"
            f"[white]After Fix:   {total_after} findings[/white]\n"
            f"[{imp_color}]Change:      "
            f"{'↓' if improvement > 0 else '↑' if improvement < 0 else '='}"
            f" {abs(improvement)} findings[/{imp_color}]\n\n"
            f"[green]✅ Resolved:  {len(resolved)}[/green]\n"
            f"[red]🆕 New:       {len(new_issues)}[/red]\n"
            f"[yellow]⚠️  Persisting: {len(persisting)}[/yellow]",
            title="[bold yellow]🔄 Retest Summary[/bold yellow]",
            border_style="yellow"
        ))

        # Resolved table
        if resolved:
            table = Table(
                title="✅ Resolved Findings",
                border_style="green"
            )
            table.add_column("Type",     style="white",  width=30)
            table.add_column("Resource", style="dim",    width=25)
            table.add_column("Was",      style="bold",   width=10)

            severity_colors = {
                "CRITICAL": "[red]CRITICAL[/red]",
                "HIGH":     "[orange3]HIGH[/orange3]",
                "MEDIUM":   "[yellow]MEDIUM[/yellow]",
            }

            for f in resolved:
                table.add_row(
                    f["type"],
                    f["resource"][:23],
                    severity_colors.get(f["severity"], f["severity"])
                )
            console.print(table)

        # New issues table
        if new_issues:
            table = Table(
                title="🆕 New Issues Found",
                border_style="red"
            )
            table.add_column("Type",     style="white",  width=30)
            table.add_column("Resource", style="dim",    width=25)
            table.add_column("Severity", style="bold",   width=10)

            for f in new_issues:
                table.add_row(
                    f["type"],
                    f["resource"][:23],
                    f["severity"]
                )
            console.print(table)

        # Persisting issues
        if persisting:
            table = Table(
                title="⚠️  Still Persisting",
                border_style="yellow"
            )
            table.add_column("Type",     style="white",  width=30)
            table.add_column("Resource", style="dim",    width=25)
            table.add_column("Severity", style="bold",   width=10)

            for f in persisting:
                table.add_row(
                    f["type"],
                    f["resource"][:23],
                    f["severity"]
                )
            console.print(table)

        # Audit proof
        console.print(Panel(
            f"[bold white]AUDIT PROOF GENERATED[/bold white]\n\n"
            f"[green]✅ {len(resolved)} issues fixed and verified[/green]\n"
            f"[yellow]⚠️  {len(persisting)} issues still need attention[/yellow]\n"
            f"[red]🆕 {len(new_issues)} new issues introduced[/red]\n\n"
            f"[dim]Snapshots saved in reports/ folder[/dim]\n"
            f"[dim]Timestamp: "
            f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]",
            title="[bold green]📋 Audit Certificate[/bold green]",
            border_style="green"
        ))

    def run_full_retest(self):
        console.print(
            "\n[bold red]🔄 Starting AutoRetest Engine...[/bold red]\n"
        )

        # Before scan
        self.run_before_scan()

        console.print(
            "\n[bold yellow]⏳ Waiting for fixes to be applied...[/bold yellow]"
        )
        console.print(
            "[dim]Press ENTER when fixes are applied to run after scan...[/dim]"
        )
        input()

        # After scan
        self.run_after_scan()

        # Compare
        return self.compare_results()