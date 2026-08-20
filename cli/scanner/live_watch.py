import time
import schedule
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.live import Live
from rich.table import Table
from cli.config import config

console = Console()

class LiveWatcher:
    def __init__(self, project_id, interval=300):
        self.project_id = project_id
        self.interval = interval  # seconds
        self.scan_history = []
        self.is_running = False
        self.total_scans = 0
        self.total_chains_found = 0

    def _run_scan(self):
        from cli.scanner.gcp_scanner import GCPScanner
        from cli.engine.chain_builder import ChainBuilder
        from cli.engine.risk_scorer import RiskScorer
        from cli.alerts.slack_alert import SlackAlerter
        from cli.alerts.teams_alert import TeamsAlerter

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        console.print(f"\n[bold red]💀 SkullMap Live Scan — {timestamp}[/bold red]")

        # Run scan
        scanner = GCPScanner(self.project_id)
        findings = scanner.run_full_scan()

        # Build chains
        builder = ChainBuilder(findings)
        chains = builder.build_chains()
        builder.display_chains()

        # Risk score
        scorer = RiskScorer(chains, findings)
        risk_report = scorer.display_risk_report()

        # Save to history
        scan_result = {
            "timestamp": timestamp,
            "findings": len(findings),
            "chains": len(chains),
            "risk_score": risk_report["overall_score"],
            "risk_level": risk_report["risk_level"],
            "chain_titles": [c["title"] for c in chains]
        }
        self.scan_history.append(scan_result)
        self.total_scans += 1
        self.total_chains_found += len(chains)

        # Send alerts if critical chains found
        critical_chains = [c for c in chains if c["severity"] == "CRITICAL"]
        if critical_chains:
            console.print("\n[red]🚨 Critical chains found — sending alerts![/red]")

            if config.SLACK_WEBHOOK_URL:
                slack = SlackAlerter()
                slack.send_all_chain_alerts(critical_chains)
                slack.send_scan_summary(findings, chains, self.project_id)

            if config.TEAMS_WEBHOOK_URL:
                teams = TeamsAlerter()
                teams.send_all_chain_alerts(critical_chains)
                teams.send_scan_summary(findings, chains, self.project_id)

        # Check chain evolution
        self._check_evolution(scan_result)

        return scan_result

    def _check_evolution(self, current_scan):
        if len(self.scan_history) < 2:
            return

        prev = self.scan_history[-2]
        curr = current_scan

        if curr["chains"] > prev["chains"]:
            diff = curr["chains"] - prev["chains"]
            console.print(Panel(
                f"[red]⚠ CHAIN EVOLUTION DETECTED!\n"
                f"Previous scan: {prev['chains']} chains\n"
                f"Current scan:  {curr['chains']} chains\n"
                f"New chains:    +{diff} 🔺[/red]",
                title="📈 Chain Evolution Alert",
                border_style="red"
            ))
        elif curr["chains"] < prev["chains"]:
            diff = prev["chains"] - curr["chains"]
            console.print(Panel(
                f"[green]✓ CHAINS REDUCED!\n"
                f"Previous: {prev['chains']} chains\n"
                f"Current:  {curr['chains']} chains\n"
                f"Fixed:    -{diff} 🔻[/green]",
                title="📈 Chain Evolution",
                border_style="green"
            ))

    def _display_watch_status(self):
        table = Table(
            title="💀 SkullMap Watch Status",
            border_style="red"
        )
        table.add_column("Timestamp", style="white")
        table.add_column("Findings", style="yellow")
        table.add_column("Chains", style="red")
        table.add_column("Risk Score", style="bold")
        table.add_column("Risk Level", style="bold")

        risk_colors = {
            "CRITICAL": "[red]CRITICAL[/red]",
            "HIGH":     "[orange3]HIGH[/orange3]",
            "MEDIUM":   "[yellow]MEDIUM[/yellow]",
            "LOW":      "[green]LOW[/green]"
        }

        for scan in self.scan_history[-10:]:
            table.add_row(
                scan["timestamp"],
                str(scan["findings"]),
                str(scan["chains"]),
                str(scan["risk_score"]),
                risk_colors.get(scan["risk_level"], scan["risk_level"])
            )

        console.print(table)
        console.print(
            f"\n[white]Total scans: {self.total_scans} | "
            f"Total chains found: {self.total_chains_found}[/white]"
        )

    def run_once(self):
        console.print(Panel.fit(
            "[bold red]💀 SkullMap — Single Scan Mode[/bold red]\n"
            f"[white]Project: {self.project_id}[/white]",
            border_style="red"
        ))
        result = self._run_scan()
        self._display_watch_status()
        return result

    def run_watch(self):
        self.is_running = True
        interval_min = self.interval // 60

        console.print(Panel.fit(
            f"[bold red]💀 SkullMap — Watch Mode Active[/bold red]\n"
            f"[white]Project: {self.project_id}[/white]\n"
            f"[white]Interval: every {interval_min} minutes[/white]\n"
            f"[yellow]Press CTRL+C to stop[/yellow]",
            border_style="red"
        ))

        # First scan immediately
        self._run_scan()
        self._display_watch_status()

        # Schedule recurring scans
        schedule.every(self.interval).seconds.do(self._run_scan)

        try:
            while self.is_running:
                schedule.run_pending()

                # Show countdown
                next_run = schedule.next_run()
                if next_run:
                    now = datetime.now()
                    remaining = (next_run - now).seconds
                    console.print(
                        f"\r[dim]Next scan in: {remaining}s | "
                        f"Total scans: {self.total_scans}[/dim]",
                        end=""
                    )

                time.sleep(1)

        except KeyboardInterrupt:
            self.is_running = False
            console.print("\n\n[yellow]⚠ Watch mode stopped by user[/yellow]")
            self._display_watch_status()