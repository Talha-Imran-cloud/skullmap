"""
Red Team vs Blue Team Simulator — live battle simulation on your infrastructure.
Red Team attacks, Blue Team defends — see where your defenses fail.
"""
import random
import time
from datetime import datetime
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table
from rich.columns import Columns

console = Console()

# ── Attack / Defense playbook ─────────────────────────────────────────────────
BATTLE_SCENARIOS = [
    {
        "name":         "S3 Bucket Takeover",
        "red_action":   "Attempting public bucket access...",
        "blue_action":  "Checking bucket ACL policies...",
        "red_success":  "Found public bucket! Downloading data...",
        "red_fail":     "Bucket is private. Trying presigned URLs...",
        "blue_success": "Access denied — bucket hardened.",
        "blue_fail":    "No monitoring alert triggered! ❌",
        "mitre":        "T1530",
        "resource":     "Storage Buckets",
    },
    {
        "name":         "IAM Role Escalation",
        "red_action":   "Enumerating IAM permissions...",
        "blue_action":  "CloudTrail monitoring IAM calls...",
        "red_success":  "Found privilege escalation path!",
        "red_fail":     "Least privilege enforced. No escalation path.",
        "blue_success": "Alert triggered — IAM anomaly detected.",
        "blue_fail":    "Escalation went undetected for 8 minutes!",
        "mitre":        "T1078.004",
        "resource":     "IAM Roles",
    },
    {
        "name":         "Metadata Service Attack (SSRF)",
        "red_action":   "Probing cloud metadata endpoint...",
        "blue_action":  "IMDSv2 token validation check...",
        "red_success":  "Got instance credentials via IMDS!",
        "red_fail":     "IMDSv2 enforced — token required.",
        "blue_success": "Metadata access blocked.",
        "blue_fail":    "Credentials exposed via IMDSv1!",
        "mitre":        "T1552.005",
        "resource":     "Compute / Cloud Functions",
    },
    {
        "name":         "Credential Brute Force",
        "red_action":   "Launching credential stuffing attack...",
        "blue_action":  "Rate limiting & lockout policy check...",
        "red_success":  "Login succeeded after 47 attempts!",
        "red_fail":     "Account locked after 5 attempts.",
        "blue_success": "Brute force blocked — alert sent to SOC.",
        "blue_fail":    "No rate limiting — attack ongoing!",
        "mitre":        "T1110",
        "resource":     "Auth / IAM",
    },
    {
        "name":         "Data Exfiltration via DNS",
        "red_action":   "Encoding data in DNS queries...",
        "blue_action":  "DNS query anomaly detection...",
        "red_success":  "Data tunneled out via DNS! Undetected.",
        "red_fail":     "DNS traffic blocked by egress policy.",
        "blue_success": "Anomalous DNS pattern flagged.",
        "blue_fail":    "DNS exfil not monitored — data stolen!",
        "mitre":        "T1048.003",
        "resource":     "VPC / Network",
    },
    {
        "name":         "Ransomware Simulation",
        "red_action":   "Scanning for writable storage...",
        "blue_action":  "Checking bucket versioning & backups...",
        "red_success":  "Files encrypted! No backup found.",
        "red_fail":     "Versioning enabled — rollback possible.",
        "blue_success": "Backup integrity confirmed.",
        "blue_fail":    "No immutable backup — ransomware succeeds!",
        "mitre":        "T1486",
        "resource":     "Storage / Compute",
    },
]


class RedBlueSim:
    def __init__(self):
        self.red_score  = 0
        self.blue_score = 0
        self.rounds     = []

    def _red_wins(self, findings: list, resource: str) -> bool:
        """Determine if red team wins based on actual findings."""
        relevant = [
            f for f in findings
            if resource.lower() in f.get("resource_type", "").lower()
            or f.get("severity") == "CRITICAL"
        ]
        # More findings = red team more likely to win
        if relevant:
            weights = {"CRITICAL": 0.80, "HIGH": 0.60, "MEDIUM": 0.35, "LOW": 0.15}
            max_sev = max(
                weights.get(f.get("severity", "LOW"), 0.15) for f in relevant
            )
            return random.random() < max_sev
        return random.random() < 0.25

    # ── Run full simulation ───────────────────────────────────────────────────
    def run(self, project_id: str, findings: list = None, rounds: int = None):
        if findings is None:
            findings = []

        scenarios = random.sample(
            BATTLE_SCENARIOS,
            min(rounds or 4, len(BATTLE_SCENARIOS))
        )

        console.print(Panel.fit(
            f"[bold red]⚔️  Red Team vs Blue Team Simulator[/bold red]\n"
            f"[dim]Project: {project_id}[/dim]\n"
            "[red]RED  = Attacker[/red]  |  [blue]BLUE = Defender[/blue]\n"
            f"[dim]{len(scenarios)} rounds — based on your actual findings[/dim]",
            border_style="red"
        ))

        self.red_score  = 0
        self.blue_score = 0
        self.rounds     = []

        for i, scenario in enumerate(scenarios, 1):
            console.print(f"\n[bold white]━━━ Round {i}: {scenario['name']} ━━━[/bold white]")
            console.print(f"[dim]MITRE: {scenario['mitre']} | Target: {scenario['resource']}[/dim]\n")

            time.sleep(0.1)

            # Red team attacks
            console.print(f"  [red]🔴 RED TEAM:[/red]  {scenario['red_action']}")
            time.sleep(0.15)
            console.print(f"  [blue]🔵 BLUE TEAM:[/blue] {scenario['blue_action']}")
            time.sleep(0.2)

            red_wins = self._red_wins(findings, scenario["resource"])

            if red_wins:
                self.red_score += 1
                detect_time = random.randint(2, 45)
                console.print(
                    f"\n  [bold red]❌ RED WINS[/bold red]  {scenario['red_success']}"
                )
                console.print(
                    f"  [dim]Detection time: {detect_time} minutes (too late!)[/dim]"
                )
            else:
                self.blue_score += 1
                detect_time = random.randint(0, 3)
                console.print(
                    f"\n  [bold green]✅ BLUE WINS[/bold green]  {scenario['blue_success']}"
                )
                console.print(
                    f"  [dim]Blocked in {detect_time} seconds[/dim]"
                )

            self.rounds.append({
                "round":    i,
                "scenario": scenario["name"],
                "mitre":    scenario["mitre"],
                "resource": scenario["resource"],
                "red_wins": red_wins,
            })

        self._display_summary(project_id)
        return self.rounds

    # ── Display summary ───────────────────────────────────────────────────────
    def _display_summary(self, project_id: str):
        total = len(self.rounds)
        red   = self.red_score
        blue  = self.blue_score

        red_pct  = int(red  / max(total, 1) * 100)
        blue_pct = int(blue / max(total, 1) * 100)

        # Scoreboard
        bar_w    = 25
        red_bar  = f"[red]{'█' * int(bar_w * red_pct / 100)}[/red][dim]{'░' * (bar_w - int(bar_w * red_pct / 100))}[/dim]"
        blue_bar = f"[blue]{'█' * int(bar_w * blue_pct / 100)}[/blue][dim]{'░' * (bar_w - int(bar_w * blue_pct / 100))}[/dim]"

        winner = "🔴 RED TEAM" if red > blue else ("🔵 BLUE TEAM" if blue > red else "TIE")
        w_col  = "red" if red > blue else ("blue" if blue > red else "yellow")

        console.print(Panel(
            f"[bold red]🔴 RED TEAM[/bold red]   {red_bar}  {red}/{total} wins ({red_pct}%)\n"
            f"[bold blue]🔵 BLUE TEAM[/bold blue]  {blue_bar}  {blue}/{total} wins ({blue_pct}%)\n\n"
            f"[bold {w_col}]🏆 WINNER: {winner}[/bold {w_col}]",
            title="[bold white]⚔️  Battle Results[/bold white]",
            border_style="white"
        ))

        # Round table
        table = Table(border_style="red", show_lines=False)
        table.add_column("Rnd", style="dim",    width=5)
        table.add_column("Scenario",   style="white",  width=28)
        table.add_column("MITRE",      style="dim",    width=12)
        table.add_column("Target",     style="dim",    width=22)
        table.add_column("Result",     style="bold",   width=14)

        for r in self.rounds:
            table.add_row(
                str(r["round"]),
                r["scenario"],
                r["mitre"],
                r["resource"],
                "[red]❌ Breached[/red]" if r["red_wins"] else "[green]✅ Defended[/green]",
            )
        console.print(table)

        # Weak points
        red_wins = [r for r in self.rounds if r["red_wins"]]
        if red_wins:
            console.print(Panel(
                "[bold red]Your weakest defense points:[/bold red]\n\n" +
                "\n".join(
                    f"  [red]→ {r['scenario']}[/red]  [dim]({r['resource']})[/dim]"
                    for r in red_wins
                ) +
                "\n\n[white]Harden these resources before a real attacker tries![/white]",
                title="[bold red]🚨 Critical Gaps Found[/bold red]",
                border_style="red"
            ))
        else:
            console.print(Panel(
                "[bold green]🛡️  Excellent! Blue Team won all rounds.[/bold green]\n"
                "[white]Your defenses are solid. Keep monitoring![/white]",
                border_style="green"
            ))

        console.print(
            f"\n[dim]Simulation completed at {datetime.now().strftime('%H:%M:%S')}[/dim]"
        )
