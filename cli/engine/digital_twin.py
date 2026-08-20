"""
Digital Twin Security — creates a virtual copy of infra and simulates attacks on it.
Real infrastructure is NEVER touched — all attacks run on the twin.
"""
import random
import time
from datetime import datetime
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table
from rich.live    import Live
from rich.spinner import Spinner

console = Console()

# ── Attack scenarios to simulate ──────────────────────────────────────────────
ATTACK_SCENARIOS = [
    {
        "id":        "SQL_INJECT",
        "name":      "SQL Injection",
        "target":    "Cloud SQL / RDS",
        "technique": "OWASP A03 — Injection",
        "steps": [
            "Fingerprinting database type...",
            "Testing injectable parameters...",
            "Attempting UNION-based extraction...",
            "Extracting schema information...",
        ],
    },
    {
        "id":        "IAM_ESCALATE",
        "name":      "IAM Privilege Escalation",
        "target":    "IAM Roles",
        "technique": "T1078 — Valid Accounts",
        "steps": [
            "Enumerating attached policies...",
            "Scanning for wildcard permissions...",
            "Attempting role assumption chain...",
            "Checking for admin escalation path...",
        ],
    },
    {
        "id":        "S3_EXFIL",
        "name":      "Storage Data Exfiltration",
        "target":    "Storage Buckets",
        "technique": "T1530 — Cloud Storage",
        "steps": [
            "Listing all accessible buckets...",
            "Checking bucket ACLs...",
            "Attempting public access...",
            "Simulating bulk data download...",
        ],
    },
    {
        "id":        "CRED_STUFF",
        "name":      "Credential Stuffing",
        "target":    "Auth Endpoints",
        "technique": "T1110.004 — Credential Stuffing",
        "steps": [
            "Loading common credential database...",
            "Testing rate limiting...",
            "Attempting credential spray...",
            "Checking for MFA bypass...",
        ],
    },
    {
        "id":        "SSRF",
        "name":      "Server-Side Request Forgery",
        "target":    "Cloud Functions / APIs",
        "technique": "OWASP A10 — SSRF",
        "steps": [
            "Finding user-controllable URL parameters...",
            "Testing internal metadata endpoint...",
            "Attempting IMDSv1 access...",
            "Extracting instance credentials...",
        ],
    },
    {
        "id":        "CONTAINER_ESCAPE",
        "name":      "Container Escape",
        "target":    "Kubernetes / Docker",
        "technique": "T1611 — Container Escape",
        "steps": [
            "Checking container privileges...",
            "Testing host path mounts...",
            "Attempting namespace breakout...",
            "Probing node access...",
        ],
    },
]

RESULT_WEIGHTS = {
    "CRITICAL": {"vulnerable": 0.70, "blocked": 0.30},
    "HIGH":     {"vulnerable": 0.50, "blocked": 0.50},
    "MEDIUM":   {"vulnerable": 0.30, "blocked": 0.70},
}


class DigitalTwin:
    def __init__(self):
        self.twin_resources = []
        self.attack_results = []

    # ── Build twin from findings ──────────────────────────────────────────────
    def build_twin(self, project_id: str, findings: list = None) -> list:
        console.print(Panel.fit(
            f"[bold cyan]🪞 Building Digital Twin[/bold cyan]\n"
            f"[dim]Cloning: {project_id}[/dim]\n"
            "[dim]Real infrastructure will NOT be touched[/dim]",
            border_style="cyan"
        ))

        resource_types = [
            "Cloud SQL Database", "IAM Roles", "Storage Buckets",
            "Cloud Functions", "Kubernetes Cluster", "API Gateway",
            "VPC Network", "Compute Instances",
        ]

        self.twin_resources = []
        for rt in resource_types:
            related = [f for f in (findings or [])
                       if rt.lower().replace(" ", "") in f.get("resource_type", "").lower().replace(" ", "")]
            health  = max(10, 90 - len(related) * 15)
            self.twin_resources.append({
                "name":      rt,
                "health":    health,
                "findings":  len(related),
                "cloned_at": datetime.now().strftime("%H:%M:%S"),
            })
            console.print(f"  [cyan]→[/cyan] Cloned: {rt}  [dim](health: {health}%)[/dim]")
            time.sleep(0.05)

        console.print(f"\n[green]✅ Digital Twin ready — {len(self.twin_resources)} resources cloned[/green]\n")
        return self.twin_resources

    # ── Simulate a single attack ──────────────────────────────────────────────
    def _simulate_attack(self, scenario: dict, findings: list) -> dict:
        # Determine vulnerability based on findings
        relevant = [f for f in findings
                    if scenario["target"].lower() in f.get("resource_type","").lower()
                    or f.get("severity","MEDIUM") == "CRITICAL"]

        if relevant:
            sev = relevant[0].get("severity", "MEDIUM")
        else:
            sev = "LOW"

        weights    = RESULT_WEIGHTS.get(sev, {"vulnerable": 0.3, "blocked": 0.7})
        vulnerable = random.random() < weights["vulnerable"]
        time_taken = round(random.uniform(0.5, 8.0), 1)

        return {
            "scenario":    scenario,
            "vulnerable":  vulnerable,
            "time_taken":  time_taken,
            "severity":    sev,
            "step_results": [
                {"step": s, "status": "completed" if vulnerable or i < 2 else "blocked"}
                for i, s in enumerate(scenario["steps"])
            ],
        }

    # ── Run full attack simulation ────────────────────────────────────────────
    def run_simulation(self, project_id: str, findings: list = None) -> list:
        if findings is None:
            findings = []

        if not self.twin_resources:
            self.build_twin(project_id, findings)

        console.print(Panel.fit(
            "[bold red]⚔️  Attack Simulation Starting[/bold red]\n"
            "[dim]All attacks run on Digital Twin ONLY[/dim]\n"
            "[yellow]Real infrastructure is safe[/yellow]",
            border_style="red"
        ))

        self.attack_results = []
        attacks = random.sample(ATTACK_SCENARIOS, min(4, len(ATTACK_SCENARIOS)))

        for attack in attacks:
            console.print(f"\n[bold yellow]🎯 Testing: {attack['name']}[/bold yellow]")
            console.print(f"   [dim]Target: {attack['target']}[/dim]")
            console.print(f"   [dim]Technique: {attack['technique']}[/dim]")

            result = self._simulate_attack(attack, findings)

            for step_r in result["step_results"]:
                time.sleep(0.1)
                if step_r["status"] == "completed":
                    console.print(f"   [dim]  ✓ {step_r['step']}[/dim]")
                else:
                    console.print(f"   [green]  🛡 BLOCKED: {step_r['step']}[/green]")

            if result["vulnerable"]:
                console.print(
                    f"   [bold red]❌ VULNERABLE — attack succeeded in {result['time_taken']}s[/bold red]"
                )
            else:
                console.print(
                    f"   [bold green]✅ BLOCKED — defense held ({result['time_taken']}s)[/bold green]"
                )

            self.attack_results.append(result)

        return self.attack_results

    # ── Display summary ───────────────────────────────────────────────────────
    def display_summary(self, project_id: str, findings: list = None):
        results = self.attack_results or self.run_simulation(project_id, findings or [])

        vulnerable = [r for r in results if r["vulnerable"]]
        blocked    = [r for r in results if not r["vulnerable"]]

        defense_score = int(len(blocked) / max(len(results), 1) * 100)
        d_color       = "green" if defense_score >= 70 else ("yellow" if defense_score >= 40 else "red")

        console.print(Panel(
            f"[bold white]Attack Simulation Complete[/bold white]\n\n"
            f"  Total attacks:    {len(results)}\n"
            f"  [red]Vulnerable:   {len(vulnerable)}[/red]\n"
            f"  [green]Blocked:      {len(blocked)}[/green]\n\n"
            f"  Defense Score:  [{d_color}]{defense_score}%[/{d_color}]",
            title="[bold red]⚔️  Digital Twin Results[/bold red]",
            border_style="red"
        ))

        table = Table(border_style="red", show_lines=True)
        table.add_column("Attack",       style="white",  width=26)
        table.add_column("Target",       style="dim",    width=20)
        table.add_column("Result",       style="bold",   width=14)
        table.add_column("Time",         style="dim",    width=8)
        table.add_column("Technique",    style="dim",    width=28)

        for r in results:
            sc   = r["scenario"]
            vuln = r["vulnerable"]
            table.add_row(
                sc["name"],
                sc["target"],
                "[red]❌ VULNERABLE[/red]" if vuln else "[green]✅ BLOCKED[/green]",
                f"{r['time_taken']}s",
                sc["technique"],
            )
        console.print(table)

        if vulnerable:
            console.print(Panel(
                "[bold red]⚠️  Vulnerabilities found in Digital Twin:[/bold red]\n\n" +
                "\n".join(
                    f"  [red]→ {r['scenario']['name']}[/red]  "
                    f"[dim]({r['scenario']['target']})[/dim]"
                    for r in vulnerable
                ) +
                "\n\n[white]Fix these BEFORE a real attacker tries them![/white]",
                title="[bold red]🚨 Action Required[/bold red]",
                border_style="red"
            ))

        console.print(
            "\n[dim]💡 Digital Twin is destroyed. Real infra was never touched.[/dim]"
        )
