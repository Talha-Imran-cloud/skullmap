"""
Blast Radius Calculator — if a resource is compromised, what's the domino effect?
"""
import json
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table
from rich.tree    import Tree

console = Console()

# ── Resource dependency graph ─────────────────────────────────────────────────
DEPENDENCY_MAP = {
    "Storage Bucket": {
        "can_expose": ["Lambda Functions", "RDS Databases", "App Credentials", "Backup Data"],
        "blast_multiplier": 1.4,
        "typical_records": 500000,
    },
    "IAM Role": {
        "can_expose": ["All Cloud Resources", "Service Accounts", "API Keys", "Admin Access"],
        "blast_multiplier": 2.0,
        "typical_records": 0,
    },
    "API Gateway": {
        "can_expose": ["Backend Services", "Database Connections", "Internal APIs", "Auth Tokens"],
        "blast_multiplier": 1.3,
        "typical_records": 100000,
    },
    "Cloud Function": {
        "can_expose": ["Environment Variables", "Connected Databases", "Storage Buckets", "API Keys"],
        "blast_multiplier": 1.2,
        "typical_records": 50000,
    },
    "SQL Database": {
        "can_expose": ["All User Data", "PII Records", "Financial Data", "Auth Tables"],
        "blast_multiplier": 1.8,
        "typical_records": 2000000,
    },
    "Kubernetes Cluster": {
        "can_expose": ["All Pods", "Secrets", "ConfigMaps", "Service Accounts", "Node Access"],
        "blast_multiplier": 2.2,
        "typical_records": 0,
    },
    "VPC / Network": {
        "can_expose": ["All Internal Services", "Private Databases", "Internal APIs"],
        "blast_multiplier": 1.9,
        "typical_records": 0,
    },
    "Secret Manager": {
        "can_expose": ["All API Keys", "DB Passwords", "TLS Certs", "OAuth Tokens"],
        "blast_multiplier": 2.5,
        "typical_records": 0,
    },
}

BLAST_LEVELS = [
    (90, "CATASTROPHIC", "red",    "💀"),
    (70, "CRITICAL",     "red",    "🔴"),
    (50, "SEVERE",       "orange3","🟠"),
    (30, "HIGH",         "yellow", "🟡"),
    (0,  "MODERATE",     "green",  "🟢"),
]


class BlastRadiusCalculator:
    def __init__(self):
        self.results = {}

    def _blast_score(self, resource_type: str, findings: list) -> int:
        cfg   = DEPENDENCY_MAP.get(resource_type, {"blast_multiplier": 1.0})
        base  = 40
        base += len(findings) * 8
        base  = int(base * cfg["blast_multiplier"])
        return min(base, 99)

    def _get_level(self, score: int):
        for threshold, label, color, emoji in BLAST_LEVELS:
            if score >= threshold:
                return label, color, emoji
        return "MODERATE", "green", "🟢"

    def calculate(self, resource: str, resource_type: str, findings: list, project_id: str):
        score          = self._blast_score(resource_type, findings)
        label, color, emoji = self._get_level(score)
        cfg            = DEPENDENCY_MAP.get(resource_type, {})
        exposed        = cfg.get("can_expose", ["Unknown resources"])
        records        = cfg.get("typical_records", 0)

        self.results = {
            "resource":      resource,
            "resource_type": resource_type,
            "score":         score,
            "label":         label,
            "color":         color,
            "emoji":         emoji,
            "exposed":       exposed,
            "records":       records,
            "findings":      findings,
        }
        return self.results

    def display(self, resource: str, resource_type: str = "Storage Bucket",
                findings: list = None, project_id: str = "your-project"):
        if findings is None:
            findings = [{"severity": "CRITICAL"}, {"severity": "HIGH"}]

        r = self.calculate(resource, resource_type, findings, project_id)

        console.print(Panel.fit(
            f"[bold red]💥 Blast Radius Calculator[/bold red]\n"
            f"[dim]Resource: {resource} ({resource_type})[/dim]\n"
            f"[dim]Project:  {project_id}[/dim]",
            border_style="red"
        ))

        # Score bar
        bar_w  = 35
        filled = max(1, int(bar_w * r["score"] / 100))
        bar    = f"[{r['color']}]{'█' * filled}[/{r['color']}][dim]{'░' * (bar_w - filled)}[/dim]"
        console.print(f"\n  {bar}  [{r['color']}]{r['emoji']} {r['score']}% — {r['label']}[/{r['color']}]\n")

        # Domino effect tree
        tree = Tree(f"[bold red]💀 {resource}[/bold red] [dim](compromised)[/dim]")
        for item in r["exposed"]:
            tree.add(f"[{r['color']}]→ {item} exposed[/{r['color']}]")
        console.print(tree)

        # Impact table
        table = Table(border_style="red", show_header=False, box=None, padding=(0, 2))
        table.add_column("Key",   style="dim",        width=22)
        table.add_column("Value", style="bold white")

        criticals = sum(1 for f in findings if f.get("severity") == "CRITICAL")
        highs     = sum(1 for f in findings if f.get("severity") == "HIGH")

        table.add_row("Blast Score",       f"[{r['color']}]{r['score']}/100[/{r['color']}]")
        table.add_row("Severity",          f"[{r['color']}]{r['emoji']} {r['label']}[/{r['color']}]")
        table.add_row("Resources at Risk", str(len(r["exposed"])))
        table.add_row("Records Exposed",   f"{r['records']:,}" if r["records"] else "Varies")
        table.add_row("Critical Findings", f"[red]{criticals}[/red]")
        table.add_row("High Findings",     f"[orange3]{highs}[/orange3]")

        console.print()
        console.print(table)

        if r["score"] >= 70:
            console.print(Panel(
                f"[bold red]{r['emoji']} {r['label']} BLAST RADIUS DETECTED[/bold red]\n\n"
                "[white]Immediate actions:[/white]\n"
                f"[red]1. Isolate {resource} NOW[/red]\n"
                "[red]2. Revoke all connected credentials[/red]\n"
                "[red]3. Enable audit logging on all exposed resources[/red]\n"
                "[red]4. Notify security team immediately[/red]",
                title="[bold red]🚨 Emergency Response Required[/bold red]",
                border_style="red"
            ))
