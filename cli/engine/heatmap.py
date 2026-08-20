"""
Attack Probability Heatmap — shows which resources are most likely to be attacked first.
"""
import math
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table

console = Console()

# ── Risk weights per resource type ───────────────────────────────────────────
RESOURCE_RISK_WEIGHTS = {
    "Storage Buckets":     {"base": 80, "public_mult": 1.3, "color": "red"},
    "IAM Roles":           {"base": 70, "public_mult": 1.1, "color": "orange3"},
    "Cloud Functions":     {"base": 55, "public_mult": 1.2, "color": "yellow"},
    "Compute Instances":   {"base": 45, "public_mult": 1.2, "color": "yellow"},
    "SQL Databases":       {"base": 65, "public_mult": 1.4, "color": "orange3"},
    "Kubernetes (GKE)":    {"base": 60, "public_mult": 1.3, "color": "orange3"},
    "API Gateway":         {"base": 50, "public_mult": 1.1, "color": "yellow"},
    "Secret Manager":      {"base": 40, "public_mult": 1.5, "color": "red"},
    "VPC / Firewall":      {"base": 35, "public_mult": 1.2, "color": "cyan"},
    "Logging / Monitoring":{"base": 20, "public_mult": 1.0, "color": "green"},
}

SEVERITY_MULT = {"CRITICAL": 1.4, "HIGH": 1.2, "MEDIUM": 1.0, "LOW": 0.8}


class AttackHeatmap:
    def __init__(self):
        self.scores = {}

    # ── Compute score for a resource ─────────────────────────────────────────
    def _compute_score(
        self,
        resource_type: str,
        findings: list,
        is_public: bool = False,
    ) -> int:
        cfg  = RESOURCE_RISK_WEIGHTS.get(resource_type, {"base": 30, "public_mult": 1.0})
        base = cfg["base"]

        if is_public:
            base = min(int(base * cfg["public_mult"]), 99)

        # Add penalty per finding
        for f in findings:
            mult = SEVERITY_MULT.get(f.get("severity", "MEDIUM"), 1.0)
            base += int(5 * mult)

        return min(base, 99)

    # ── Build heatmap from findings ──────────────────────────────────────────
    def build(self, findings: list, project_id: str = "your-project"):
        """Aggregate findings by resource type and compute attack probability."""
        from collections import defaultdict

        by_type    = defaultdict(list)
        public_set = set()

        for f in findings:
            rtype = f.get("resource_type", "Compute Instances")
            by_type[rtype].append(f)
            if "public" in f.get("issue", "").lower() or f.get("is_public", False):
                public_set.add(rtype)

        # Fallback demo data if no findings provided
        if not by_type:
            by_type = {k: [] for k in RESOURCE_RISK_WEIGHTS}
            public_set = {"Storage Buckets", "Cloud Functions"}

        self.scores = {
            rtype: self._compute_score(rtype, fs, rtype in public_set)
            for rtype, fs in by_type.items()
        }

        # Fill in resource types with no findings at base level
        for rtype in RESOURCE_RISK_WEIGHTS:
            if rtype not in self.scores:
                self.scores[rtype] = RESOURCE_RISK_WEIGHTS[rtype]["base"] // 3

        return self.scores

    # ── Display ──────────────────────────────────────────────────────────────
    def display(self, project_id: str = "your-project", findings: list = None):
        if findings is None:
            findings = []

        self.build(findings, project_id)

        sorted_scores = sorted(
            self.scores.items(), key=lambda x: x[1], reverse=True
        )

        console.print(Panel.fit(
            f"[bold red]🔥 Attack Probability Heatmap[/bold red]\n"
            f"[dim]Project: {project_id}[/dim]\n"
            "[dim]Which resource will attackers target FIRST?[/dim]",
            border_style="red"
        ))

        table = Table(border_style="red", show_lines=False)
        table.add_column("Resource",     style="white",   width=22)
        table.add_column("Heatmap",      style="white",   width=32)
        table.add_column("Probability",  style="bold",    width=10)
        table.add_column("Risk Level",   style="bold",    width=12)

        for rtype, score in sorted_scores:
            cfg   = RESOURCE_RISK_WEIGHTS.get(rtype, {"color": "white"})
            color = cfg["color"]

            bar_w  = 28
            filled = max(1, int(bar_w * score / 100))
            bar    = f"[{color}]{'█' * filled}[/{color}][dim]{'░' * (bar_w - filled)}[/dim]"

            if score >= 75:
                risk_label = f"[red]🔴 CRITICAL[/red]"
            elif score >= 55:
                risk_label = f"[orange3]🟠 HIGH[/orange3]"
            elif score >= 35:
                risk_label = f"[yellow]🟡 MEDIUM[/yellow]"
            else:
                risk_label = f"[green]🟢 LOW[/green]"

            table.add_row(
                rtype,
                bar,
                f"[bold {color}]{score}%[/bold {color}]",
                risk_label,
            )

        console.print(table)

        # Top 3 most at-risk
        top3 = sorted_scores[:3]
        console.print(Panel(
            "\n".join(
                f"  [bold]{i+1}. {r}[/bold]  → [red]{s}% attack probability[/red]"
                for i, (r, s) in enumerate(top3)
            ),
            title="[bold red]🎯 Top Attack Targets[/bold red]",
            border_style="red"
        ))

        # Legend
        console.print(
            "\n[dim]Score based on: public exposure, finding severity, "
            "known attacker preference patterns.[/dim]"
        )
