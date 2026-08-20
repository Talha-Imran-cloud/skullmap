from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# Industry average scores by sector
INDUSTRY_BENCHMARKS = {
    "fintech": {
        "avg_risk_score":      45,
        "avg_critical_chains": 2,
        "avg_findings":        12,
        "top_10_score":        85,
        "bottom_10_score":     20,
    },
    "healthcare": {
        "avg_risk_score":      52,
        "avg_critical_chains": 3,
        "avg_findings":        15,
        "top_10_score":        80,
        "bottom_10_score":     25,
    },
    "ecommerce": {
        "avg_risk_score":      58,
        "avg_critical_chains": 4,
        "avg_findings":        18,
        "top_10_score":        78,
        "bottom_10_score":     30,
    },
    "saas": {
        "avg_risk_score":      42,
        "avg_critical_chains": 2,
        "avg_findings":        10,
        "top_10_score":        88,
        "bottom_10_score":     18,
    },
    "government": {
        "avg_risk_score":      61,
        "avg_critical_chains": 5,
        "avg_findings":        20,
        "top_10_score":        75,
        "bottom_10_score":     35,
    },
    "general": {
        "avg_risk_score":      55,
        "avg_critical_chains": 3,
        "avg_findings":        14,
        "top_10_score":        82,
        "bottom_10_score":     25,
    },
}

class SecurityBenchmarking:
    def __init__(self, chains, findings, risk_report, industry="general"):
        self.chains      = chains
        self.findings    = findings
        self.risk_report = risk_report
        self.industry    = industry.lower()
        self.benchmark   = INDUSTRY_BENCHMARKS.get(
            self.industry,
            INDUSTRY_BENCHMARKS["general"]
        )

    def _get_percentile(self, your_score, avg, top_10, bottom_10):
        if your_score >= top_10:
            return 95, "Top 10%", "green"
        elif your_score >= avg:
            pct = 50 + int(
                ((your_score - avg) / (top_10 - avg)) * 45
            )
            return pct, f"Top {100-pct}%", "yellow"
        elif your_score >= bottom_10:
            pct = 10 + int(
                ((your_score - bottom_10) / (avg - bottom_10)) * 40
            )
            return pct, f"Bottom {100-pct}%", "orange3"
        else:
            return 5, "Bottom 10%", "red"

    def _draw_bar(self, value, max_val=100, width=20):
        filled = int((value / max_val) * width)
        empty  = width - filled
        return "█" * filled + "░" * empty

    def calculate_benchmark(self):
        your_score    = self.risk_report.get("overall_score", 0)
        your_critical = len([
            c for c in self.chains
            if c["severity"] == "CRITICAL"
        ])
        your_findings = len(self.findings)

        # Lower is better for risk score
        inverted_your    = 100 - your_score
        inverted_avg     = 100 - self.benchmark["avg_risk_score"]
        inverted_top     = 100 - self.benchmark["bottom_10_score"]
        inverted_bottom  = 100 - self.benchmark["top_10_score"]

        percentile, rank, color = self._get_percentile(
            inverted_your,
            inverted_avg,
            inverted_top,
            inverted_bottom
        )

        worse_than = 100 - percentile

        return {
            "your_score":      your_score,
            "your_critical":   your_critical,
            "your_findings":   your_findings,
            "industry_avg":    self.benchmark["avg_risk_score"],
            "top_10":          self.benchmark["top_10_score"],
            "bottom_10":       self.benchmark["bottom_10_score"],
            "percentile":      percentile,
            "rank":            rank,
            "color":           color,
            "worse_than":      worse_than,
            "industry":        self.industry,
        }

    def display_benchmark_report(self):
        data = self.calculate_benchmark()

        console.print()
        console.print(
            "  ╔══════════════════════════════════════════╗",
            style="bold red"
        )
        console.print(
            "  ║    📊  INDUSTRY BENCHMARK COMPARISON     ║",
            style="bold red"
        )
        console.print(
            "  ╚══════════════════════════════════════════╝",
            style="bold red"
        )
        console.print()

        color = data["color"]

        # Main comparison panel
        your_bar     = self._draw_bar(data["your_score"])
        avg_bar      = self._draw_bar(data["industry_avg"])
        top_bar      = self._draw_bar(data["top_10"])
        bottom_bar   = self._draw_bar(data["bottom_10"])

        console.print(Panel(
            f"[bold {color}]  Your Score:       {data['your_score']}/100  "
            f"{your_bar}[/bold {color}]\n"
            f"[yellow]  Industry Avg:     {data['industry_avg']}/100  "
            f"{avg_bar}[/yellow]\n"
            f"[green]  Top 10%:          {data['top_10']}/100   "
            f"{top_bar}[/green]\n"
            f"[red]  Bottom 10%:       {data['bottom_10']}/100   "
            f"{bottom_bar}[/red]\n\n"
            f"[bold {color}]  Your Rank:        {data['rank']}[/bold {color}]\n"
            f"[white]  Industry:         {data['industry'].upper()}[/white]\n"
            f"[{color}]  You are worse than {data['worse_than']}% "
            f"of companies[/{color}]",
            title="[bold yellow]📊 Benchmark Comparison[/bold yellow]",
            border_style="yellow"
        ))

        # Detailed comparison table
        table = Table(
            title="📊 Detailed Comparison",
            border_style="yellow"
        )
        table.add_column("Metric",        style="white",  width=22)
        table.add_column("Your Score",    style="bold",   width=12)
        table.add_column("Industry Avg",  style="yellow", width=14)
        table.add_column("Top 10%",       style="green",  width=10)
        table.add_column("Status",        style="bold",   width=12)

        # Risk score row
        rs_status = (
            "[green]✅ Better[/green]"
            if data["your_score"] < data["industry_avg"]
            else "[red]❌ Worse[/red]"
        )
        table.add_row(
            "Risk Score",
            str(data["your_score"]),
            str(data["industry_avg"]),
            str(data["top_10"]),
            rs_status
        )

        # Critical chains row
        avg_crit = self.benchmark["avg_critical_chains"]
        cr_status = (
            "[green]✅ Better[/green]"
            if data["your_critical"] < avg_crit
            else "[red]❌ Worse[/red]"
        )
        table.add_row(
            "Critical Chains",
            str(data["your_critical"]),
            str(avg_crit),
            "0",
            cr_status
        )

        # Total findings row
        avg_find = self.benchmark["avg_findings"]
        fn_status = (
            "[green]✅ Better[/green]"
            if data["your_findings"] < avg_find
            else "[red]❌ Worse[/red]"
        )
        table.add_row(
            "Total Findings",
            str(data["your_findings"]),
            str(avg_find),
            "< 5",
            fn_status
        )

        console.print(table)

        # What to do panel
        if data["worse_than"] > 50:
            action_color = "red"
            action_msg   = (
                f"[red]⚠️  You are in the bottom half of "
                f"{data['industry'].upper()} companies![/red]\n\n"
                "[white]Immediate actions needed:[/white]\n"
                "[red]1. Fix all CRITICAL chains today[/red]\n"
                "[red]2. Review IAM policies this week[/red]\n"
                "[red]3. Enable audit logging immediately[/red]"
            )
        else:
            action_color = "green"
            action_msg   = (
                f"[green]✅ You are better than "
                f"{data['percentile']}% of "
                f"{data['industry'].upper()} companies![/green]\n\n"
                "[white]Keep improving:[/white]\n"
                "[green]1. Fix remaining HIGH severity issues[/green]\n"
                "[green]2. Aim for top 10% — score below "
                f"{data['top_10']}[/green]\n"
                "[green]3. Schedule monthly security reviews[/green]"
            )

        console.print(Panel(
            action_msg,
            title=f"[bold {action_color}]⚡ Action Plan[/bold {action_color}]",
            border_style=action_color
        ))

        return data