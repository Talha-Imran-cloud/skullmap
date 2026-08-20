"""
Security Posture Timeline — tracks security score over time and shows progress graph.
"""
import json
import os
from datetime import datetime
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table

console = Console()

TIMELINE_FILE = "reports/.skull_timeline.json"

SCORE_LABELS = [
    (85, "🟢 EXCELLENT"),
    (70, "🟡 GOOD"),
    (50, "🟠 FAIR"),
    (30, "🔴 POOR"),
    (0,  "💀 CRITICAL"),
]

SCORE_COLORS = [
    (85, "green"),
    (70, "yellow"),
    (50, "orange3"),
    (30, "red"),
    (0,  "red"),
]


def _label(score):
    for t, l in SCORE_LABELS:
        if score >= t:
            return l
    return "💀 CRITICAL"

def _color(score):
    for t, c in SCORE_COLORS:
        if score >= t:
            return c
    return "red"


class SecurityTimeline:
    def __init__(self, timeline_file: str = TIMELINE_FILE):
        self.timeline_file = timeline_file
        self.data          = self._load()

    def _load(self):
        if os.path.exists(self.timeline_file):
            try:
                with open(self.timeline_file) as f:
                    return json.load(f)
            except Exception:
                pass
        return {"entries": [], "project_id": ""}

    def _save(self):
        os.makedirs(os.path.dirname(self.timeline_file), exist_ok=True)
        with open(self.timeline_file, "w") as f:
            json.dump(self.data, f, indent=2)

    # ── Record a scan result ─────────────────────────────────────────────────
    def record(
        self,
        project_id: str,
        score:      int,
        findings:   list = None,
        notes:      str  = "",
    ):
        if findings is None:
            findings = []

        entry = {
            "date":      datetime.now().strftime("%Y-%m-%d"),
            "time":      datetime.now().strftime("%H:%M"),
            "score":     score,
            "criticals": sum(1 for f in findings if f.get("severity") == "CRITICAL"),
            "highs":     sum(1 for f in findings if f.get("severity") == "HIGH"),
            "mediums":   sum(1 for f in findings if f.get("severity") == "MEDIUM"),
            "total":     len(findings),
            "notes":     notes,
        }
        self.data["project_id"] = project_id
        self.data["entries"].append(entry)
        self._save()
        console.print(f"  [green]✅ Timeline entry recorded:[/green] {entry['date']} — Score: {score}/100")
        return entry

    # ── ASCII graph ──────────────────────────────────────────────────────────
    def _ascii_graph(self, entries: list) -> str:
        if not entries:
            return "[dim]No data yet[/dim]"

        max_h   = 10
        scores  = [e["score"] for e in entries[-20:]]  # last 20
        lines   = []

        for row in range(max_h, -1, -1):
            threshold = row * 10
            line      = ""
            for s in scores:
                if s >= threshold:
                    c = _color(s)
                    line += f"[{c}]█[/{c}]"
                else:
                    line += "[dim]░[/dim]"
            label = f" {threshold:3d}" if threshold % 20 == 0 else "    "
            lines.append(f"{label} {line}")

        lines.append("     " + "─" * len(scores))
        dates = [e["date"][5:] for e in entries[-20:]]
        if dates:
            lines.append("     " + dates[0] + " " * max(0, len(scores) - 2) +
                         (dates[-1] if len(dates) > 1 else ""))
        return "\n".join(lines)

    # ── Display full timeline ────────────────────────────────────────────────
    def display(self, project_id: str = None):
        entries = self.data.get("entries", [])

        # Inject demo data if empty
        if not entries:
            import random
            demo = [
                ("2026-01", 38), ("2026-02", 42), ("2026-03", 45),
                ("2026-04", 51), ("2026-05", 55), ("2026-06", 60),
                ("2026-07", 68), ("2026-08", 74),
            ]
            entries = [
                {
                    "date":      d, "time": "12:00",
                    "score":     s,
                    "criticals": max(0, 10 - i * 1),
                    "highs":     max(0, 8 - i),
                    "mediums":   max(0, 5 - i // 2),
                    "total":     max(0, 23 - i * 2),
                    "notes":     "demo",
                }
                for i, (d, s) in enumerate(demo)
            ]

        pid = project_id or self.data.get("project_id", "your-project")

        console.print(Panel.fit(
            f"[bold red]📈 Security Posture Timeline[/bold red]\n"
            f"[dim]Project: {pid}[/dim]\n"
            f"[dim]Tracking {len(entries)} scan(s)[/dim]",
            border_style="red"
        ))

        # Graph
        console.print(Panel(
            self._ascii_graph(entries),
            title="[bold cyan]📊 Security Score Over Time (0–100)[/bold cyan]",
            border_style="cyan"
        ))

        # Latest vs first
        if len(entries) >= 2:
            first = entries[0]
            last  = entries[-1]
            delta = last["score"] - first["score"]
            arrow = "📈" if delta > 0 else "📉"
            col   = "green" if delta > 0 else "red"
            console.print(
                f"\n  {arrow} Score change: [{col}]{delta:+d} points[/{col}]  "
                f"([dim]{first['score']} → {last['score']}[/dim])\n"
            )

        # History table
        table = Table(
            title="📋 Scan History",
            border_style="red",
            show_lines=False,
        )
        table.add_column("Date",     style="dim",    width=12)
        table.add_column("Score",    style="bold",   width=14)
        table.add_column("Critical", style="red",    width=10)
        table.add_column("High",     style="orange3",width=8)
        table.add_column("Medium",   style="yellow", width=10)
        table.add_column("Total",    style="white",  width=8)
        table.add_column("Trend",    style="white",  width=10)

        prev = None
        for e in entries[-15:]:
            s   = e["score"]
            c   = _color(s)
            lbl = _label(s)

            if prev is not None:
                diff  = s - prev
                trend = f"[green]+{diff}[/green]" if diff > 0 else (
                        f"[red]{diff}[/red]"      if diff < 0 else
                        "[dim]==[/dim]")
            else:
                trend = "[dim]—[/dim]"

            table.add_row(
                e["date"],
                f"[{c}]{s}/100  {lbl.split()[0]}[/{c}]",
                str(e.get("criticals", 0)),
                str(e.get("highs",     0)),
                str(e.get("mediums",   0)),
                str(e.get("total",     0)),
                trend,
            )
            prev = s

        console.print(table)

        # Milestone badges
        scores_list = [e["score"] for e in entries]
        console.print("\n[bold yellow]🏅 Milestones[/bold yellow]\n")
        milestones = [
            (50, "Reached 50+",  "Passed the halfway mark"),
            (70, "Reached 70+",  "Good security posture"),
            (85, "Reached 85+",  "Excellent — top 15%"),
            (95, "Reached 95+",  "Near-perfect score 💀"),
        ]
        for threshold, name, desc in milestones:
            achieved = any(s >= threshold for s in scores_list)
            icon     = "[green]✅[/green]" if achieved else "[dim]🔒[/dim]"
            console.print(f"  {icon} [bold]{name}[/bold]  [dim]{desc}[/dim]")
