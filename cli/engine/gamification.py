from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, BarColumn, TextColumn

console = Console()

# ── XP thresholds per level ─────────────────────────────────────────────────
LEVELS = [
    (0,    "☠️  Script Kiddie",     "white"),
    (500,  "🔍 Recon Agent",        "cyan"),
    (1500, "🛡️  Security Analyst",  "blue"),
    (3000, "⚔️  Penetration Tester","yellow"),
    (6000, "🧠 Red Team Lead",      "orange3"),
    (10000,"💀 Elite Hacker",       "red"),
]

# ── Achievement catalogue ────────────────────────────────────────────────────
ACHIEVEMENTS = [
    {
        "id":     "first_scan",
        "name":   "First Blood",
        "desc":   "Run your first scan",
        "xp":     100,
        "emoji":  "🩸",
        "secret": False,
    },
    {
        "id":     "fix_critical",
        "name":   "Patch Master",
        "desc":   "Fix your first CRITICAL finding",
        "xp":     500,
        "emoji":  "✅",
        "secret": False,
    },
    {
        "id":     "no_public_buckets",
        "name":   "Bucket Bouncer",
        "desc":   "Zero public storage buckets",
        "xp":     300,
        "emoji":  "🪣",
        "secret": False,
    },
    {
        "id":     "mfa_enabled",
        "name":   "Double Lock",
        "desc":   "Enable MFA on all accounts",
        "xp":     400,
        "emoji":  "🔐",
        "secret": False,
    },
    {
        "id":     "zero_criticals",
        "name":   "Clean Slate",
        "desc":   "Resolve all CRITICAL findings",
        "xp":     800,
        "emoji":  "🏆",
        "secret": False,
    },
    {
        "id":     "five_scans",
        "name":   "Repeat Offender",
        "desc":   "Run 5 scans",
        "xp":     200,
        "emoji":  "🔄",
        "secret": False,
    },
    {
        "id":     "threat_intel",
        "name":   "Eagle Eye",
        "desc":   "Detected a live threat via Threat Intel",
        "xp":     350,
        "emoji":  "📡",
        "secret": False,
    },
    {
        "id":     "night_scan",
        "name":   "Night Owl",
        "desc":   "Run a scan between midnight and 5 AM",
        "xp":     150,
        "emoji":  "🦉",
        "secret": True,
    },
]


class GamificationEngine:
    def __init__(self, profile_path: str = "reports/.skull_profile.json"):
        import json, os
        self.profile_path = profile_path
        self.profile = self._load(json, os)

    # ── I/O ─────────────────────────────────────────────────────────────────
    def _load(self, json, os):
        if os.path.exists(self.profile_path):
            try:
                with open(self.profile_path) as f:
                    return json.load(f)
            except Exception:
                pass
        return {
            "xp":            0,
            "level":         0,
            "achievements":  [],
            "scan_count":    0,
            "fixes":         0,
            "last_scan":     None,
        }

    def _save(self):
        import json, os
        os.makedirs(os.path.dirname(self.profile_path), exist_ok=True)
        with open(self.profile_path, "w") as f:
            json.dump(self.profile, f, indent=2)

    # ── Core helpers ─────────────────────────────────────────────────────────
    def _current_level(self):
        xp = self.profile["xp"]
        current = LEVELS[0]
        for threshold, name, color in LEVELS:
            if xp >= threshold:
                current = (threshold, name, color)
        return current

    def _next_level(self):
        xp = self.profile["xp"]
        for threshold, name, color in LEVELS:
            if xp < threshold:
                return (threshold, name, color)
        return None

    def add_xp(self, amount: int, reason: str = ""):
        old_lvl = self._current_level()
        self.profile["xp"] += amount
        new_lvl = self._current_level()
        self._save()

        console.print(f"  [green]+{amount} XP[/green] [dim]{reason}[/dim]")

        if new_lvl != old_lvl:
            console.print(Panel(
                f"[bold yellow]🎉 LEVEL UP![/bold yellow]\n\n"
                f"[{new_lvl[2]}]{new_lvl[1]}[/{new_lvl[2]}]",
                border_style="yellow"
            ))

    def unlock_achievement(self, achievement_id: str):
        if achievement_id in self.profile["achievements"]:
            return False
        for a in ACHIEVEMENTS:
            if a["id"] == achievement_id:
                self.profile["achievements"].append(achievement_id)
                self._save()
                self.add_xp(a["xp"], f"Achievement: {a['name']}")
                console.print(Panel(
                    f"{a['emoji']}  [bold cyan]{a['name']}[/bold cyan]\n"
                    f"[dim]{a['desc']}[/dim]\n"
                    f"[green]+{a['xp']} XP[/green]",
                    title="[bold yellow]🏆 Achievement Unlocked![/bold yellow]",
                    border_style="yellow"
                ))
                return True
        return False

    # ── Public API ───────────────────────────────────────────────────────────
    def record_scan(self, findings: list):
        self.profile["scan_count"] += 1
        self.profile["last_scan"] = datetime.now().isoformat()
        self._save()

        self.add_xp(50, "Scan completed")

        if self.profile["scan_count"] == 1:
            self.unlock_achievement("first_scan")
        if self.profile["scan_count"] >= 5:
            self.unlock_achievement("five_scans")

        hour = datetime.now().hour
        if 0 <= hour < 5:
            self.unlock_achievement("night_scan")

        criticals = [f for f in findings if f.get("severity", "").upper() == "CRITICAL"]
        if not criticals:
            self.unlock_achievement("zero_criticals")

    def record_fix(self, finding_severity: str):
        self.profile["fixes"] += 1
        self._save()
        self.add_xp(200, "Finding fixed")
        if self.profile["fixes"] == 1 and finding_severity.upper() == "CRITICAL":
            self.unlock_achievement("fix_critical")

    def display_profile(self):
        lvl       = self._current_level()
        next_lvl  = self._next_level()
        xp        = self.profile["xp"]
        unlocked  = self.profile["achievements"]

        # Header
        console.print(Panel.fit(
            f"[bold red]💀 SkullMap Security Profile[/bold red]\n"
            f"[{lvl[2]}]{lvl[1]}[/{lvl[2]}]  •  "
            f"[bold white]{xp:,} XP[/bold white]",
            border_style="red"
        ))

        # XP bar toward next level
        if next_lvl:
            needed = next_lvl[0]
            pct    = min(xp / needed, 1.0)
            bar_w  = 30
            filled = int(bar_w * pct)
            bar    = "█" * filled + "░" * (bar_w - filled)
            console.print(
                f"\n  [{lvl[2]}]{bar}[/{lvl[2]}]  "
                f"[dim]{xp:,}/{needed:,} XP to [{next_lvl[2]}]{next_lvl[1]}[/{next_lvl[2]}][/dim]"
            )

        # Stats
        table = Table(show_header=False, box=None, padding=(0, 2))
        table.add_column("Key",   style="dim",        width=18)
        table.add_column("Value", style="bold white")
        table.add_row("Total XP",      f"{xp:,}")
        table.add_row("Level",         lvl[1])
        table.add_row("Scans Run",     str(self.profile["scan_count"]))
        table.add_row("Fixes Applied", str(self.profile["fixes"]))
        table.add_row("Last Scan",     self.profile.get("last_scan", "Never") or "Never")
        console.print(table)

        # Achievements
        console.print("\n[bold yellow]🏆 Achievements[/bold yellow]\n")
        for a in ACHIEVEMENTS:
            if a.get("secret") and a["id"] not in unlocked:
                status = "🔒 [dim]??? (Secret)[/dim]"
            elif a["id"] in unlocked:
                status = f"[green]✅ {a['emoji']} {a['name']}[/green]  [dim]+{a['xp']} XP[/dim]"
            else:
                status = f"[dim]❌ {a['emoji']} {a['name']}  ({a['desc']})[/dim]"
            console.print(f"  {status}")
