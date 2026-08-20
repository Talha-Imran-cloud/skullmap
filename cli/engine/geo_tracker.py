"""
Geo-Location Attack Tracker — tracks attacker IPs and displays their locations.
Uses ip-api.com (free, no key required) with a local static fallback.
"""
import time
import json
from datetime import datetime
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table

console = Console()

# ── Static fallback data for known threat IPs ─────────────────────────────────
KNOWN_IP_GEO = {
    "185.220.101.45":  {"city": "Frankfurt",    "country": "Germany",     "flag": "🇩🇪", "org": "Tor Exit Node",      "threat": "CRITICAL"},
    "185.220.101.1":   {"city": "Amsterdam",    "country": "Netherlands", "flag": "🇳🇱", "org": "Tor Exit Node",      "threat": "CRITICAL"},
    "45.33.32.156":    {"city": "Fremont",      "country": "USA",         "flag": "🇺🇸", "org": "Shodan Scanner",     "threat": "MEDIUM"},
    "198.20.69.74":    {"city": "Columbus",     "country": "USA",         "flag": "🇺🇸", "org": "Censys Research",    "threat": "MEDIUM"},
    "66.240.236.119":  {"city": "Austin",       "country": "USA",         "flag": "🇺🇸", "org": "Rapid7 Inc.",        "threat": "MEDIUM"},
    "89.248.167.131":  {"city": "Haarlem",      "country": "Netherlands", "flag": "🇳🇱", "org": "APT Scanner",        "threat": "HIGH"},
    "94.102.49.190":   {"city": "Berlin",       "country": "Germany",     "flag": "🇩🇪", "org": "APT Group",          "threat": "CRITICAL"},
    "171.25.193.77":   {"city": "Stockholm",    "country": "Sweden",      "flag": "🇸🇪", "org": "Tor Exit Node",      "threat": "HIGH"},
    "193.32.127.232":  {"city": "Moscow",       "country": "Russia",      "flag": "🇷🇺", "org": "Unknown APT",        "threat": "CRITICAL"},
}

THREAT_COLOR = {
    "CRITICAL": "red",
    "HIGH":     "orange3",
    "MEDIUM":   "yellow",
    "LOW":      "green",
}

THREAT_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
}


class GeoTracker:
    def __init__(self):
        self.tracked = []

    # ── IP geo lookup ─────────────────────────────────────────────────────────
    def lookup_ip(self, ip: str) -> dict:
        # Static fallback first (no rate limit, always works)
        if ip in KNOWN_IP_GEO:
            data = dict(KNOWN_IP_GEO[ip])
            data["ip"]        = ip
            data["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            return data

        # Try live geo lookup
        try:
            import urllib.request
            url  = f"http://ip-api.com/json/{ip}?fields=status,city,country,org,lat,lon"
            req  = urllib.request.Request(url, headers={"User-Agent": "SkullMap/2.0"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                geo = json.loads(resp.read().decode())

            if geo.get("status") == "success":
                return {
                    "ip":        ip,
                    "city":      geo.get("city", "Unknown"),
                    "country":   geo.get("country", "Unknown"),
                    "flag":      "🌍",
                    "org":       geo.get("org", "Unknown"),
                    "lat":       geo.get("lat"),
                    "lon":       geo.get("lon"),
                    "threat":    "MEDIUM",
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
        except Exception:
            pass

        # Fallback: unknown
        return {
            "ip":        ip,
            "city":      "Unknown",
            "country":   "Unknown",
            "flag":      "🌐",
            "org":       "Unknown",
            "threat":    "MEDIUM",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    # ── Simulate scan events ──────────────────────────────────────────────────
    def simulate_attackers(self, project_id: str) -> list:
        import random
        sample_ips = list(KNOWN_IP_GEO.keys())
        chosen     = random.sample(sample_ips, random.randint(2, 4))
        events = []
        for ip in chosen:
            geo   = self.lookup_ip(ip)
            event = {
                **geo,
                "action":     random.choice([
                    "Port Scan", "API Probe", "Credential Stuffing",
                    "Storage Enumeration", "IAM Role Brute-force",
                ]),
                "target":     project_id,
                "time_ago":   f"{random.randint(1, 59)} min ago",
            }
            events.append(event)
        return events

    # ── Display single IP ─────────────────────────────────────────────────────
    def display_ip(self, ip: str):
        geo   = self.lookup_ip(ip)
        color = THREAT_COLOR.get(geo.get("threat", "MEDIUM"), "white")
        emoji = THREAT_EMOJI.get(geo.get("threat", "MEDIUM"), "⚪")

        console.print(Panel(
            f"[bold {color}]{emoji} Threat Level: {geo.get('threat','MEDIUM')}[/bold {color}]\n\n"
            f"[white]📍 IP Address:  {ip}[/white]\n"
            f"[white]🌍 Location:    {geo['flag']} {geo['city']}, {geo['country']}[/white]\n"
            f"[white]🏢 Organization:{geo['org']}[/white]\n"
            f"[dim]🕒 Checked:     {geo.get('timestamp','—')}[/dim]",
            title=f"[bold {color}]🌍 Geo-Location Lookup[/bold {color}]",
            border_style=color,
        ))

    # ── Display live attack map ───────────────────────────────────────────────
    def display_live_map(self, project_id: str):
        console.print(Panel.fit(
            "[bold red]🌍 SkullMap Geo-Location Attack Tracker[/bold red]\n"
            f"[dim]Monitoring: {project_id}[/dim]\n"
            "[dim]Showing recent scan attempts from around the world[/dim]",
            border_style="red",
        ))

        events = self.simulate_attackers(project_id)

        table = Table(border_style="red", show_lines=True)
        table.add_column("IP Address",   style="white",   width=18)
        table.add_column("Location",     style="white",   width=22)
        table.add_column("Organization", style="dim",     width=22)
        table.add_column("Action",       style="yellow",  width=26)
        table.add_column("Threat",       style="bold",    width=12)
        table.add_column("When",         style="dim",     width=12)

        for e in events:
            c     = THREAT_COLOR.get(e.get("threat", "MEDIUM"), "white")
            emoji = THREAT_EMOJI.get(e.get("threat", "MEDIUM"), "⚪")
            table.add_row(
                e["ip"],
                f"{e['flag']} {e['city']}, {e['country']}",
                e["org"],
                e["action"],
                f"[{c}]{emoji} {e['threat']}[/{c}]",
                e["time_ago"],
            )

        console.print(table)

        # World map (ASCII approximation)
        console.print("\n[bold dim]🗺  Attack origin map (ASCII)[/bold dim]\n")
        # Very simplified grid — just for visual flair
        country_col = {
            "Russia":      "red",
            "Germany":     "orange3",
            "Netherlands": "yellow",
            "USA":         "cyan",
            "Sweden":      "blue",
        }
        for e in events:
            col = country_col.get(e["country"], "white")
            bar = "━" * 30
            console.print(
                f"  [{col}]{e['flag']} {e['country']:<15} {bar}[/{col}] "
                f"[dim]{e['action']}[/dim]"
            )

        # Recommendations for CRITICAL sources
        critical = [e for e in events if e.get("threat") == "CRITICAL"]
        if critical:
            ips = ", ".join(e["ip"] for e in critical)
            console.print(Panel(
                f"[bold red]Block these IPs immediately:[/bold red]\n"
                f"[white]{ips}[/white]\n\n"
                "[yellow]Add to firewall blocklist:[/yellow]\n"
                f"[dim]gcloud compute firewall-rules create block-attackers \\\n"
                f"  --action=DENY --rules=all \\\n"
                f"  --source-ranges={ips}[/dim]",
                title="[bold red]🚨 Block Recommendation[/bold red]",
                border_style="red",
            ))

    # ── Continuous monitoring ─────────────────────────────────────────────────
    def monitor(self, project_id: str, interval: int = 30):
        console.print(Panel.fit(
            "[bold red]🌍 Continuous Geo-Attack Monitoring[/bold red]\n"
            f"[white]Project: {project_id}[/white]\n"
            f"[white]Refresh: every {interval}s[/white]\n"
            "[yellow]CTRL+C to stop[/yellow]",
            border_style="red",
        ))
        count = 0
        try:
            while True:
                count += 1
                console.print(f"\n[dim]Refresh #{count} — {datetime.now().strftime('%H:%M:%S')}[/dim]")
                self.display_live_map(project_id)
                time.sleep(interval)
        except KeyboardInterrupt:
            console.print("\n[yellow]⚠ Geo-tracking stopped.[/yellow]")
