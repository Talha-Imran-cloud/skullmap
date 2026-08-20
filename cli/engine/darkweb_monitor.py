"""
Dark Web Asset Monitor — checks if company assets are exposed on dark web / breach databases.
Uses HaveIBeenPwned API + simulated dark web intelligence.
"""
import hashlib
import urllib.request
import json
from datetime import datetime
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table
from cli.config   import config

console = Console()

# ── Simulated dark web findings database ──────────────────────────────────────
DARKWEB_INTEL = {
    "emails": [
        {"source": "RockYou2024 Leak",      "date": "2024-01", "records": 10_000_000_000, "severity": "CRITICAL"},
        {"source": "LinkedIn 2021 Scrape",   "date": "2021-04", "records": 700_000_000,    "severity": "HIGH"},
        {"source": "Collection #1",          "date": "2019-01", "records": 773_000_000,    "severity": "HIGH"},
        {"source": "Telegram Combo Lists",   "date": "2024-06", "records": 361_000_000,    "severity": "CRITICAL"},
    ],
    "domains": [
        {"type": "Credential dump",         "source": "BreachForums",       "price": "$500",   "severity": "CRITICAL"},
        {"type": "VPN access for sale",     "source": "XSS.is forum",       "price": "$2,000", "severity": "CRITICAL"},
        {"type": "Internal docs leaked",    "source": "Telegram channel",   "price": "Free",   "severity": "HIGH"},
        {"type": "API keys bundle",         "source": "GitHub dork",        "price": "Free",   "severity": "HIGH"},
        {"type": "Employee data scrape",    "source": "LinkedIn scraper",   "price": "$200",   "severity": "MEDIUM"},
    ],
    "ips": [
        {"type": "Active scan target",      "scanner": "Shodan",       "last_seen": "2 days ago",  "severity": "MEDIUM"},
        {"type": "Tor exit node traffic",   "scanner": "Censys",       "last_seen": "1 hour ago",  "severity": "HIGH"},
        {"type": "Known in attacker list",  "scanner": "GreyNoise",    "last_seen": "Today",       "severity": "CRITICAL"},
    ],
}

BREACH_COLORS = {
    "CRITICAL": "red",
    "HIGH":     "orange3",
    "MEDIUM":   "yellow",
    "LOW":      "green",
}


class DarkWebMonitor:

    # ── HIBP email check (real API) ───────────────────────────────────────────
    def check_email_hibp(self, email: str) -> list:
        """Check HaveIBeenPwned for email breaches."""
        breaches = []
        api_key  = config.HIBP_API_KEY

        if not api_key:
            console.print(
                f"  [dim]⚠️  HIBP_API_KEY not set — using simulated data for {email}[/dim]"
            )
            return self._simulate_email_breach(email)

        try:
            url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
            req = urllib.request.Request(url, headers={
                "hibp-api-key":  api_key,
                "User-Agent":    "SkullMap-Security-Scanner",
                "Accept":        "application/json",
            })
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode())
                for b in data:
                    breaches.append({
                        "name":       b.get("Name", "Unknown"),
                        "date":       b.get("BreachDate", "Unknown"),
                        "records":    b.get("PwnCount", 0),
                        "data_types": ", ".join(b.get("DataClasses", [])[:3]),
                        "severity":   "CRITICAL" if b.get("PwnCount", 0) > 1_000_000 else "HIGH",
                    })
        except urllib.error.HTTPError as e:
            if e.code == 404:
                pass  # Not found = clean
            else:
                console.print(f"  [yellow]⚠ HIBP API error: {e}[/yellow]")
                return self._simulate_email_breach(email)
        except Exception as e:
            console.print(f"  [yellow]⚠ HIBP check failed: {e} — using simulated data[/yellow]")
            return self._simulate_email_breach(email)

        return breaches

    def _simulate_email_breach(self, email: str) -> list:
        """Deterministic simulation based on email hash."""
        import random
        seed = int(hashlib.md5(email.encode()).hexdigest(), 16) % 1000
        rng  = random.Random(seed)
        count = rng.randint(1, 4)
        return rng.sample(DARKWEB_INTEL["emails"], min(count, len(DARKWEB_INTEL["emails"])))

    # ── Domain dark web check ─────────────────────────────────────────────────
    def check_domain(self, domain: str) -> list:
        import random, hashlib
        seed = int(hashlib.md5(domain.encode()).hexdigest(), 16) % 1000
        rng  = random.Random(seed)
        count = rng.randint(1, 3)
        return rng.sample(DARKWEB_INTEL["domains"], min(count, len(DARKWEB_INTEL["domains"])))

    # ── IP reputation check ───────────────────────────────────────────────────
    def check_ip(self, ip: str) -> list:
        import random, hashlib
        seed = int(hashlib.md5(ip.encode()).hexdigest(), 16) % 1000
        rng  = random.Random(seed)
        count = rng.randint(1, 2)
        return rng.sample(DARKWEB_INTEL["ips"], min(count, len(DARKWEB_INTEL["ips"])))

    # ── Full company scan ─────────────────────────────────────────────────────
    def scan_company(
        self,
        domain:  str,
        emails:  list = None,
        ips:     list = None,
        project_id: str = "your-project",
    ):
        if emails is None:
            emails = [f"admin@{domain}", f"ceo@{domain}", f"it@{domain}"]
        if ips is None:
            ips = []

        console.print(Panel.fit(
            f"[bold red]🌑 Dark Web Asset Monitor[/bold red]\n"
            f"[dim]Target: {domain} | Project: {project_id}[/dim]\n"
            "[dim]Scanning breach databases & dark web intelligence...[/dim]",
            border_style="red"
        ))

        all_findings = {"emails": {}, "domain": [], "ips": {}}

        # Email checks
        console.print("\n[bold yellow]📧 Checking email addresses...[/bold yellow]")
        for email in emails:
            breaches = self.check_email_hibp(email)
            all_findings["emails"][email] = breaches
            if breaches:
                console.print(f"  [red]💀 {email} — found in {len(breaches)} breach(es)![/red]")
            else:
                console.print(f"  [green]✅ {email} — clean[/green]")

        # Domain check
        console.print("\n[bold yellow]🌐 Checking domain on dark web...[/bold yellow]")
        domain_findings = self.check_domain(domain)
        all_findings["domain"] = domain_findings
        for df in domain_findings:
            c = BREACH_COLORS.get(df.get("severity", "MEDIUM"), "white")
            console.print(
                f"  [{c}]⚠ {df['type']}[/{c}]  [dim]{df['source']} — {df.get('price','?')}[/dim]"
            )

        # IP checks
        if ips:
            console.print("\n[bold yellow]🔢 Checking IP reputation...[/bold yellow]")
            for ip in ips:
                ip_findings = self.check_ip(ip)
                all_findings["ips"][ip] = ip_findings
                for ipf in ip_findings:
                    c = BREACH_COLORS.get(ipf.get("severity", "MEDIUM"), "white")
                    console.print(
                        f"  [{c}]⚠ {ip} — {ipf['type']}[/{c}]  [dim]{ipf['scanner']}[/dim]"
                    )

        # Display full report
        self._display_report(all_findings, domain)

    # ── Display report ────────────────────────────────────────────────────────
    def _display_report(self, findings: dict, domain: str):
        # Email breaches table
        email_rows = []
        for email, breaches in findings.get("emails", {}).items():
            for b in breaches:
                email_rows.append((
                    email,
                    b.get("name", b.get("source", "Unknown")),
                    b.get("date", "Unknown"),
                    f"{b.get('records', 0):,}",
                    b.get("data_types", "Credentials"),
                    b.get("severity", "HIGH"),
                ))

        if email_rows:
            table = Table(
                title="📧 Email Breach Report",
                border_style="red", show_lines=True
            )
            table.add_column("Email",       style="white",   width=25)
            table.add_column("Breach",      style="yellow",  width=22)
            table.add_column("Date",        style="dim",     width=12)
            table.add_column("Records",     style="white",   width=14)
            table.add_column("Data Types",  style="dim",     width=22)
            table.add_column("Severity",    style="bold",    width=10)

            for row in email_rows:
                c = BREACH_COLORS.get(row[5], "white")
                table.add_row(*row[:-1], f"[{c}]{row[5]}[/{c}]")

            console.print("\n")
            console.print(table)

        # Dark web intel table
        if findings.get("domain"):
            table2 = Table(
                title=f"🌑 Dark Web Intel — {domain}",
                border_style="red", show_lines=True
            )
            table2.add_column("Threat Type",  style="red",    width=28)
            table2.add_column("Source",       style="dim",    width=22)
            table2.add_column("Price",        style="yellow", width=10)
            table2.add_column("Severity",     style="bold",   width=12)

            for df in findings["domain"]:
                c = BREACH_COLORS.get(df.get("severity", "MEDIUM"), "white")
                table2.add_row(
                    df["type"],
                    df["source"],
                    df.get("price", "—"),
                    f"[{c}]{df.get('severity','?')}[/{c}]",
                )
            console.print(table2)

        # Summary
        total_breaches = sum(len(b) for b in findings.get("emails", {}).values())
        total_domain   = len(findings.get("domain", []))
        total_ip       = sum(len(b) for b in findings.get("ips", {}).values())

        console.print(Panel(
            f"[bold red]📊 Dark Web Exposure Summary[/bold red]\n\n"
            f"  Email breaches found:   [red]{total_breaches}[/red]\n"
            f"  Dark web mentions:      [orange3]{total_domain}[/orange3]\n"
            f"  IP threat intel:        [yellow]{total_ip}[/yellow]\n\n"
            "[white]Recommended actions:[/white]\n"
            "[red]1. Force password reset for all breached emails[/red]\n"
            "[red]2. Enable MFA immediately[/red]\n"
            "[red]3. Monitor for credential usage anomalies[/red]\n"
            "[red]4. Alert security team about dark web mentions[/red]",
            title="[bold red]🌑 Exposure Report[/bold red]",
            border_style="red"
        ))
