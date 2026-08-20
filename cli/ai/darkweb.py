import requests
import hashlib
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from cli.config import config

console = Console()

class DarkWebLinker:
    def __init__(self):
        self.hibp_api = "https://haveibeenpwned.com/api/v3"
        self.leaked_findings = []

    def check_email_breach(self, email):
        console.print(f"\n[yellow]🌍 Checking dark web for: {email}[/yellow]")
        try:
            headers = {
                "hibp-api-key": config.HIBP_API_KEY if hasattr(config, 'HIBP_API_KEY') else "",
                "User-Agent": "SkullMap-Security-Tool"
            }
            url = f"{self.hibp_api}/breachedaccount/{email}"
            response = requests.get(url, headers=headers, timeout=10)

            if response.status_code == 200:
                breaches = response.json()
                for breach in breaches:
                    finding = {
                        "type": "DARK_WEB_BREACH",
                        "severity": "CRITICAL",
                        "resource": email,
                        "breach_name": breach.get("Name", "Unknown"),
                        "breach_date": breach.get("BreachDate", "Unknown"),
                        "data_classes": breach.get("DataClasses", []),
                        "chain_potential": True
                    }
                    self.leaked_findings.append(finding)
                    console.print(f"  [red]🔴 BREACH FOUND: {breach.get('Name')} ({breach.get('BreachDate')})[/red]")
                return breaches

            elif response.status_code == 404:
                console.print(f"  [green]✓ No breaches found for {email}[/green]")
                return []

        except Exception as e:
            console.print(f"  [red]✗ Dark web check error: {e}[/red]")
            return []

    def check_password_pwned(self, password):
        console.print(f"\n[yellow]🌍 Checking if password is pwned...[/yellow]")
        try:
            sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
            prefix = sha1[:5]
            suffix = sha1[5:]

            url = f"https://api.pwnedpasswords.com/range/{prefix}"
            response = requests.get(url, timeout=10)

            if response.status_code == 200:
                hashes = response.text.splitlines()
                for h in hashes:
                    h_suffix, count = h.split(":")
                    if h_suffix == suffix:
                        console.print(f"  [red]🔴 Password PWNED! Found {count} times in breaches![/red]")
                        return int(count)

                console.print(f"  [green]✓ Password not found in known breaches[/green]")
                return 0

        except Exception as e:
            console.print(f"  [red]✗ Password check error: {e}[/red]")
            return 0

    def merge_with_chains(self, chains, findings):
        console.print("\n[yellow]🔗 Merging dark web findings with attack chains...[/yellow]")

        merged_chains = []

        for chain in chains:
            enhanced = chain.copy()

            if self.leaked_findings:
                leaked = self.leaked_findings[0]

                dark_web_step = {
                    "step": 0,
                    "action": f"Attacker finds leaked credentials on dark web ({leaked['breach_name']})",
                    "resource": leaked["resource"],
                    "type": "DARK_WEB_RECON"
                }

                enhanced["steps"] = [dark_web_step] + enhanced["steps"]
                enhanced["risk_score"] = min(100, enhanced["risk_score"] + 10)
                enhanced["title"] = f"[DARK WEB] {enhanced['title']}"
                enhanced["has_dark_web"] = True

                console.print(
                    f"  [red]🔗 Chain enhanced with dark web data: "
                    f"{chain['title']}[/red]"
                )

            merged_chains.append(enhanced)

        return merged_chains

    def display_dark_web_report(self):
        if not self.leaked_findings:
            console.print(Panel(
                "[green]✓ No dark web leaks found for this target[/green]",
                title="🌍 Dark Web Report",
                border_style="green"
            ))
            return

        table = Table(
            title="🌍 Dark Web Leaked Credentials",
            border_style="red"
        )
        table.add_column("Email/Resource", style="white")
        table.add_column("Breach Name", style="red")
        table.add_column("Date", style="yellow")
        table.add_column("Data Leaked", style="orange3")
        table.add_column("Chain Risk", style="bold")

        for f in self.leaked_findings:
            table.add_row(
                f["resource"],
                f["breach_name"],
                f["breach_date"],
                ", ".join(f["data_classes"][:3]),
                "[red]HIGH 🔗[/red]"
            )

        console.print(table)

    def run_full_darkweb_scan(self, emails=None, passwords=None):
        console.print(Panel.fit(
            "[bold red]🌍 SkullMap Dark Web Scanner[/bold red]\n"
            "[white]Checking HaveIBeenPwned + PwnedPasswords[/white]",
            border_style="red"
        ))

        if emails:
            for email in emails:
                self.check_email_breach(email)

        if passwords:
            for password in passwords:
                self.check_password_pwned(password)

        self.display_dark_web_report()
        return self.leaked_findings