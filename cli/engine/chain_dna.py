import hashlib
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

# Real world breach signatures
KNOWN_BREACHES = [
    {
        "name": "Capital One 2019",
        "description": "S3 bucket misconfiguration + SSRF + IAM privilege escalation",
        "signature": ["PUBLIC_BUCKET", "OVERPRIVILEGED_IAM"],
        "damage": "$80 million fine",
        "records": "100 million"
    },
    {
        "name": "SolarWinds 2020",
        "description": "Supply chain + Cloud IAM abuse + Lateral movement",
        "signature": ["OVERPRIVILEGED_IAM", "UNAUTHENTICATED_FUNCTION"],
        "damage": "$40 million",
        "records": "18,000 organizations"
    },
    {
        "name": "Twitch 2021",
        "description": "Public storage + Exposed credentials + Data exfiltration",
        "signature": ["PUBLIC_BUCKET", "BUCKET_NO_VERSIONING"],
        "damage": "Reputation + Source code leak",
        "records": "125GB data"
    },
    {
        "name": "Uber 2022",
        "description": "Exposed credentials + Privileged access + Multi-cloud pivot",
        "signature": ["OVERPRIVILEGED_IAM", "K8S_PRIVILEGED_POD"],
        "damage": "$148 million",
        "records": "57 million"
    },
    {
        "name": "Toyota 2023",
        "description": "Public cloud bucket with customer data exposed for 10 years",
        "signature": ["PUBLIC_BUCKET", "BUCKET_NO_VERSIONING"],
        "damage": "Massive reputation loss",
        "records": "2.15 million"
    },
    {
        "name": "Microsoft Azure 2023",
        "description": "Overprivileged SAS token + Azure Storage exposure",
        "signature": ["AZURE_PUBLIC_STORAGE", "AZURE_OVERPRIVILEGED_RBAC"],
        "damage": "$38 trillion data exposed",
        "records": "38TB sensitive data"
    },
    {
        "name": "Okta 2023",
        "description": "Support system breach + credential theft + lateral movement across clouds",
        "signature": ["AZURE_UNAUTHENTICATED_FUNCTION", "AZURE_OVERPRIVILEGED_RBAC"],
        "damage": "$2 billion market cap loss",
        "records": "All customer support data"
    },
    {
        "name": "Midnight Blizzard (Microsoft) 2024",
        "description": "Azure AD compromise + Key Vault access + Cross-cloud pivot",
        "signature": ["AZURE_PUBLIC_KEYVAULT", "AZURE_OVERPRIVILEGED_RBAC"],
        "damage": "Nation-state level breach",
        "records": "Microsoft executive emails"
    },
    {
        "name": "MOVEit 2023",
        "description": "NSG misconfiguration + exposed service + mass data exfiltration",
        "signature": ["AZURE_OPEN_NSG", "AZURE_PUBLIC_STORAGE"],
        "damage": "$100 million+",
        "records": "60 million+ across 2,000 orgs"
    },
]


class ChainDNA:
    def __init__(self, chains):
        self.chains = chains

    # ─────────────────────────────────────────────
    #  STEP TYPE → FINDING TYPE MAP (GCP + Azure + Cross-Cloud)
    # ─────────────────────────────────────────────
    TYPE_MAP = {
        # GCP
        "INITIAL_ACCESS":       "PUBLIC_BUCKET",
        "CREDENTIAL_ACCESS":    "OVERPRIVILEGED_IAM",
        "LATERAL_MOVEMENT":     "UNAUTHENTICATED_FUNCTION",
        "PRIVILEGE_ESCALATION": "OVERPRIVILEGED_IAM",
        "EXECUTION":            "UNAUTHENTICATED_FUNCTION",
        "EXFILTRATION":         "PUBLIC_BUCKET",
        "RECONNAISSANCE":       "PUBLIC_BUCKET",
        "IMPACT":               "PUBLIC_BUCKET",
        "DARK_WEB_RECON":       "PUBLIC_BUCKET",
    }

    AZURE_TYPE_MAP = {
        # Azure — map same step types to Azure finding types
        "INITIAL_ACCESS":       "AZURE_PUBLIC_STORAGE",
        "CREDENTIAL_ACCESS":    "AZURE_OVERPRIVILEGED_RBAC",
        "LATERAL_MOVEMENT":     "AZURE_UNAUTHENTICATED_FUNCTION",
        "PRIVILEGE_ESCALATION": "AZURE_OVERPRIVILEGED_RBAC",
        "EXECUTION":            "AZURE_UNAUTHENTICATED_FUNCTION",
        "EXFILTRATION":         "AZURE_PUBLIC_STORAGE",
        "RECONNAISSANCE":       "AZURE_PUBLIC_STORAGE",
        "IMPACT":               "AZURE_PUBLIC_KEYVAULT",
    }

    def _get_finding_types(self, chain):
        """Return finding types based on cloud origin of chain."""
        cloud = chain.get("cloud", "gcp")
        step_types = [step.get("type", "") for step in chain["steps"]]

        if cloud == "azure":
            mapping = self.AZURE_TYPE_MAP
        elif cloud == "cross-cloud":
            # Mix both maps for cross-cloud chains
            mapping = {**self.TYPE_MAP, **self.AZURE_TYPE_MAP}
        else:
            mapping = self.TYPE_MAP

        return list(set([mapping.get(st, "PUBLIC_BUCKET") for st in step_types]))

    # ─────────────────────────────────────────────
    #  FINGERPRINT
    # ─────────────────────────────────────────────
    def generate_fingerprint(self, chain):
        chain_string = ""
        for step in chain["steps"]:
            chain_string += f"{step['type']}-{step['action'][:10]}"
        chain_string += str(chain["risk_score"])
        chain_string += chain.get("cloud", "gcp")

        sha = hashlib.sha256(chain_string.encode()).hexdigest()[:12].upper()
        return f"SHA-SKULL-{sha}"

    # ─────────────────────────────────────────────
    #  BREACH MATCH
    # ─────────────────────────────────────────────
    def match_breach(self, chain):
        matches      = []
        finding_types = self._get_finding_types(chain)

        for breach in KNOWN_BREACHES:
            sig     = breach["signature"]
            matched = sum(1 for s in sig if s in finding_types)
            total   = len(sig)

            if matched > 0:
                similarity = int((matched / total) * 100)
                if similarity >= 40:
                    matches.append({
                        "breach":     breach,
                        "similarity": similarity
                    })

        matches.sort(key=lambda x: x["similarity"], reverse=True)
        return matches[:3]

    # ─────────────────────────────────────────────
    #  DISPLAY
    # ─────────────────────────────────────────────
    def display_dna_report(self):
        console.print("\n[bold cyan]🧬 Chain DNA Fingerprint Analysis[/bold cyan]\n")

        cloud_colors = {
            "gcp":         "red",
            "azure":       "blue",
            "cross-cloud": "magenta",
        }
        cloud_labels = {
            "gcp":         "☁ GCP",
            "azure":       "🔵 AZURE",
            "cross-cloud": "🌐 CROSS-CLOUD",
        }

        for chain in self.chains:
            fingerprint = self.generate_fingerprint(chain)
            matches     = self.match_breach(chain)
            cloud       = chain.get("cloud", "gcp")
            color       = cloud_colors.get(cloud, "red")
            label       = cloud_labels.get(cloud, "")

            # Build match text
            match_text = ""
            if matches:
                for m in matches:
                    breach    = m["breach"]
                    sim       = m["similarity"]
                    sim_color = "red" if sim >= 80 else "yellow" if sim >= 60 else "green"
                    emoji     = "🔴" if sim >= 80 else "🟠" if sim >= 60 else "🟡"
                    match_text += (
                        f"  [{sim_color}]{emoji} {sim}% match — {breach['name']}[/{sim_color}]\n"
                        f"  [dim]  → {breach['description']}[/dim]\n"
                        f"  [dim]  → Damage: {breach['damage']} | "
                        f"Records: {breach['records']}[/dim]\n\n"
                    )
            else:
                match_text = "  [green]No known breach matches — unique pattern[/green]\n"

            console.print(Panel(
                f"[bold white]Chain:[/bold white]  {chain['title']}\n"
                f"[bold {color}]Cloud:[/bold {color}]  {label}\n"
                f"[bold cyan]DNA Fingerprint:[/bold cyan]  {fingerprint}\n"
                f"[bold white]Generated:[/bold white]  "
                f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
                f"[bold yellow]🔍 Real-World Breach Matches:[/bold yellow]\n"
                f"{match_text}",
                title=f"[bold {color}]🧬 {chain['id']} DNA[/bold {color}]",
                border_style=color
            ))

        # Summary table
        table = Table(title="🧬 DNA Summary", border_style="cyan")
        table.add_column("Chain",          style="white")
        table.add_column("Cloud",          style="bold")
        table.add_column("Fingerprint",    style="cyan")
        table.add_column("Top Match",      style="yellow")
        table.add_column("Similarity",     style="bold")

        for chain in self.chains:
            fp      = self.generate_fingerprint(chain)
            matches = self.match_breach(chain)
            cloud   = chain.get("cloud", "gcp")
            label   = cloud_labels.get(cloud, cloud.upper())

            if matches:
                top         = matches[0]
                sim         = top["similarity"]
                sim_color   = "red" if sim >= 80 else "yellow" if sim >= 60 else "green"
                breach_name = top["breach"]["name"]
                sim_text    = f"[{sim_color}]{sim}%[/{sim_color}]"
            else:
                breach_name = "No match"
                sim_text    = "[green]0%[/green]"

            table.add_row(
                chain["title"][:35],
                label,
                fp,
                breach_name,
                sim_text
            )

        console.print(table)
