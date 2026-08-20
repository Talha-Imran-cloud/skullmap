from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

# 💰 Attack type financial estimates — GCP + Azure + K8s
ATTACK_VALUES = {
    # ── GCP ──────────────────────────────────────
    "PUBLIC_BUCKET": {
        "dark_web_data":       47000,
        "ransomware":          280000,
        "crypto_mining":       3200,
        "corporate_espionage": 120000,
    },
    "OVERPRIVILEGED_IAM": {
        "dark_web_data":       85000,
        "ransomware":          500000,
        "crypto_mining":       8500,
        "corporate_espionage": 250000,
    },
    "UNAUTHENTICATED_FUNCTION": {
        "dark_web_data":       25000,
        "ransomware":          150000,
        "crypto_mining":       2000,
        "corporate_espionage": 75000,
    },
    # ── Azure ─────────────────────────────────────
    "AZURE_PUBLIC_STORAGE": {
        "dark_web_data":       55000,
        "ransomware":          320000,
        "crypto_mining":       4000,
        "corporate_espionage": 140000,
    },
    "AZURE_OVERPRIVILEGED_RBAC": {
        "dark_web_data":       95000,
        "ransomware":          580000,
        "crypto_mining":       9500,
        "corporate_espionage": 280000,
    },
    "AZURE_UNAUTHENTICATED_FUNCTION": {
        "dark_web_data":       28000,
        "ransomware":          170000,
        "crypto_mining":       2500,
        "corporate_espionage": 85000,
    },
    "AZURE_OPEN_NSG": {
        "dark_web_data":       40000,
        "ransomware":          250000,
        "crypto_mining":       5000,
        "corporate_espionage": 100000,
    },
    "AZURE_PUBLIC_KEYVAULT": {
        "dark_web_data":       120000,
        "ransomware":          750000,
        "crypto_mining":       12000,
        "corporate_espionage": 400000,
    },
    # ── K8s ───────────────────────────────────────
    "K8S_OPEN_DASHBOARD": {
        "dark_web_data":       95000,
        "ransomware":          650000,
        "crypto_mining":       12000,
        "corporate_espionage": 300000,
    },
    "K8S_PRIVILEGED_POD": {
        "dark_web_data":       120000,
        "ransomware":          800000,
        "crypto_mining":       15000,
        "corporate_espionage": 400000,
    },
}

# Step type → finding type map for all clouds
GCP_TYPE_MAP = {
    "INITIAL_ACCESS":       "PUBLIC_BUCKET",
    "CREDENTIAL_ACCESS":    "OVERPRIVILEGED_IAM",
    "LATERAL_MOVEMENT":     "UNAUTHENTICATED_FUNCTION",
    "PRIVILEGE_ESCALATION": "OVERPRIVILEGED_IAM",
    "EXECUTION":            "UNAUTHENTICATED_FUNCTION",
    "EXFILTRATION":         "PUBLIC_BUCKET",
    "RECONNAISSANCE":       "PUBLIC_BUCKET",
    "IMPACT":               "PUBLIC_BUCKET",
}

AZURE_TYPE_MAP = {
    "INITIAL_ACCESS":       "AZURE_PUBLIC_STORAGE",
    "CREDENTIAL_ACCESS":    "AZURE_OVERPRIVILEGED_RBAC",
    "LATERAL_MOVEMENT":     "AZURE_UNAUTHENTICATED_FUNCTION",
    "PRIVILEGE_ESCALATION": "AZURE_OVERPRIVILEGED_RBAC",
    "EXECUTION":            "AZURE_UNAUTHENTICATED_FUNCTION",
    "EXFILTRATION":         "AZURE_PUBLIC_STORAGE",
    "RECONNAISSANCE":       "AZURE_PUBLIC_STORAGE",
    "IMPACT":               "AZURE_PUBLIC_KEYVAULT",
}

CROSS_TYPE_MAP = {**GCP_TYPE_MAP, **AZURE_TYPE_MAP}


class AttackerEconomics:
    def __init__(self, chains, findings):
        self.chains   = chains
        self.findings = findings

    def _get_type_map(self, chain):
        cloud = chain.get("cloud", "gcp")
        if cloud == "azure":
            return AZURE_TYPE_MAP
        elif cloud == "cross-cloud":
            return CROSS_TYPE_MAP
        return GCP_TYPE_MAP

    def calculate_chain_economics(self, chain):
        total_dark_web   = 0
        total_ransomware = 0
        total_mining     = 0
        total_espionage  = 0

        type_map = self._get_type_map(chain)

        for step in chain["steps"]:
            step_type   = step.get("type", "")
            finding_key = type_map.get(
                step_type,
                "AZURE_PUBLIC_STORAGE" if chain.get("cloud") == "azure" else "PUBLIC_BUCKET"
            )
            values = ATTACK_VALUES.get(
                finding_key,
                ATTACK_VALUES["PUBLIC_BUCKET"]
            )

            total_dark_web   += values["dark_web_data"]       * 0.3
            total_ransomware += values["ransomware"]           * 0.2
            total_mining     += values["crypto_mining"]
            total_espionage  += values["corporate_espionage"]  * 0.1

        risk_factor = chain["risk_score"] / 100

        return {
            "dark_web_data":       int(total_dark_web   * risk_factor),
            "ransomware":          int(total_ransomware  * risk_factor),
            "crypto_mining":       int(total_mining      * risk_factor),
            "corporate_espionage": int(total_espionage   * risk_factor),
        }

    def calculate_roi_per_minute(self, total_value, apt_time_str):
        try:
            parts   = apt_time_str.lower().split()
            value   = float(parts[0])
            unit    = parts[1] if len(parts) > 1 else "minutes"

            if "second" in unit:
                minutes = value / 60
            elif "hour" in unit:
                minutes = value * 60
            else:
                minutes = value

            if minutes == 0:
                minutes = 0.5

            return int(total_value / minutes)
        except Exception:
            return 0

    def display_economics_report(self):
        console.print("\n[bold yellow]💰 Attacker Economics Engine[/bold yellow]\n")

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

        grand_total = 0

        for chain in self.chains:
            econ  = self.calculate_chain_economics(chain)
            cloud = chain.get("cloud", "gcp")
            color = cloud_colors.get(cloud, "red")
            label = cloud_labels.get(cloud, "")

            total = (
                econ["dark_web_data"] +
                econ["ransomware"]    +
                econ["crypto_mining"] +
                econ["corporate_espionage"]
            )
            grand_total += total

            apt_time    = chain["exploit_time"]["apt"]
            roi_per_min = self.calculate_roi_per_minute(total, apt_time)

            console.print(Panel(
                f"[bold white]Chain:[/bold white]  {chain['title']}\n"
                f"[bold {color}]Cloud:[/bold {color}]  {label}\n\n"
                f"  [cyan]Dark Web Data Value:    [/cyan][white]${econ['dark_web_data']:,}[/white]\n"
                f"  [cyan]Ransomware Potential:   [/cyan][white]${econ['ransomware']:,}[/white]\n"
                f"  [cyan]Crypto Mining/month:    [/cyan][white]${econ['crypto_mining']:,}[/white]\n"
                f"  [cyan]Corporate Espionage:    [/cyan][white]${econ['corporate_espionage']:,}[/white]\n"
                f"  {'─' * 38}\n"
                f"  [bold yellow]Total Attacker ROI:     ${total:,}[/bold yellow]\n\n"
                f"  [white]Attacker Effort (APT):  {apt_time}[/white]\n"
                f"  [bold red]ROI per minute:         ${roi_per_min:,}/min 🔴[/bold red]",
                title=f"[bold {color}]💰 {chain['id']} Economics[/bold {color}]",
                border_style=color
            ))

        # Grand total
        console.print(Panel(
            f"[bold red]Total Risk Across All Chains:  ${grand_total:,}[/bold red]\n"
            f"[white]Fix Cost Estimate:             $2,000 – $5,000[/white]\n"
            f"[bold green]ROI of Fixing:                 {int(grand_total / 3000)}x return[/bold green]",
            title="[bold yellow]💰 Grand Total Attacker Economics[/bold yellow]",
            border_style="yellow"
        ))
