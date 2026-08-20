from rich.console import Console
from rich.tree import Tree

console = Console()


class ChainBuilder:
    def __init__(self, findings):
        self.findings = findings
        self.chains   = []

    # ─────────────────────────────────────────────
    #  BUILD ALL CHAINS
    # ─────────────────────────────────────────────
    def build_chains(self):
        console.print("\n[yellow]💀 Building Attack Chains...[/yellow]")

        chain_rules = [
            # ── GCP Chains ──────────────────────────
            self._chain_bucket_to_function,
            self._chain_bucket_to_iam,
            self._chain_function_to_iam,
            self._chain_public_bucket_full,

            # ── Azure Chains ─────────────────────────
            self._azure_chain_storage_to_function,
            self._azure_chain_storage_to_rbac,
            self._azure_chain_nsg_to_rbac,
            self._azure_chain_keyvault_to_takeover,

            # ── Cross-Cloud Chains ───────────────────
            self._cross_chain_gcp_bucket_to_azure_rbac,
            self._cross_chain_gcp_iam_to_azure_keyvault,
        ]

        for rule in chain_rules:
            chain = rule()
            if chain:
                self.chains.append(chain)

        console.print(f"  [red]Found {len(self.chains)} attack chains![/red]")
        return self.chains

    # ─────────────────────────────────────────────
    #  HELPER
    # ─────────────────────────────────────────────
    def _get(self, ftype):
        return [f for f in self.findings if f["type"] == ftype]

    # ═════════════════════════════════════════════
    #  GCP CHAINS (original — unchanged)
    # ═════════════════════════════════════════════
    def _chain_bucket_to_function(self):
        buckets   = self._get("PUBLIC_BUCKET")
        functions = self._get("UNAUTHENTICATED_FUNCTION")
        if not (buckets and functions):
            return None
        return {
            "id":       "GCP-CHAIN-001",
            "title":    "Public Bucket → Unauthenticated Function",
            "severity": "CRITICAL",
            "cloud":    "gcp",
            "steps": [
                {"step": 1, "action": "Attacker finds public GCS bucket",
                 "resource": buckets[0]["resource"],   "type": "INITIAL_ACCESS"},
                {"step": 2, "action": "Reads env files / credentials from bucket",
                 "resource": buckets[0]["resource"],   "type": "CREDENTIAL_ACCESS"},
                {"step": 3, "action": "Uses credentials to call Cloud Function",
                 "resource": functions[0]["resource"], "type": "LATERAL_MOVEMENT"},
                {"step": 4, "action": "Executes code inside Cloud Function",
                 "resource": functions[0]["resource"], "type": "EXECUTION"},
            ],
            "risk_score":   95,
            "exploit_time": {"beginner": "4 hours", "intermediate": "45 minutes", "apt": "8 minutes"},
        }

    def _chain_bucket_to_iam(self):
        buckets = self._get("PUBLIC_BUCKET")
        iam     = self._get("OVERPRIVILEGED_IAM")
        if not (buckets and iam):
            return None
        return {
            "id":       "GCP-CHAIN-002",
            "title":    "Public Bucket → Overprivileged IAM",
            "severity": "CRITICAL",
            "cloud":    "gcp",
            "steps": [
                {"step": 1, "action": "Attacker discovers public bucket via Google dork",
                 "resource": buckets[0]["resource"], "type": "RECONNAISSANCE"},
                {"step": 2, "action": "Downloads service account key from bucket",
                 "resource": buckets[0]["resource"], "type": "CREDENTIAL_ACCESS"},
                {"step": 3, "action": "Authenticates with stolen IAM credentials",
                 "resource": iam[0]["resource"],     "type": "PRIVILEGE_ESCALATION"},
                {"step": 4, "action": "Full project access achieved",
                 "resource": "Entire GCP Project",   "type": "IMPACT"},
            ],
            "risk_score":   98,
            "exploit_time": {"beginner": "6 hours", "intermediate": "30 minutes", "apt": "5 minutes"},
        }

    def _chain_function_to_iam(self):
        functions = self._get("UNAUTHENTICATED_FUNCTION")
        iam       = self._get("OVERPRIVILEGED_IAM")
        if not (functions and iam):
            return None
        return {
            "id":       "GCP-CHAIN-003",
            "title":    "Unauthenticated Function → IAM Escalation",
            "severity": "HIGH",
            "cloud":    "gcp",
            "steps": [
                {"step": 1, "action": "Attacker calls unauthenticated Cloud Function",
                 "resource": functions[0]["resource"], "type": "INITIAL_ACCESS"},
                {"step": 2, "action": "Function leaks environment variables",
                 "resource": functions[0]["resource"], "type": "CREDENTIAL_ACCESS"},
                {"step": 3, "action": "Escalates to owner role via leaked key",
                 "resource": iam[0]["resource"],       "type": "PRIVILEGE_ESCALATION"},
            ],
            "risk_score":   85,
            "exploit_time": {"beginner": "3 hours", "intermediate": "20 minutes", "apt": "4 minutes"},
        }

    def _chain_public_bucket_full(self):
        buckets = self._get("PUBLIC_BUCKET")
        if not buckets:
            return None
        return {
            "id":       "GCP-CHAIN-004",
            "title":    "Public Bucket → Data Exfiltration",
            "severity": "HIGH",
            "cloud":    "gcp",
            "steps": [
                {"step": 1, "action": "Public bucket discovered",
                 "resource": buckets[0]["resource"], "type": "RECONNAISSANCE"},
                {"step": 2, "action": "All files downloaded silently",
                 "resource": buckets[0]["resource"], "type": "EXFILTRATION"},
                {"step": 3, "action": "Sensitive data sold or used for ransomware",
                 "resource": "External",             "type": "IMPACT"},
            ],
            "risk_score":   80,
            "exploit_time": {"beginner": "10 minutes", "intermediate": "2 minutes", "apt": "30 seconds"},
        }

    # ═════════════════════════════════════════════
    #  AZURE CHAINS
    # ═════════════════════════════════════════════
    def _azure_chain_storage_to_function(self):
        storage   = self._get("AZURE_PUBLIC_STORAGE")
        functions = self._get("AZURE_UNAUTHENTICATED_FUNCTION")
        if not (storage and functions):
            return None
        return {
            "id":       "AZURE-CHAIN-001",
            "title":    "Public Storage → Unauthenticated Function App",
            "severity": "CRITICAL",
            "cloud":    "azure",
            "steps": [
                {"step": 1, "action": "Attacker finds public Azure Blob container",
                 "resource": storage[0]["resource"],   "type": "INITIAL_ACCESS"},
                {"step": 2, "action": "Downloads connection strings / credentials from blob",
                 "resource": storage[0]["resource"],   "type": "CREDENTIAL_ACCESS"},
                {"step": 3, "action": "Calls unauthenticated Function App with stolen keys",
                 "resource": functions[0]["resource"], "type": "LATERAL_MOVEMENT"},
                {"step": 4, "action": "Executes arbitrary code inside Function App",
                 "resource": functions[0]["resource"], "type": "EXECUTION"},
            ],
            "risk_score":   95,
            "exploit_time": {"beginner": "3 hours", "intermediate": "40 minutes", "apt": "7 minutes"},
        }

    def _azure_chain_storage_to_rbac(self):
        storage = self._get("AZURE_PUBLIC_STORAGE")
        rbac    = self._get("AZURE_OVERPRIVILEGED_RBAC")
        if not (storage and rbac):
            return None
        return {
            "id":       "AZURE-CHAIN-002",
            "title":    "Public Storage → Overprivileged RBAC → Full Takeover",
            "severity": "CRITICAL",
            "cloud":    "azure",
            "steps": [
                {"step": 1, "action": "Attacker lists public blobs via storage URL",
                 "resource": storage[0]["resource"], "type": "RECONNAISSANCE"},
                {"step": 2, "action": "Finds service principal credentials in blob",
                 "resource": storage[0]["resource"], "type": "CREDENTIAL_ACCESS"},
                {"step": 3, "action": "Authenticates as Owner / Contributor role",
                 "resource": rbac[0]["resource"],    "type": "PRIVILEGE_ESCALATION"},
                {"step": 4, "action": "Full Azure subscription access achieved",
                 "resource": "Entire Subscription",  "type": "IMPACT"},
            ],
            "risk_score":   98,
            "exploit_time": {"beginner": "5 hours", "intermediate": "35 minutes", "apt": "6 minutes"},
        }

    def _azure_chain_nsg_to_rbac(self):
        nsg  = self._get("AZURE_OPEN_NSG")
        rbac = self._get("AZURE_OVERPRIVILEGED_RBAC")
        if not (nsg and rbac):
            return None
        return {
            "id":       "AZURE-CHAIN-003",
            "title":    "Open NSG Port → Lateral Movement → RBAC Escalation",
            "severity": "CRITICAL",
            "cloud":    "azure",
            "steps": [
                {"step": 1, "action": "Attacker scans open ports (22/3389) via NSG gap",
                 "resource": nsg[0]["resource"],  "type": "RECONNAISSANCE"},
                {"step": 2, "action": "Brute-forces / exploits exposed service",
                 "resource": nsg[0]["resource"],  "type": "INITIAL_ACCESS"},
                {"step": 3, "action": "Finds Azure credentials on compromised VM",
                 "resource": nsg[0]["resource"],  "type": "CREDENTIAL_ACCESS"},
                {"step": 4, "action": "Uses credentials to escalate via Owner RBAC role",
                 "resource": rbac[0]["resource"], "type": "PRIVILEGE_ESCALATION"},
                {"step": 5, "action": "Full subscription control achieved",
                 "resource": "Entire Subscription", "type": "IMPACT"},
            ],
            "risk_score":   96,
            "exploit_time": {"beginner": "8 hours", "intermediate": "1 hour", "apt": "12 minutes"},
        }

    def _azure_chain_keyvault_to_takeover(self):
        keyvault = self._get("AZURE_PUBLIC_KEYVAULT")
        rbac     = self._get("AZURE_OVERPRIVILEGED_RBAC")
        if not keyvault:
            return None
        return {
            "id":       "AZURE-CHAIN-004",
            "title":    "Public Key Vault → Secret Theft → Full Azure Takeover",
            "severity": "CRITICAL",
            "cloud":    "azure",
            "steps": [
                {"step": 1, "action": "Attacker discovers publicly accessible Key Vault",
                 "resource": keyvault[0]["resource"],                    "type": "RECONNAISSANCE"},
                {"step": 2, "action": "Lists and dumps all secrets / keys / certificates",
                 "resource": keyvault[0]["resource"],                    "type": "CREDENTIAL_ACCESS"},
                {"step": 3, "action": "Uses stolen secrets to authenticate as service principal",
                 "resource": rbac[0]["resource"] if rbac else "Azure AD", "type": "PRIVILEGE_ESCALATION"},
                {"step": 4, "action": "Full Azure subscription and resource access achieved",
                 "resource": "Entire Subscription",                       "type": "IMPACT"},
            ],
            "risk_score":   99,
            "exploit_time": {"beginner": "2 hours", "intermediate": "20 minutes", "apt": "3 minutes"},
        }

    # ═════════════════════════════════════════════
    #  CROSS-CLOUD CHAINS  (GCP → Azure)
    # ═════════════════════════════════════════════
    def _cross_chain_gcp_bucket_to_azure_rbac(self):
        gcp_buckets  = self._get("PUBLIC_BUCKET")
        azure_rbac   = self._get("AZURE_OVERPRIVILEGED_RBAC")
        if not (gcp_buckets and azure_rbac):
            return None
        return {
            "id":       "CROSS-CHAIN-001",
            "title":    "GCP Public Bucket → Azure RBAC Takeover",
            "severity": "CRITICAL",
            "cloud":    "cross-cloud",
            "steps": [
                {"step": 1, "action": "Attacker finds public GCP bucket",
                 "resource": gcp_buckets[0]["resource"], "type": "INITIAL_ACCESS"},
                {"step": 2, "action": "Discovers Azure Service Principal credentials in bucket files",
                 "resource": gcp_buckets[0]["resource"], "type": "CREDENTIAL_ACCESS"},
                {"step": 3, "action": "Authenticates to Azure using stolen SP credentials",
                 "resource": "Azure Active Directory",   "type": "LATERAL_MOVEMENT"},
                {"step": 4, "action": "Exploits Owner RBAC role for full Azure subscription access",
                 "resource": azure_rbac[0]["resource"],  "type": "PRIVILEGE_ESCALATION"},
                {"step": 5, "action": "Full Azure subscription compromised from GCP entry point",
                 "resource": "Entire Azure Subscription", "type": "IMPACT"},
            ],
            "risk_score":   99,
            "exploit_time": {"beginner": "6 hours", "intermediate": "45 minutes", "apt": "10 minutes"},
        }

    def _cross_chain_gcp_iam_to_azure_keyvault(self):
        gcp_iam      = self._get("OVERPRIVILEGED_IAM")
        azure_vault  = self._get("AZURE_PUBLIC_KEYVAULT")
        if not (gcp_iam and azure_vault):
            return None
        return {
            "id":       "CROSS-CHAIN-002",
            "title":    "GCP Overprivileged IAM → Azure Key Vault → Full Azure Access",
            "severity": "CRITICAL",
            "cloud":    "cross-cloud",
            "steps": [
                {"step": 1, "action": "Attacker exploits overprivileged GCP IAM role",
                 "resource": gcp_iam[0]["resource"],     "type": "INITIAL_ACCESS"},
                {"step": 2, "action": "Lists GCP resources — finds Azure credentials in GCP Secrets",
                 "resource": gcp_iam[0]["resource"],     "type": "CREDENTIAL_ACCESS"},
                {"step": 3, "action": "Accesses public Azure Key Vault with stolen credentials",
                 "resource": azure_vault[0]["resource"], "type": "LATERAL_MOVEMENT"},
                {"step": 4, "action": "Dumps all Azure secrets, connection strings, API keys",
                 "resource": azure_vault[0]["resource"], "type": "EXFILTRATION"},
                {"step": 5, "action": "Full Azure infrastructure access — GCP to Azure pivot complete",
                 "resource": "Entire Azure Subscription", "type": "IMPACT"},
            ],
            "risk_score":   99,
            "exploit_time": {"beginner": "8 hours", "intermediate": "1 hour", "apt": "15 minutes"},
        }

    # ─────────────────────────────────────────────
    #  DISPLAY
    # ─────────────────────────────────────────────
    def display_chains(self):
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
            cloud  = chain.get("cloud", "gcp")
            color  = cloud_colors.get(cloud, "red")
            label  = cloud_labels.get(cloud, "")

            tree = Tree(
                f"[bold {color}]💀 {chain['id']}: {chain['title']}[/bold {color}]\n"
                f"   [{color}]{label}[/{color}] | "
                f"Risk Score: {chain['risk_score']}/100 | "
                f"APT Time: {chain['exploit_time']['apt']}"
            )

            for step in chain["steps"]:
                tree.add(
                    f"[white]Step {step['step']}[/white] → "
                    f"[yellow]{step['action']}[/yellow] "
                    f"([cyan]{step['resource']}[/cyan])"
                )

            console.print(tree)
            console.print()
