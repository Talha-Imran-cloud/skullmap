from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from cli.config import config

console = Console()


class AzureScanner:
    def __init__(self, subscription_id=None):
        self.subscription_id = subscription_id or config.AZURE_SUBSCRIPTION_ID
        self.findings = []
        self.credential = None
        self._authenticate()

    # ─────────────────────────────────────────────
    #  AUTH
    # ─────────────────────────────────────────────
    def _authenticate(self):
        try:
            from azure.identity import ClientSecretCredential, DefaultAzureCredential

            if (config.AZURE_TENANT_ID
                    and config.AZURE_CLIENT_ID
                    and config.AZURE_CLIENT_SECRET):
                self.credential = ClientSecretCredential(
                    tenant_id=config.AZURE_TENANT_ID,
                    client_id=config.AZURE_CLIENT_ID,
                    client_secret=config.AZURE_CLIENT_SECRET,
                )
            else:
                # Falls back to env vars / managed identity / Azure CLI
                self.credential = DefaultAzureCredential()

            console.print("[green]✓ Azure Authentication successful[/green]")

        except Exception as e:
            console.print(f"[red]✗ Azure Auth failed: {e}[/red]")

    # ─────────────────────────────────────────────
    #  1. STORAGE ACCOUNTS
    # ─────────────────────────────────────────────
    def scan_storage_accounts(self):
        console.print("\n[yellow]💀 Scanning Azure Storage Accounts...[/yellow]")
        try:
            from azure.mgmt.storage import StorageManagementClient

            client = StorageManagementClient(self.credential, self.subscription_id)
            accounts = list(client.storage_accounts.list())

            for acc in accounts:
                name = acc.name

                # Public blob access allowed
                if acc.allow_blob_public_access:
                    finding = {
                        "type": "AZURE_PUBLIC_STORAGE",
                        "severity": "CRITICAL",
                        "resource": name,
                        "detail": f"Storage account '{name}' allows public blob access",
                        "chain_potential": True,
                        "cloud": "azure",
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [red]🔴 CRITICAL: Public blob access → {name}[/red]"
                    )

                # HTTP (non-HTTPS) allowed
                if not acc.enable_https_traffic_only:
                    finding = {
                        "type": "AZURE_STORAGE_HTTP_ALLOWED",
                        "severity": "HIGH",
                        "resource": name,
                        "detail": f"Storage account '{name}' allows HTTP (non-HTTPS) traffic",
                        "chain_potential": False,
                        "cloud": "azure",
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [orange3]🟠 HIGH: HTTP traffic allowed → {name}[/orange3]"
                    )

                # No network rules (open to all)
                net = acc.network_rule_set
                if net and net.default_action == "Allow":
                    finding = {
                        "type": "AZURE_STORAGE_OPEN_NETWORK",
                        "severity": "MEDIUM",
                        "resource": name,
                        "detail": f"Storage account '{name}' has no network restrictions",
                        "chain_potential": False,
                        "cloud": "azure",
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [yellow]🟡 MEDIUM: No network rules → {name}[/yellow]"
                    )

            console.print(f"  [green]✓ Scanned {len(accounts)} storage accounts[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Storage scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  2. RBAC ASSIGNMENTS
    # ─────────────────────────────────────────────
    def scan_rbac_assignments(self):
        console.print("\n[yellow]💀 Scanning Azure RBAC Assignments...[/yellow]")
        try:
            from azure.mgmt.authorization import AuthorizationManagementClient

            client = AuthorizationManagementClient(self.credential, self.subscription_id)
            scope  = f"/subscriptions/{self.subscription_id}"

            assignments = list(client.role_assignments.list_for_scope(scope))

            # Map role definition IDs to names (built-in roles)
            dangerous_role_ids = {
                "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
                "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
                "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
            }

            for assignment in assignments:
                role_id   = assignment.role_definition_id.split("/")[-1]
                principal = assignment.principal_id or "unknown"

                if role_id in dangerous_role_ids:
                    role_name = dangerous_role_ids[role_id]
                    finding = {
                        "type": "AZURE_OVERPRIVILEGED_RBAC",
                        "severity": "CRITICAL",
                        "resource": f"Role: {role_name}",
                        "detail": (
                            f"Dangerous role '{role_name}' assigned at subscription level "
                            f"to principal '{principal}'"
                        ),
                        "chain_potential": True,
                        "cloud": "azure",
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [red]🔴 CRITICAL: {role_name} → {principal}[/red]"
                    )

            console.print(
                f"  [green]✓ Scanned {len(assignments)} RBAC assignments[/green]"
            )

        except Exception as e:
            console.print(f"  [red]✗ RBAC scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  3. FUNCTION APPS
    # ─────────────────────────────────────────────
    def scan_function_apps(self):
        console.print("\n[yellow]💀 Scanning Azure Function Apps...[/yellow]")
        try:
            from azure.mgmt.web import WebSiteManagementClient

            client = WebSiteManagementClient(self.credential, self.subscription_id)
            apps   = list(client.web_apps.list())

            function_apps = [a for a in apps if a.kind and "functionapp" in a.kind.lower()]

            for app in function_apps:
                name = app.name

                # Check auth settings
                try:
                    auth = client.web_apps.get_auth_settings(
                        app.resource_group, name
                    )
                    if not auth.enabled:
                        finding = {
                            "type": "AZURE_UNAUTHENTICATED_FUNCTION",
                            "severity": "HIGH",
                            "resource": name,
                            "detail": (
                                f"Function App '{name}' has no authentication enabled"
                            ),
                            "chain_potential": True,
                            "cloud": "azure",
                        }
                        self.findings.append(finding)
                        console.print(
                            f"  [orange3]🟠 HIGH: Unauthenticated function → {name}[/orange3]"
                        )
                except Exception:
                    pass

                # Check HTTPS-only
                if not app.https_only:
                    finding = {
                        "type": "AZURE_FUNCTION_HTTP_ALLOWED",
                        "severity": "MEDIUM",
                        "resource": name,
                        "detail": f"Function App '{name}' allows HTTP (not HTTPS-only)",
                        "chain_potential": False,
                        "cloud": "azure",
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [yellow]🟡 MEDIUM: HTTP allowed on function → {name}[/yellow]"
                    )

            console.print(
                f"  [green]✓ Scanned {len(function_apps)} function apps[/green]"
            )

        except Exception as e:
            console.print(f"  [red]✗ Function app scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  4. NETWORK SECURITY GROUPS
    # ─────────────────────────────────────────────
    def scan_network_security_groups(self):
        console.print("\n[yellow]💀 Scanning Network Security Groups...[/yellow]")
        try:
            from azure.mgmt.network import NetworkManagementClient

            client = NetworkManagementClient(self.credential, self.subscription_id)
            nsgs   = list(client.network_security_groups.list_all())

            dangerous_ports = ["22", "3389", "*", "0-65535"]

            for nsg in nsgs:
                name  = nsg.name
                rules = nsg.security_rules or []

                for rule in rules:
                    if rule.access != "Allow" or rule.direction != "Inbound":
                        continue

                    src  = rule.source_address_prefix or ""
                    port = rule.destination_port_range or ""

                    # Open to internet on dangerous ports
                    if src in ["*", "0.0.0.0/0", "Internet"] and port in dangerous_ports:
                        severity = "CRITICAL" if port in ["22", "3389"] else "HIGH"
                        finding = {
                            "type": "AZURE_OPEN_NSG",
                            "severity": severity,
                            "resource": f"{name} / {rule.name}",
                            "detail": (
                                f"NSG '{name}' allows inbound port {port} "
                                f"from Internet (rule: {rule.name})"
                            ),
                            "chain_potential": True,
                            "cloud": "azure",
                        }
                        self.findings.append(finding)
                        color = "red" if severity == "CRITICAL" else "orange3"
                        emoji = "🔴" if severity == "CRITICAL" else "🟠"
                        console.print(
                            f"  [{color}]{emoji} {severity}: Open port {port} → {name}[/{color}]"
                        )

            console.print(f"  [green]✓ Scanned {len(nsgs)} NSGs[/green]")

        except Exception as e:
            console.print(f"  [red]✗ NSG scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  5. KEY VAULTS
    # ─────────────────────────────────────────────
    def scan_key_vaults(self):
        console.print("\n[yellow]💀 Scanning Azure Key Vaults...[/yellow]")
        try:
            from azure.mgmt.keyvault import KeyVaultManagementClient

            client = KeyVaultManagementClient(self.credential, self.subscription_id)
            vaults = list(client.vaults.list())

            for vault in vaults:
                name       = vault.name
                properties = vault.properties

                # Public network access enabled
                net_acls = properties.network_acls if properties else None
                if not net_acls or net_acls.default_action == "Allow":
                    finding = {
                        "type": "AZURE_PUBLIC_KEYVAULT",
                        "severity": "CRITICAL",
                        "resource": name,
                        "detail": (
                            f"Key Vault '{name}' is publicly accessible "
                            f"(no network restrictions)"
                        ),
                        "chain_potential": True,
                        "cloud": "azure",
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [red]🔴 CRITICAL: Public Key Vault → {name}[/red]"
                    )

                # Soft delete disabled
                if properties and not getattr(properties, "enable_soft_delete", True):
                    finding = {
                        "type": "AZURE_KEYVAULT_NO_SOFTDELETE",
                        "severity": "MEDIUM",
                        "resource": name,
                        "detail": f"Key Vault '{name}' has soft delete disabled",
                        "chain_potential": False,
                        "cloud": "azure",
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [yellow]🟡 MEDIUM: Soft delete off → {name}[/yellow]"
                    )

                # Purge protection disabled
                if properties and not getattr(properties, "enable_purge_protection", False):
                    finding = {
                        "type": "AZURE_KEYVAULT_NO_PURGE_PROTECTION",
                        "severity": "MEDIUM",
                        "resource": name,
                        "detail": f"Key Vault '{name}' has purge protection disabled",
                        "chain_potential": False,
                        "cloud": "azure",
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [yellow]🟡 MEDIUM: Purge protection off → {name}[/yellow]"
                    )

            console.print(f"  [green]✓ Scanned {len(vaults)} Key Vaults[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Key Vault scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  FULL SCAN
    # ─────────────────────────────────────────────
    def run_full_scan(self):
        console.print(Panel.fit(
            "[bold red]💀 SkullMap Azure Scanner[/bold red]\n"
            f"[white]Subscription: {self.subscription_id}[/white]\n"
            "[dim]Scanning: Storage | RBAC | Functions | NSG | Key Vault[/dim]",
            border_style="red"
        ))

        self.scan_storage_accounts()
        self.scan_rbac_assignments()
        self.scan_function_apps()
        self.scan_network_security_groups()
        self.scan_key_vaults()

        self._show_results()
        return self.findings

    # ─────────────────────────────────────────────
    #  RESULTS TABLE — same style as gcp_scanner
    # ─────────────────────────────────────────────
    def _show_results(self):
        console.print("\n")
        table = Table(title="💀 SkullMap Azure Findings", border_style="red")
        table.add_column("Severity",   style="bold")
        table.add_column("Type")
        table.add_column("Resource")
        table.add_column("Chain Risk")

        severity_colors = {
            "CRITICAL": "[red]CRITICAL[/red]",
            "HIGH":     "[orange3]HIGH[/orange3]",
            "MEDIUM":   "[yellow]MEDIUM[/yellow]",
            "LOW":      "[green]LOW[/green]",
        }

        for f in self.findings:
            table.add_row(
                severity_colors.get(f["severity"], f["severity"]),
                f["type"],
                f["resource"],
                "[red]YES 🔗[/red]" if f["chain_potential"] else "[green]NO[/green]",
            )

        console.print(table)
        console.print(f"\n[bold]Total Azure findings: {len(self.findings)}[/bold]")
        chain_risks = [f for f in self.findings if f["chain_potential"]]
        console.print(f"[red]Chain-exploitable: {len(chain_risks)}[/red]")