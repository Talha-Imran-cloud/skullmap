from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

FIX_DATABASE = {
    # ═══════════════════════════════════════════
    #  GCP FIXES
    # ═══════════════════════════════════════════
    "PUBLIC_BUCKET": {
        "title":        "Remove Public Access from GCS Bucket",
        "cloud":        "gcp",
        "effort":       "30 seconds",
        "impact_score": 95,
        "cli_fix": [
            "# Remove allUsers from bucket ACL",
            "gsutil iam ch -d allUsers:objectViewer gs://BUCKET_NAME",
            "gsutil iam ch -d allAuthenticatedUsers:objectViewer gs://BUCKET_NAME",
            "",
            "# Enable uniform bucket-level access",
            "gsutil uniformbucketlevelaccess set on gs://BUCKET_NAME",
        ],
        "terraform_fix": """
resource "google_storage_bucket_iam_binding" "remove_public" {
  bucket  = "BUCKET_NAME"
  role    = "roles/storage.objectViewer"
  members = []
}
resource "google_storage_bucket" "secure" {
  name                        = "BUCKET_NAME"
  uniform_bucket_level_access = true
}""",
        "breaks_chains": [
            "GCP-CHAIN-001", "GCP-CHAIN-002", "GCP-CHAIN-004",
            "CROSS-CHAIN-001"
        ],
    },

    "OVERPRIVILEGED_IAM": {
        "title":        "Remove Overprivileged GCP IAM Roles",
        "cloud":        "gcp",
        "effort":       "2 minutes",
        "impact_score": 98,
        "cli_fix": [
            "# Remove owner role from allUsers",
            "gcloud projects remove-iam-policy-binding PROJECT_ID \\",
            "  --member='allUsers' \\",
            "  --role='roles/owner'",
            "",
            "# Remove editor role",
            "gcloud projects remove-iam-policy-binding PROJECT_ID \\",
            "  --member='allAuthenticatedUsers' \\",
            "  --role='roles/editor'",
        ],
        "terraform_fix": """
resource "google_project_iam_binding" "restrict_owner" {
  project = "PROJECT_ID"
  role    = "roles/owner"
  members = ["user:admin@company.com"]
}""",
        "breaks_chains": [
            "GCP-CHAIN-001", "GCP-CHAIN-002", "GCP-CHAIN-003",
            "CROSS-CHAIN-002"
        ],
    },

    "UNAUTHENTICATED_FUNCTION": {
        "title":        "Require Auth on GCP Cloud Functions",
        "cloud":        "gcp",
        "effort":       "1 minute",
        "impact_score": 85,
        "cli_fix": [
            "# Remove allUsers invoker permission",
            "gcloud functions remove-iam-policy-binding FUNCTION_NAME \\",
            "  --region=REGION \\",
            "  --member='allUsers' \\",
            "  --role='roles/cloudfunctions.invoker'",
        ],
        "terraform_fix": """
resource "google_cloudfunctions_function_iam_binding" "auth_required" {
  cloud_function = "FUNCTION_NAME"
  role           = "roles/cloudfunctions.invoker"
  members        = ["serviceAccount:app@PROJECT_ID.iam.gserviceaccount.com"]
}""",
        "breaks_chains": ["GCP-CHAIN-001", "GCP-CHAIN-003"],
    },

    # ═══════════════════════════════════════════
    #  AZURE FIXES
    # ═══════════════════════════════════════════
    "AZURE_PUBLIC_STORAGE": {
        "title":        "Disable Public Blob Access on Azure Storage",
        "cloud":        "azure",
        "effort":       "30 seconds",
        "impact_score": 95,
        "cli_fix": [
            "# Disable public blob access",
            "az storage account update \\",
            "  --name STORAGE_ACCOUNT_NAME \\",
            "  --resource-group RESOURCE_GROUP \\",
            "  --allow-blob-public-access false",
            "",
            "# Enable HTTPS only",
            "az storage account update \\",
            "  --name STORAGE_ACCOUNT_NAME \\",
            "  --resource-group RESOURCE_GROUP \\",
            "  --https-only true",
        ],
        "terraform_fix": """
resource "azurerm_storage_account" "secure" {
  name                     = "STORAGE_ACCOUNT_NAME"
  resource_group_name      = "RESOURCE_GROUP"
  location                 = "eastus"
  account_tier             = "Standard"
  account_replication_type = "LRS"
  allow_blob_public_access = false
  enable_https_traffic_only = true
  min_tls_version          = "TLS1_2"
}""",
        "breaks_chains": [
            "AZURE-CHAIN-001", "AZURE-CHAIN-002",
            "CROSS-CHAIN-001"
        ],
    },

    "AZURE_OVERPRIVILEGED_RBAC": {
        "title":        "Remove Overprivileged Azure RBAC Roles",
        "cloud":        "azure",
        "effort":       "2 minutes",
        "impact_score": 98,
        "cli_fix": [
            "# List current Owner assignments",
            "az role assignment list \\",
            "  --role Owner \\",
            "  --scope /subscriptions/SUBSCRIPTION_ID",
            "",
            "# Remove overprivileged assignment",
            "az role assignment delete \\",
            "  --assignee PRINCIPAL_ID \\",
            "  --role Owner \\",
            "  --scope /subscriptions/SUBSCRIPTION_ID",
        ],
        "terraform_fix": """
resource "azurerm_role_assignment" "restrict_owner" {
  scope                = "/subscriptions/SUBSCRIPTION_ID"
  role_definition_name = "Contributor"  # Downgrade from Owner
  principal_id         = "SPECIFIC_PRINCIPAL_ID"
}""",
        "breaks_chains": [
            "AZURE-CHAIN-002", "AZURE-CHAIN-003", "AZURE-CHAIN-004",
            "CROSS-CHAIN-001", "CROSS-CHAIN-002"
        ],
    },

    "AZURE_UNAUTHENTICATED_FUNCTION": {
        "title":        "Enable Auth on Azure Function Apps",
        "cloud":        "azure",
        "effort":       "1 minute",
        "impact_score": 88,
        "cli_fix": [
            "# Enable Azure AD authentication on Function App",
            "az functionapp auth update \\",
            "  --name FUNCTION_APP_NAME \\",
            "  --resource-group RESOURCE_GROUP \\",
            "  --enabled true \\",
            "  --action LoginWithAzureActiveDirectory",
        ],
        "terraform_fix": """
resource "azurerm_app_service_auth_settings" "auth" {
  app_id          = azurerm_function_app.func.id
  resource_group  = "RESOURCE_GROUP"
  enabled         = true
  default_provider = "AzureActiveDirectory"
}""",
        "breaks_chains": ["AZURE-CHAIN-001"],
    },

    "AZURE_OPEN_NSG": {
        "title":        "Close Dangerous Open Ports in NSG",
        "cloud":        "azure",
        "effort":       "2 minutes",
        "impact_score": 96,
        "cli_fix": [
            "# Delete open inbound rule for port 22/3389",
            "az network nsg rule delete \\",
            "  --resource-group RESOURCE_GROUP \\",
            "  --nsg-name NSG_NAME \\",
            "  --name OPEN_RULE_NAME",
            "",
            "# Add restricted rule (allow only specific IP)",
            "az network nsg rule create \\",
            "  --resource-group RESOURCE_GROUP \\",
            "  --nsg-name NSG_NAME \\",
            "  --name AllowSSHFromOffice \\",
            "  --protocol Tcp \\",
            "  --direction Inbound \\",
            "  --priority 100 \\",
            "  --source-address-prefixes YOUR_OFFICE_IP \\",
            "  --destination-port-ranges 22 \\",
            "  --access Allow",
        ],
        "terraform_fix": """
resource "azurerm_network_security_rule" "restrict_ssh" {
  name                        = "RestrictSSH"
  resource_group_name         = "RESOURCE_GROUP"
  network_security_group_name = "NSG_NAME"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_address_prefix       = "YOUR_OFFICE_IP"
  destination_port_range      = "22"
}""",
        "breaks_chains": ["AZURE-CHAIN-003"],
    },

    "AZURE_PUBLIC_KEYVAULT": {
        "title":        "Restrict Azure Key Vault Network Access",
        "cloud":        "azure",
        "effort":       "2 minutes",
        "impact_score": 99,
        "cli_fix": [
            "# Set Key Vault default action to Deny",
            "az keyvault update \\",
            "  --name KEY_VAULT_NAME \\",
            "  --resource-group RESOURCE_GROUP \\",
            "  --default-action Deny",
            "",
            "# Enable soft delete and purge protection",
            "az keyvault update \\",
            "  --name KEY_VAULT_NAME \\",
            "  --resource-group RESOURCE_GROUP \\",
            "  --enable-soft-delete true \\",
            "  --enable-purge-protection true",
        ],
        "terraform_fix": """
resource "azurerm_key_vault" "secure" {
  name                = "KEY_VAULT_NAME"
  resource_group_name = "RESOURCE_GROUP"
  location            = "eastus"
  tenant_id           = data.azurerm_client_config.current.tenant_id
  soft_delete_retention_days = 90
  purge_protection_enabled   = true

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
    ip_rules       = ["YOUR_OFFICE_IP"]
  }
}""",
        "breaks_chains": ["AZURE-CHAIN-004", "CROSS-CHAIN-002"],
    },

    # ═══════════════════════════════════════════
    #  K8s FIXES
    # ═══════════════════════════════════════════
    "K8S_OPEN_DASHBOARD": {
        "title":        "Disable Public Kubernetes Dashboard",
        "cloud":        "k8s",
        "effort":       "1 minute",
        "impact_score": 90,
        "cli_fix": [
            "# Patch service to ClusterIP (internal only)",
            "kubectl patch svc kubernetes-dashboard \\",
            "  -n kubernetes-dashboard \\",
            "  -p '{\"spec\": {\"type\": \"ClusterIP\"}}'",
        ],
        "terraform_fix": """
resource "kubernetes_service" "dashboard" {
  metadata {
    annotations = {
      "cloud.google.com/load-balancer-type" = "Internal"
    }
  }
}""",
        "breaks_chains": [],
    },

    "K8S_PRIVILEGED_POD": {
        "title":        "Remove Privileged Pod Access",
        "cloud":        "k8s",
        "effort":       "3 minutes",
        "impact_score": 92,
        "cli_fix": [
            "# Apply restricted Pod Security Policy",
            "kubectl apply -f - <<EOF",
            "apiVersion: policy/v1beta1",
            "kind: PodSecurityPolicy",
            "metadata:",
            "  name: restricted",
            "spec:",
            "  privileged: false",
            "  runAsUser:",
            "    rule: MustRunAsNonRoot",
            "EOF",
        ],
        "terraform_fix": """
resource "kubernetes_pod" "secure_pod" {
  spec {
    security_context {
      run_as_non_root = true
      run_as_user     = 1000
    }
    container {
      security_context {
        privileged                 = false
        allow_privilege_escalation = false
      }
    }
  }
}""",
        "breaks_chains": [],
    },
}

# Cloud color map
CLOUD_COLORS = {
    "gcp":   "red",
    "azure": "blue",
    "k8s":   "cyan",
}
CLOUD_LABELS = {
    "gcp":   "☁ GCP",
    "azure": "🔵 AZURE",
    "k8s":   "⚙ K8S",
}


class SmartFix:
    def __init__(self, chains, findings):
        self.chains   = chains
        self.findings = findings

    # ─────────────────────────────────────────────
    #  CALCULATE MAX DISRUPTION
    # ─────────────────────────────────────────────
    def calculate_max_disruption(self):
        fix_impact = {}

        for finding in self.findings:
            ftype = finding["type"]
            if ftype in FIX_DATABASE:
                fix = FIX_DATABASE[ftype]
                if ftype not in fix_impact:
                    fix_impact[ftype] = {
                        "fix":          fix,
                        "chains_broken": len(fix["breaks_chains"]),
                        "chain_ids":    fix["breaks_chains"],
                    }

        return sorted(
            fix_impact.items(),
            key=lambda x: x[1]["chains_broken"],
            reverse=True
        )

    # ─────────────────────────────────────────────
    #  DISPLAY
    # ─────────────────────────────────────────────
    def display_fix_report(self):
        console.print(
            "\n[bold green]⚡ Maximum Chain Disruption Fix Engine[/bold green]\n"
        )

        sorted_fixes = self.calculate_max_disruption()

        if not sorted_fixes:
            console.print("[green]✓ No fixes needed![/green]")
            return

        # Top fix — biggest impact
        top_type, top_data = sorted_fixes[0]
        top_fix   = top_data["fix"]
        cloud     = top_fix.get("cloud", "gcp")
        color     = CLOUD_COLORS.get(cloud, "red")
        label     = CLOUD_LABELS.get(cloud, cloud.upper())
        cli_text  = "\n".join(top_fix["cli_fix"])

        console.print(Panel(
            f"[bold yellow]Fix:[/bold yellow]    {top_fix['title']}\n"
            f"[bold {color}]Cloud:[/bold {color}]  {label}\n"
            f"[bold green]Effort:[/bold green]  {top_fix['effort']}\n"
            f"[bold red]Chains Broken:[/bold red]  "
            f"{top_data['chains_broken']} chains eliminated! 💥\n"
            f"[dim]Affects: {', '.join(top_data['chain_ids'])}[/dim]\n\n"
            f"[bold cyan]CLI Fix:[/bold cyan]\n"
            f"[green]{cli_text}[/green]",
            title="[bold green]⚡ ONE FIX — MAXIMUM IMPACT[/bold green]",
            border_style="green"
        ))

        # Full table — all fixes
        table = Table(title="⚡ All Recommended Fixes", border_style="green")
        table.add_column("Priority",      style="bold",  width=8)
        table.add_column("Cloud",         style="bold",  width=10)
        table.add_column("Fix",                          width=38)
        table.add_column("Effort",        style="cyan",  width=12)
        table.add_column("Chains Broken", style="red",   width=14)
        table.add_column("Impact",        style="yellow", width=8)

        for i, (ftype, data) in enumerate(sorted_fixes, 1):
            fix    = data["fix"]
            cloud  = fix.get("cloud", "gcp")
            label  = CLOUD_LABELS.get(cloud, cloud.upper())
            color  = CLOUD_COLORS.get(cloud, "red")

            table.add_row(
                f"#{i}",
                f"[{color}]{label}[/{color}]",
                fix["title"],
                fix["effort"],
                f"{data['chains_broken']} chains 💥",
                f"{fix['impact_score']}/100"
            )

        console.print(table)

    # ─────────────────────────────────────────────
    #  TERRAFORM OUTPUT
    # ─────────────────────────────────────────────
    def get_terraform_fixes(self):
        console.print("\n[bold cyan]🏗 Terraform Fix Scripts[/bold cyan]\n")

        for finding in self.findings:
            ftype = finding["type"]
            if ftype in FIX_DATABASE:
                fix   = FIX_DATABASE[ftype]
                cloud = fix.get("cloud", "gcp")
                color = CLOUD_COLORS.get(cloud, "red")
                label = CLOUD_LABELS.get(cloud, cloud.upper())

                console.print(Panel(
                    f"[green]{fix['terraform_fix']}[/green]",
                    title=f"[bold {color}]{label} Terraform: {fix['title']}[/bold {color}]",
                    border_style=color
                ))
