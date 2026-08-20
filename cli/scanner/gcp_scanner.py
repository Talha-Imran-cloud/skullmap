import json
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from google.cloud import storage
from google.oauth2 import service_account
import google.auth
import requests
from cli.config import config

console = Console()

class GCPScanner:
    def __init__(self, project_id=None):
        self.project_id = project_id or config.GCP_PROJECT_ID
        self.findings = []
        self.credentials = None
        self._authenticate()

    def _authenticate(self):
        try:
            if config.GCP_CREDENTIALS_FILE:
                self.credentials, _ = google.auth.load_credentials_from_file(
                    config.GCP_CREDENTIALS_FILE
                )
            else:
                self.credentials, _ = google.auth.default()
            console.print("[green]✓ GCP Authentication successful[/green]")
        except Exception as e:
            console.print(f"[red]✗ Auth failed: {e}[/red]")

    def scan_storage_buckets(self):
        console.print("\n[yellow]💀 Scanning GCP Storage Buckets...[/yellow]")
        try:
            client = storage.Client(
                project=self.project_id,
                credentials=self.credentials
            )
            buckets = list(client.list_buckets())

            for bucket in buckets:
                # Check if bucket is public
                try:
                    policy = bucket.get_iam_policy()
                    for binding in policy.bindings:
                        if "allUsers" in binding["members"] or \
                           "allAuthenticatedUsers" in binding["members"]:
                            finding = {
                                "type": "PUBLIC_BUCKET",
                                "severity": "CRITICAL",
                                "resource": bucket.name,
                                "detail": f"Bucket '{bucket.name}' is publicly accessible",
                                "chain_potential": True
                            }
                            self.findings.append(finding)
                            console.print(f"  [red]🔴 CRITICAL: Public bucket found → {bucket.name}[/red]")
                except Exception:
                    pass

                # Check versioning
                bucket.reload()
                if not bucket.versioning_enabled:
                    finding = {
                        "type": "BUCKET_NO_VERSIONING",
                        "severity": "LOW",
                        "resource": bucket.name,
                        "detail": f"Bucket '{bucket.name}' has no versioning",
                        "chain_potential": False
                    }
                    self.findings.append(finding)

            console.print(f"  [green]✓ Scanned {len(buckets)} buckets[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Bucket scan error: {e}[/red]")

    def scan_iam_policies(self):
        console.print("\n[yellow]💀 Scanning IAM Policies...[/yellow]")
        try:
            creds = self.credentials
            token = creds.token if hasattr(creds, 'token') else None

            url = f"https://cloudresourcemanager.googleapis.com/v1/projects/{self.project_id}:getIamPolicy"
            headers = {"Authorization": f"Bearer {token}"}
            response = requests.post(url, headers=headers)

            if response.status_code == 200:
                policy = response.json()
                bindings = policy.get("bindings", [])

                dangerous_roles = [
                    "roles/owner",
                    "roles/editor",
                    "roles/iam.securityAdmin",
                    "roles/iam.serviceAccountKeyAdmin"
                ]

                for binding in bindings:
                    role = binding.get("role", "")
                    members = binding.get("members", [])

                    if role in dangerous_roles:
                        for member in members:
                            if "allUsers" in member or "allAuthenticatedUsers" in member:
                                finding = {
                                    "type": "OVERPRIVILEGED_IAM",
                                    "severity": "CRITICAL",
                                    "resource": f"Role: {role}",
                                    "detail": f"Dangerous role '{role}' assigned to '{member}'",
                                    "chain_potential": True
                                }
                                self.findings.append(finding)
                                console.print(f"  [red]🔴 CRITICAL: {role} → {member}[/red]")

                console.print(f"  [green]✓ IAM policies scanned[/green]")

        except Exception as e:
            console.print(f"  [red]✗ IAM scan error: {e}[/red]")

    def scan_cloud_functions(self):
        console.print("\n[yellow]💀 Scanning Cloud Functions...[/yellow]")
        try:
            creds = self.credentials
            token = creds.token if hasattr(creds, 'token') else None

            url = f"https://cloudfunctions.googleapis.com/v1/projects/{self.project_id}/locations/-/functions"
            headers = {"Authorization": f"Bearer {token}"}
            response = requests.get(url, headers=headers)

            if response.status_code == 200:
                functions = response.json().get("functions", [])

                for func in functions:
                    name = func.get("name", "").split("/")[-1]
                    http_trigger = func.get("httpsTrigger", {})

                    if http_trigger:
                        security_level = http_trigger.get("securityLevel", "")
                        if security_level != "SECURE_ALWAYS":
                            finding = {
                                "type": "UNAUTHENTICATED_FUNCTION",
                                "severity": "HIGH",
                                "resource": name,
                                "detail": f"Cloud Function '{name}' allows unauthenticated access",
                                "chain_potential": True
                            }
                            self.findings.append(finding)
                            console.print(f"  [red]🟠 HIGH: Unauthenticated function → {name}[/red]")

                console.print(f"  [green]✓ Scanned {len(functions)} functions[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Functions scan error: {e}[/red]")

    def run_full_scan(self):
        console.print(Panel.fit(
            f"[bold red]💀 SkullMap GCP Scanner[/bold red]\n"
            f"[white]Project: {self.project_id}[/white]",
            border_style="red"
        ))

        self.scan_storage_buckets()
        self.scan_iam_policies()
        self.scan_cloud_functions()

        self._show_results()
        return self.findings

    def _show_results(self):
        console.print("\n")
        table = Table(title="💀 SkullMap Findings", border_style="red")
        table.add_column("Severity", style="bold")
        table.add_column("Type")
        table.add_column("Resource")
        table.add_column("Chain Risk")

        severity_colors = {
            "CRITICAL": "[red]CRITICAL[/red]",
            "HIGH": "[orange3]HIGH[/orange3]",
            "MEDIUM": "[yellow]MEDIUM[/yellow]",
            "LOW": "[green]LOW[/green]"
        }

        for f in self.findings:
            table.add_row(
                severity_colors.get(f["severity"], f["severity"]),
                f["type"],
                f["resource"],
                "[red]YES 🔗[/red]" if f["chain_potential"] else "[green]NO[/green]"
            )

        console.print(table)
        console.print(f"\n[bold]Total findings: {len(self.findings)}[/bold]")
        chain_risks = [f for f in self.findings if f["chain_potential"]]
        console.print(f"[red]Chain-exploitable: {len(chain_risks)}[/red]")