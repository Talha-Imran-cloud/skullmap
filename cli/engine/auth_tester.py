"""
SkullMap — Multi-Cloud Unauthenticated Access Tester
Main engine that runs auth tests across GCP, AWS, Azure, Oracle.
"""

import requests
from datetime import datetime
from pathlib  import Path
from rich.console import Console
from rich.table   import Table
from rich.panel   import Panel
from rich         import box

console = Console()


# ══════════════════════════════════════════════════════════
#  AZURE AUTH TESTER
# ══════════════════════════════════════════════════════════
class AzureAuthTester:
    def __init__(self, subscription_id: str):
        self.subscription_id = subscription_id
        self.findings        = []
        self.session         = requests.Session()
        self.session.headers.update({"User-Agent": "SkullMap-AuthTester/2.0"})

    def run(self) -> list:
        console.print(f"\n  💀 Azure Auth Test — [{self.subscription_id}]\n", style="bold red")

        self._test_public_blob_storage()
        self._test_management_api()
        self._test_public_functions()
        self._test_app_service()
        self._test_keyvault_exposure()

        self._display_results()
        return self.findings

    def _test_public_blob_storage(self):
        console.print("  🔍 Testing public Azure Blob Storage...", style="dim red")

        # Azure blob URLs: https://<account>.blob.core.windows.net/<container>
        sub_short = self.subscription_id.replace("-", "")[:8]
        patterns  = [
            sub_short, f"{sub_short}backup", f"{sub_short}public",
            f"{sub_short}static", f"{sub_short}media", f"{sub_short}data",
        ]
        containers = ["public", "static", "assets", "backup", "data", "$web"]

        for account in patterns:
            for container in containers:
                url = f"https://{account}.blob.core.windows.net/{container}?restype=container&comp=list"
                try:
                    r = self.session.get(url, timeout=5)
                    if r.status_code == 200:
                        self._add(
                            resource=f"Azure Blob: {account}/{container}",
                            issue="Azure Blob container publicly listed — no auth required",
                            severity="CRITICAL",
                            url=url,
                            evidence=f"HTTP 200 — Container contents exposed",
                        )
                    elif r.status_code == 403 and "PublicAccessNotPermitted" not in r.text:
                        self._add(
                            resource=f"Azure Blob: {account}/{container}",
                            issue="Blob container exists — check public access level",
                            severity="MEDIUM",
                            url=url,
                            evidence="HTTP 403 — Container found",
                        )
                except requests.RequestException:
                    pass

    def _test_management_api(self):
        console.print("  🔍 Testing Azure Management API...", style="dim red")

        url = (f"https://management.azure.com/subscriptions/"
               f"{self.subscription_id}/resourceGroups?api-version=2021-04-01")
        try:
            r = self.session.get(url, timeout=5)
            if r.status_code == 200:
                self._add(
                    resource="Azure Management API",
                    issue="Azure Management API accessible without auth token",
                    severity="CRITICAL",
                    url=url,
                    evidence="HTTP 200 — Resource groups exposed",
                )
        except requests.RequestException:
            pass

    def _test_public_functions(self):
        console.print("  🔍 Testing public Azure Functions...", style="dim red")

        sub_short  = self.subscription_id.replace("-","")[:8]
        func_names = ["api", "webhook", "process", "handler", "public"]
        regions    = ["eastus", "westeurope", "eastasia"]

        for region in regions:
            for func in func_names:
                url = f"https://{sub_short}-{func}.azurewebsites.net/api/{func}"
                try:
                    r = self.session.get(url, timeout=5)
                    if r.status_code in (200, 400, 405):
                        self._add(
                            resource=f"Azure Function: {func}",
                            issue="Azure Function accessible without function key",
                            severity="HIGH",
                            url=url,
                            evidence=f"HTTP {r.status_code}",
                        )
                except requests.RequestException:
                    pass

    def _test_app_service(self):
        console.print("  🔍 Testing public App Services...", style="dim red")

        sub_short = self.subscription_id.replace("-","")[:8]
        names     = ["api", "app", "web", "service", "backend"]

        for name in names:
            url = f"https://{sub_short}-{name}.azurewebsites.net"
            try:
                r = self.session.get(url, timeout=5)
                if r.status_code == 200:
                    self._add(
                        resource=f"Azure App Service: {name}",
                        issue="App Service publicly accessible — verify auth",
                        severity="MEDIUM",
                        url=url,
                        evidence=f"HTTP 200 — App accessible without auth",
                    )
            except requests.RequestException:
                pass

    def _test_keyvault_exposure(self):
        console.print("  🔍 Testing Azure Key Vault exposure...", style="dim red")

        sub_short = self.subscription_id.replace("-","")[:8]
        vaults    = [f"{sub_short}-vault", f"{sub_short}-kv", f"{sub_short}-keys"]

        for vault in vaults:
            url = f"https://{vault}.vault.azure.net/secrets?api-version=7.3"
            try:
                r = self.session.get(url, timeout=5)
                if r.status_code == 200:
                    self._add(
                        resource=f"Azure Key Vault: {vault}",
                        issue="Key Vault accessible without authentication — secrets exposed",
                        severity="CRITICAL",
                        url=url,
                        evidence="HTTP 200 — Vault accessible",
                    )
            except requests.RequestException:
                pass

    def _add(self, resource, issue, severity, url, evidence):
        if severity not in ("INFO",):
            self.findings.append({
                "cloud": "Azure", "resource": resource,
                "issue": issue, "severity": severity,
                "url": url, "evidence": evidence,
            })

    def _display_results(self):
        if not self.findings:
            console.print("\n  ✅ No unauthenticated Azure access found!\n", style="bold green")
            return
        _print_table("Azure", self.subscription_id, self.findings)


# ══════════════════════════════════════════════════════════
#  ORACLE AUTH TESTER
# ══════════════════════════════════════════════════════════
class OracleAuthTester:
    def __init__(self, tenancy_id: str, region: str = "us-ashburn-1"):
        self.tenancy_id = tenancy_id
        self.region     = region
        self.findings   = []
        self.session    = requests.Session()
        self.session.headers.update({"User-Agent": "SkullMap-AuthTester/2.0"})

    def run(self) -> list:
        console.print(f"\n  💀 Oracle Auth Test — [{self.tenancy_id[:20]}...]\n", style="bold red")

        self._test_public_object_storage()
        self._test_api_gateway()
        self._test_identity_api()

        self._display_results()
        return self.findings

    def _test_public_object_storage(self):
        console.print("  🔍 Testing Oracle Object Storage...", style="dim red")

        namespace_hints = [self.tenancy_id[:10], "public", "assets"]
        buckets         = ["public", "backup", "static", "data", "media", "assets"]

        for ns in namespace_hints:
            for bucket in buckets:
                url = (f"https://objectstorage.{self.region}.oraclecloud.com"
                       f"/n/{ns}/b/{bucket}/o")
                try:
                    r = self.session.get(url, timeout=5)
                    if r.status_code == 200:
                        self._add(
                            resource=f"OCI Bucket: {ns}/{bucket}",
                            issue="Oracle Object Storage publicly accessible",
                            severity="CRITICAL",
                            url=url,
                            evidence=f"HTTP 200 — Objects listed without auth",
                        )
                    elif r.status_code == 403:
                        self._add(
                            resource=f"OCI Bucket: {ns}/{bucket}",
                            issue="OCI bucket exists — verify public access policy",
                            severity="MEDIUM",
                            url=url,
                            evidence="HTTP 403 — Bucket confirmed",
                        )
                except requests.RequestException:
                    pass

    def _test_api_gateway(self):
        console.print("  🔍 Testing Oracle API Gateway...", style="dim red")

        url = f"https://g{self.tenancy_id[:6]}.apigateway.{self.region}.oci.customer-oci.com"
        paths = ["/api", "/v1", "/health", "/status"]

        for path in paths:
            try:
                r = self.session.get(url + path, timeout=5)
                if r.status_code in (200, 400):
                    self._add(
                        resource=f"OCI API Gateway{path}",
                        issue="Oracle API Gateway endpoint responds without auth",
                        severity="HIGH",
                        url=url + path,
                        evidence=f"HTTP {r.status_code}",
                    )
            except requests.RequestException:
                pass

    def _test_identity_api(self):
        console.print("  🔍 Testing Oracle Identity API...", style="dim red")

        url = f"https://identity.{self.region}.oraclecloud.com/20160918/tenancies/{self.tenancy_id}"
        try:
            r = self.session.get(url, timeout=5)
            if r.status_code == 200:
                self._add(
                    resource="OCI Identity API",
                    issue="Oracle Identity API accessible without credentials",
                    severity="HIGH",
                    url=url,
                    evidence="HTTP 200 — Tenancy info exposed",
                )
        except requests.RequestException:
            pass

    def _add(self, resource, issue, severity, url, evidence):
        if severity not in ("INFO",):
            self.findings.append({
                "cloud": "Oracle", "resource": resource,
                "issue": issue, "severity": severity,
                "url": url, "evidence": evidence,
            })

    def _display_results(self):
        if not self.findings:
            console.print("\n  ✅ No unauthenticated Oracle access found!\n", style="bold green")
            return
        _print_table("Oracle", self.tenancy_id[:20], self.findings)


# ══════════════════════════════════════════════════════════
#  MAIN AUTH TESTER (All Clouds)
# ══════════════════════════════════════════════════════════
class MultiCloudAuthTester:
    def __init__(self):
        self.all_findings = []

    def run_gcp(self, project_id: str):
        from cli.scanner.gcp_auth_test import GCPAuthTester
        findings = GCPAuthTester(project_id).run()
        self.all_findings.extend(findings)

    def run_aws(self, region: str, account_id: str = None):
        from cli.scanner.aws_auth_test import AWSAuthTester
        findings = AWSAuthTester(region, account_id).run()
        self.all_findings.extend(findings)

    def run_azure(self, subscription_id: str):
        findings = AzureAuthTester(subscription_id).run()
        self.all_findings.extend(findings)

    def run_oracle(self, tenancy_id: str, region: str = "us-ashburn-1"):
        findings = OracleAuthTester(tenancy_id, region).run()
        self.all_findings.extend(findings)

    def display_summary(self):
        if not self.all_findings:
            console.print(
                "\n  ✅ No unauthenticated access found across all clouds!\n",
                style="bold green"
            )
            return

        critical = sum(1 for f in self.all_findings if f["severity"] == "CRITICAL")
        high     = sum(1 for f in self.all_findings if f["severity"] == "HIGH")
        medium   = sum(1 for f in self.all_findings if f["severity"] == "MEDIUM")

        console.print(Panel(
            f"[bold red]TOTAL UNAUTHENTICATED ACCESS ISSUES[/bold red]\n\n"
            f"  🔴 CRITICAL : {critical}\n"
            f"  🟠 HIGH     : {high}\n"
            f"  🟡 MEDIUM   : {medium}\n"
            f"  ─────────────────\n"
            f"  Total       : {len(self.all_findings)}\n\n"
            f"  [dim]These resources are accessible WITHOUT any credentials.[/dim]",
            title="💀 SkullMap Auth Test Summary",
            border_style="red",
        ))

        # Save report
        self._save_report()

    def _save_report(self):
        import json
        from pathlib import Path

        Path("reports").mkdir(exist_ok=True)
        ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"reports/auth_test_{ts}.json"

        with open(filename, "w") as f:
            json.dump({
                "timestamp": ts,
                "total":     len(self.all_findings),
                "findings":  self.all_findings,
            }, f, indent=2)

        console.print(f"\n  ✓ Auth test report saved: {filename}\n", style="bold green")


# ── Shared display helper ──────────────────────────────────────────────
def _print_table(cloud: str, target: str, findings: list):
    sev_color = {"CRITICAL": "bold red", "HIGH": "bold orange1", "MEDIUM": "bold yellow"}

    table = Table(
        title=f"💀 {cloud} Unauthenticated Access — {target}",
        box=box.DOUBLE_EDGE, border_style="red", show_lines=True,
    )
    table.add_column("Severity", width=10)
    table.add_column("Resource", width=28)
    table.add_column("Issue",    width=42)
    table.add_column("Evidence", width=38)

    for f in sorted(findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM"].index(x["severity"]) if x["severity"] in ["CRITICAL","HIGH","MEDIUM"] else 99):
        color = sev_color.get(f["severity"], "white")
        table.add_row(
            f"[{color}]{f['severity']}[/{color}]",
            f["resource"], f["issue"], f["evidence"][:55],
        )

    console.print(table)
    console.print(
        f"\n  ⚠  {len(findings)} issues found in {cloud}!\n",
        style="bold red"
    )
