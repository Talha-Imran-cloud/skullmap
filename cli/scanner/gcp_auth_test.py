"""
SkullMap — GCP Unauthenticated Access Tester
Checks GCP resources that are accessible WITHOUT any credentials.
"""

import requests
from rich.console import Console
from rich.table   import Table
from rich         import box

console = Console()

class GCPAuthTester:
    def __init__(self, project_id: str):
        self.project_id = project_id
        self.findings   = []
        self.session    = requests.Session()
        self.session.headers.update({"User-Agent": "SkullMap-AuthTester/2.0"})

    # ── Public entry point ─────────────────────────────────────────────
    def run(self) -> list:
        console.print(f"\n  💀 GCP Auth Test — [{self.project_id}]\n", style="bold red")

        self._test_public_buckets()
        self._test_unauthenticated_apis()
        self._test_cloud_functions()
        self._test_cloud_run()
        self._test_firebase_db()
        self._test_metadata_server()
        self._test_exposed_service_account_keys()

        self._display_results()
        return self.findings

    # ── Test 1: Public GCS Buckets ─────────────────────────────────────
    def _test_public_buckets(self):
        console.print("  🔍 Testing public GCS buckets...", style="dim red")

        # Common bucket naming patterns
        patterns = [
            self.project_id,
            f"{self.project_id}-backup",
            f"{self.project_id}-public",
            f"{self.project_id}-static",
            f"{self.project_id}-assets",
            f"{self.project_id}-data",
            f"{self.project_id}-prod",
            f"{self.project_id}-dev",
            f"{self.project_id}-logs",
            f"{self.project_id}-uploads",
        ]

        for bucket in patterns:
            urls = [
                f"https://storage.googleapis.com/{bucket}",
                f"https://{bucket}.storage.googleapis.com",
                f"https://storage.googleapis.com/storage/v1/b/{bucket}/o",
            ]
            for url in urls:
                try:
                    r = self.session.get(url, timeout=5)
                    if r.status_code == 200:
                        self._add(
                            cloud="GCP",
                            resource=f"gs://{bucket}",
                            issue="Public bucket — readable WITHOUT credentials",
                            severity="CRITICAL",
                            url=url,
                            evidence=f"HTTP {r.status_code} — No auth required",
                        )
                        break
                    elif r.status_code == 403:
                        # Bucket exists but private — note it
                        self._add(
                            cloud="GCP",
                            resource=f"gs://{bucket}",
                            issue="Bucket exists (private) — enumerate for misconfig",
                            severity="INFO",
                            url=url,
                            evidence=f"HTTP {r.status_code} — Bucket exists",
                        )
                        break
                except requests.RequestException:
                    pass

    # ── Test 2: Unauthenticated GCP APIs ──────────────────────────────
    def _test_unauthenticated_apis(self):
        console.print("  🔍 Testing unauthenticated GCP APIs...", style="dim red")

        endpoints = [
            # Cloud Resource Manager
            (f"https://cloudresourcemanager.googleapis.com/v1/projects/{self.project_id}",
             "Cloud Resource Manager API", "Project metadata exposed"),
            # App Engine
            (f"https://appengine.googleapis.com/v1/apps/{self.project_id}",
             "App Engine API", "App Engine config exposed"),
            # Compute metadata (if running inside GCP)
            ("http://metadata.google.internal/computeMetadata/v1/",
             "GCP Metadata Server", "Internal metadata accessible"),
        ]

        for url, service, desc in endpoints:
            try:
                r = self.session.get(url, timeout=5)
                if r.status_code == 200:
                    self._add(
                        cloud="GCP",
                        resource=service,
                        issue=f"{desc} without authentication",
                        severity="HIGH",
                        url=url,
                        evidence=f"HTTP {r.status_code} — Unauthenticated access",
                    )
            except requests.RequestException:
                pass

    # ── Test 3: Cloud Functions ────────────────────────────────────────
    def _test_cloud_functions(self):
        console.print("  🔍 Testing unauthenticated Cloud Functions...", style="dim red")

        regions = ["us-central1", "us-east1", "europe-west1", "asia-east1"]
        func_names = ["api", "webhook", "handler", "process", "upload",
                      "auth", "login", "data", "public", "test"]

        for region in regions:
            for func in func_names:
                url = (f"https://{region}-{self.project_id}"
                       f".cloudfunctions.net/{func}")
                try:
                    r = self.session.get(url, timeout=5)
                    if r.status_code in (200, 400, 405):
                        self._add(
                            cloud="GCP",
                            resource=f"Cloud Function: {func} ({region})",
                            issue="Cloud Function accessible without authentication",
                            severity="HIGH",
                            url=url,
                            evidence=f"HTTP {r.status_code} — Function responds unauthenticated",
                        )
                except requests.RequestException:
                    pass

    # ── Test 4: Cloud Run ─────────────────────────────────────────────
    def _test_cloud_run(self):
        console.print("  🔍 Testing public Cloud Run services...", style="dim red")

        regions = ["us-central1", "us-east1", "europe-west1"]
        services = ["api", "app", "service", "backend", "frontend", "web"]

        for region in regions:
            for svc in services:
                url = f"https://{svc}-{self.project_id[:10]}-uc.a.run.app"
                try:
                    r = self.session.get(url, timeout=5)
                    if r.status_code in (200, 400, 404):
                        if r.status_code != 404:
                            self._add(
                                cloud="GCP",
                                resource=f"Cloud Run: {svc} ({region})",
                                issue="Cloud Run service publicly accessible",
                                severity="MEDIUM",
                                url=url,
                                evidence=f"HTTP {r.status_code}",
                            )
                except requests.RequestException:
                    pass

    # ── Test 5: Firebase Realtime DB ──────────────────────────────────
    def _test_firebase_db(self):
        console.print("  🔍 Testing Firebase Realtime Database...", style="dim red")

        urls = [
            f"https://{self.project_id}-default-rtdb.firebaseio.com/.json",
            f"https://{self.project_id}.firebaseio.com/.json",
        ]

        for url in urls:
            try:
                r = self.session.get(url, timeout=5)
                if r.status_code == 200:
                    self._add(
                        cloud="GCP",
                        resource="Firebase Realtime Database",
                        issue="Firebase DB readable without authentication",
                        severity="CRITICAL",
                        url=url,
                        evidence=f"HTTP {r.status_code} — Data exposed: {r.text[:100]}",
                    )
                elif r.status_code == 401:
                    self._add(
                        cloud="GCP",
                        resource="Firebase Realtime Database",
                        issue="Firebase DB exists — auth required (check rules)",
                        severity="INFO",
                        url=url,
                        evidence="HTTP 401 — DB found, check security rules",
                    )
            except requests.RequestException:
                pass

    # ── Test 6: Metadata Server ───────────────────────────────────────
    def _test_metadata_server(self):
        console.print("  🔍 Testing GCP metadata server exposure...", style="dim red")

        endpoints = [
            ("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
             "Service Account Token"),
            ("http://169.254.169.254/computeMetadata/v1/instance/service-accounts/",
             "Service Accounts List"),
        ]

        for url, desc in endpoints:
            try:
                r = self.session.get(
                    url,
                    headers={"Metadata-Flavor": "Google"},
                    timeout=3
                )
                if r.status_code == 200:
                    self._add(
                        cloud="GCP",
                        resource="GCP Metadata Server",
                        issue=f"{desc} accessible — SSRF risk",
                        severity="CRITICAL",
                        url=url,
                        evidence=f"HTTP {r.status_code} — Internal metadata reachable",
                    )
            except requests.RequestException:
                pass

    # ── Test 7: Exposed Service Account Key Files ─────────────────────
    def _test_exposed_service_account_keys(self):
        console.print("  🔍 Testing for exposed service account key files...", style="dim red")

        # Check common public hosting patterns
        patterns = [
            f"https://storage.googleapis.com/{self.project_id}/gcp-key.json",
            f"https://storage.googleapis.com/{self.project_id}-backup/credentials.json",
            f"https://storage.googleapis.com/{self.project_id}-public/service-account.json",
        ]

        for url in patterns:
            try:
                r = self.session.get(url, timeout=5)
                if r.status_code == 200 and "private_key" in r.text:
                    self._add(
                        cloud="GCP",
                        resource="Service Account Key File",
                        issue="Service account private key PUBLICLY EXPOSED",
                        severity="CRITICAL",
                        url=url,
                        evidence="Private key found in public storage",
                    )
            except requests.RequestException:
                pass

    # ── Helpers ───────────────────────────────────────────────────────
    def _add(self, cloud, resource, issue, severity, url, evidence):
        if severity != "INFO":
            self.findings.append({
                "cloud":    cloud,
                "resource": resource,
                "issue":    issue,
                "severity": severity,
                "url":      url,
                "evidence": evidence,
            })

    def _display_results(self):
        if not self.findings:
            console.print(
                "\n  ✅ No unauthenticated access found for GCP project!\n",
                style="bold green"
            )
            return

        sev_color = {"CRITICAL": "bold red", "HIGH": "bold orange1", "MEDIUM": "bold yellow"}

        table = Table(
            title=f"💀 GCP Unauthenticated Access — {self.project_id}",
            box=box.DOUBLE_EDGE,
            border_style="red",
            show_lines=True,
        )
        table.add_column("Severity", style="bold red",    width=10)
        table.add_column("Resource",                       width=30)
        table.add_column("Issue",                          width=45)
        table.add_column("Evidence",                       width=40)

        for f in sorted(self.findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM"].index(x["severity"]) if x["severity"] in ["CRITICAL","HIGH","MEDIUM"] else 99):
            color = sev_color.get(f["severity"], "white")
            table.add_row(
                f"[{color}]{f['severity']}[/{color}]",
                f["resource"],
                f["issue"],
                f["evidence"][:60],
            )

        console.print(table)
        console.print(
            f"\n  ⚠  {len(self.findings)} unauthenticated access issues found!\n",
            style="bold red"
        )
