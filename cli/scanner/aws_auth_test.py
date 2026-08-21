"""
SkullMap — AWS Unauthenticated Access Tester
Checks AWS resources accessible WITHOUT credentials.
"""

import requests
from rich.console import Console
from rich.table   import Table
from rich         import box

console = Console()

class AWSAuthTester:
    def __init__(self, region: str = "us-east-1", account_id: str = None):
        self.region     = region
        self.account_id = account_id or "unknown"
        self.findings   = []
        self.session    = requests.Session()
        self.session.headers.update({"User-Agent": "SkullMap-AuthTester/2.0"})

    def run(self) -> list:
        console.print(f"\n  💀 AWS Auth Test — Region: [{self.region}]\n", style="bold red")

        self._test_public_s3_buckets()
        self._test_ec2_metadata()
        self._test_public_api_gateway()
        self._test_cognito_misconfiguration()
        self._test_public_lambda_urls()
        self._test_exposed_env_variables()

        self._display_results()
        return self.findings

    # ── Test 1: Public S3 Buckets ──────────────────────────────────────
    def _test_public_s3_buckets(self):
        console.print("  🔍 Testing public S3 buckets...", style="dim red")

        # Common naming patterns
        target = self.account_id if self.account_id != "unknown" else "company"
        patterns = [
            target, f"{target}-backup", f"{target}-public",
            f"{target}-static", f"{target}-assets", f"{target}-data",
            f"{target}-prod", f"{target}-dev", f"{target}-logs",
            f"{target}-uploads", f"{target}-images", f"{target}-media",
        ]

        for bucket in patterns:
            urls = [
                f"https://{bucket}.s3.amazonaws.com",
                f"https://{bucket}.s3.{self.region}.amazonaws.com",
                f"https://s3.amazonaws.com/{bucket}",
            ]
            for url in urls:
                try:
                    r = self.session.get(url, timeout=5)
                    if r.status_code == 200:
                        self._add(
                            resource=f"s3://{bucket}",
                            issue="S3 bucket publicly readable — no auth required",
                            severity="CRITICAL",
                            url=url,
                            evidence=f"HTTP 200 — Bucket contents exposed",
                        )
                        break
                    elif r.status_code == 403:
                        self._add(
                            resource=f"s3://{bucket}",
                            issue="S3 bucket exists but access denied — check ACLs",
                            severity="INFO",
                            url=url,
                            evidence="HTTP 403 — Bucket confirmed, verify ACL",
                        )
                        break
                except requests.RequestException:
                    pass

    # ── Test 2: EC2 Instance Metadata ─────────────────────────────────
    def _test_ec2_metadata(self):
        console.print("  🔍 Testing EC2 metadata server (SSRF risk)...", style="dim red")

        endpoints = [
            ("http://169.254.169.254/latest/meta-data/",              "EC2 Metadata Root"),
            ("http://169.254.169.254/latest/meta-data/iam/",          "IAM Metadata"),
            ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", "IAM Credentials"),
            ("http://169.254.169.254/latest/user-data/",              "User Data (may have secrets)"),
        ]

        for url, desc in endpoints:
            try:
                r = self.session.get(url, timeout=3)
                if r.status_code == 200:
                    self._add(
                        resource=f"EC2 Metadata: {desc}",
                        issue="EC2 metadata accessible — SSRF / credential theft risk",
                        severity="CRITICAL",
                        url=url,
                        evidence=f"HTTP 200 — {r.text[:80]}",
                    )
            except requests.RequestException:
                pass

    # ── Test 3: Public API Gateway ─────────────────────────────────────
    def _test_public_api_gateway(self):
        console.print("  🔍 Testing public API Gateway endpoints...", style="dim red")

        # Common API patterns without auth
        common_paths = ["/api", "/v1", "/prod", "/dev", "/health",
                        "/status", "/users", "/admin", "/data"]

        if self.account_id != "unknown":
            base_urls = [
                f"https://*.execute-api.{self.region}.amazonaws.com",
            ]
            # We check known API IDs from account (demo check)
            for path in common_paths:
                url = f"https://api.{self.region}.amazonaws.com{path}"
                try:
                    r = self.session.get(url, timeout=5)
                    if r.status_code in (200, 400, 405):
                        self._add(
                            resource=f"API Gateway{path}",
                            issue="API Gateway endpoint responds without authentication",
                            severity="HIGH",
                            url=url,
                            evidence=f"HTTP {r.status_code}",
                        )
                except requests.RequestException:
                    pass

    # ── Test 4: Cognito Misconfiguration ──────────────────────────────
    def _test_cognito_misconfiguration(self):
        console.print("  🔍 Testing Cognito user pool misconfiguration...", style="dim red")

        # Check for self-registration enabled
        url = f"https://cognito-idp.{self.region}.amazonaws.com/"
        try:
            r = self.session.post(
                url,
                json={"AuthFlow": "USER_PASSWORD_AUTH"},
                headers={"X-Amz-Target": "AWSCognitoIdentityProviderService.SignUp"},
                timeout=5,
            )
            if r.status_code in (200, 400):
                body = r.text
                if "UserAlreadyExists" in body or "UsernameExists" in body:
                    self._add(
                        resource="AWS Cognito User Pool",
                        issue="Cognito self-registration enabled — anyone can create accounts",
                        severity="HIGH",
                        url=url,
                        evidence="Self-registration endpoint responds",
                    )
        except requests.RequestException:
            pass

    # ── Test 5: Public Lambda Function URLs ───────────────────────────
    def _test_public_lambda_urls(self):
        console.print("  🔍 Testing public Lambda function URLs...", style="dim red")

        # Lambda function URLs follow pattern:
        # https://<url-id>.lambda-url.<region>.on.aws
        # We check if any known functions are exposed
        common_names = ["api", "webhook", "handler", "process", "auth"]

        for name in common_names:
            # Attempt common patterns
            url = f"https://{name}.lambda-url.{self.region}.on.aws"
            try:
                r = self.session.get(url, timeout=5)
                if r.status_code in (200, 400, 405):
                    self._add(
                        resource=f"Lambda URL: {name}",
                        issue="Lambda function URL accessible without auth",
                        severity="HIGH",
                        url=url,
                        evidence=f"HTTP {r.status_code}",
                    )
            except requests.RequestException:
                pass

    # ── Test 6: Exposed .env / Credentials in S3 ──────────────────────
    def _test_exposed_env_variables(self):
        console.print("  🔍 Testing for exposed credentials in S3...", style="dim red")

        target = self.account_id if self.account_id != "unknown" else "company"
        sensitive_files = [
            ".env", ".env.prod", "credentials", "secrets.json",
            "config.json", "aws-credentials", ".aws/credentials",
        ]

        for bucket_name in [target, f"{target}-backup", f"{target}-public"]:
            for file in sensitive_files:
                url = f"https://{bucket_name}.s3.amazonaws.com/{file}"
                try:
                    r = self.session.get(url, timeout=5)
                    if r.status_code == 200:
                        self._add(
                            resource=f"s3://{bucket_name}/{file}",
                            issue=f"Sensitive file '{file}' publicly exposed in S3",
                            severity="CRITICAL",
                            url=url,
                            evidence=f"HTTP 200 — File accessible: {r.text[:60]}",
                        )
                except requests.RequestException:
                    pass

    # ── Helpers ───────────────────────────────────────────────────────
    def _add(self, resource, issue, severity, url, evidence):
        if severity != "INFO":
            self.findings.append({
                "cloud":    "AWS",
                "resource": resource,
                "issue":    issue,
                "severity": severity,
                "url":      url,
                "evidence": evidence,
            })

    def _display_results(self):
        if not self.findings:
            console.print(
                "\n  ✅ No unauthenticated access found for AWS!\n",
                style="bold green"
            )
            return

        sev_color = {"CRITICAL": "bold red", "HIGH": "bold orange1", "MEDIUM": "bold yellow"}

        table = Table(
            title=f"💀 AWS Unauthenticated Access — {self.region}",
            box=box.DOUBLE_EDGE, border_style="red", show_lines=True,
        )
        table.add_column("Severity", width=10)
        table.add_column("Resource", width=30)
        table.add_column("Issue",    width=45)
        table.add_column("Evidence", width=40)

        for f in sorted(self.findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM"].index(x["severity"]) if x["severity"] in ["CRITICAL","HIGH","MEDIUM"] else 99):
            color = sev_color.get(f["severity"], "white")
            table.add_row(
                f"[{color}]{f['severity']}[/{color}]",
                f["resource"], f["issue"], f["evidence"][:60],
            )

        console.print(table)
        console.print(
            f"\n  ⚠  {len(self.findings)} unauthenticated access issues found!\n",
            style="bold red"
        )
