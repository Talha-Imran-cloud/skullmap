import os
import re
import json
import requests
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# Known malicious/suspicious packages
SUSPICIOUS_PACKAGES = {
    "npm": [
        "event-stream",
        "flatmap-stream",
        "node-currency",
        "discord-lofy",
        "loads-of-monkeys",
    ],
    "pypi": [
        "colourama",
        "urllib-parse",
        "requesfs",
        "python-sqlite",
        "py-jwt",
    ]
}

# Secret patterns to detect in code
# NOTE: patterns that look for a "keyword near a quoted value" require an
# assignment-like operator (`=` or `:`) directly before the quote. This
# avoids matching the keyword when it just appears nearby in unrelated code
# (e.g. a list item "Secrets", or a variable/method call like `secret.get(...)`).
SECRET_PATTERNS = {
    "AWS Access Key":        r"AKIA[0-9A-Z]{16}",
    "AWS Secret Key":        r"(?i)aws.{0,20}secret[a-z_]*\s*[:=]\s*['\"][0-9a-zA-Z/+]{40}['\"]",
    "GCP API Key":           r"AIza[0-9A-Za-z\\-_]{35}",
    "GCP Service Account":   r"\"type\":\s*\"service_account\"",
    "Azure Client Secret":   r"(?i)azure.{0,20}secret[a-z_]*\s*[:=]\s*['\"][0-9a-zA-Z]{32,}['\"]",
    "Generic API Key":       r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"][0-9a-zA-Z]{20,}['\"]",
    "Generic Secret":        r"(?i)(secret|password|passwd|pwd)\s*[:=]\s*['\"][0-9a-zA-Z!@#$]{8,}['\"]",
    "Private Key":           r"-----BEGIN (RSA |EC )?PRIVATE KEY-----",
    "GitHub Token":          r"ghp_[0-9a-zA-Z]{36}",
    "Slack Token":           r"xox[baprs]-[0-9a-zA-Z]{10,}",
    "Stripe Key":            r"sk_live_[0-9a-zA-Z]{24}",
}

# Well-known placeholder/example markers. Real secrets never contain these
# words, but docs/sample code/tests commonly use them (e.g. AWS's own
# published example key is literally "AKIAIOSFODNN7EXAMPLE"). Any match
# containing one of these (case-insensitive) is a false positive, not a
# real exposed secret.
PLACEHOLDER_MARKERS = [
    "example", "placeholder", "dummy", "changeme", "your_key",
    "your-key", "yourkey", "xxxxxxxx", "sample", "fake", "test_key",
    "testkey", "1234567890", "abcdefgh", "insert_key_here",
]

def _looks_like_placeholder(matched_text):
    """Return True if the matched snippet is an obvious example/placeholder
    value rather than a real secret."""
    lowered = matched_text.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


# Dangerous GitHub Actions patterns
DANGEROUS_ACTIONS = [
    "actions/checkout@v1",
    "pull_request_target",
    "workflow_dispatch",
]

class SupplyChainDetector:
    def __init__(self, project_path="."):
        self.project_path = project_path
        self.findings     = []

    # ─────────────────────────────────────────────
    #  1. SCAN FILES FOR SECRETS
    # ─────────────────────────────────────────────
    def scan_files_for_secrets(self):
        console.print("\n[yellow]💀 Scanning files for exposed secrets...[/yellow]")

        scan_extensions = [
            ".py", ".js", ".ts", ".json", ".yaml", ".yml",
            ".env", ".config", ".tf", ".sh", ".bash",
            ".txt", ".md", ".xml", ".properties"
        ]

        skip_dirs = [
            ".git", "node_modules", "__pycache__",
            ".venv", "venv", "dist", "build"
        ]

        files_scanned = 0

        for root, dirs, files in os.walk(self.project_path):
            # Skip unwanted directories
            dirs[:] = [
                d for d in dirs
                if d not in skip_dirs
            ]

            for file in files:
                ext = os.path.splitext(file)[1].lower()
                if ext not in scan_extensions:
                    continue

                filepath = os.path.join(root, file)
                files_scanned += 1

                try:
                    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()

                    for secret_name, pattern in SECRET_PATTERNS.items():
                        raw_matches = list(re.finditer(pattern, content))
                        # Drop matches that are just example/placeholder values
                        matches = [
                            m for m in raw_matches
                            if not _looks_like_placeholder(m.group(0))
                        ]
                        if matches:
                            finding = {
                                "type":    "SUPPLY_CHAIN_SECRET_EXPOSED",
                                "severity": "CRITICAL",
                                "resource": filepath,
                                "detail": (
                                    f"{secret_name} found in "
                                    f"{os.path.basename(filepath)}"
                                ),
                                "chain_potential": True,
                                "cloud": "supply_chain",
                                "secret_type": secret_name,
                                "match_count": len(matches),
                            }
                            self.findings.append(finding)
                            console.print(
                                f"  [red]🔴 CRITICAL: {secret_name} "
                                f"→ {os.path.basename(filepath)}[/red]"
                            )

                except Exception:
                    pass

        console.print(
            f"  [green]✓ Scanned {files_scanned} files[/green]"
        )

    # ─────────────────────────────────────────────
    #  2. SCAN GITHUB ACTIONS
    # ─────────────────────────────────────────────
    def scan_github_actions(self):
        console.print("\n[yellow]💀 Scanning GitHub Actions workflows...[/yellow]")

        workflows_dir = os.path.join(
            self.project_path, ".github", "workflows"
        )

        if not os.path.exists(workflows_dir):
            console.print(
                "  [dim]No GitHub Actions workflows found[/dim]"
            )
            return

        workflow_files = [
            f for f in os.listdir(workflows_dir)
            if f.endswith((".yml", ".yaml"))
        ]

        for wf_file in workflow_files:
            filepath = os.path.join(workflows_dir, wf_file)

            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    content = f.read()

                # Check for dangerous patterns
                for pattern in DANGEROUS_ACTIONS:
                    if pattern in content:
                        finding = {
                            "type":    "SUPPLY_CHAIN_DANGEROUS_ACTION",
                            "severity": "HIGH",
                            "resource": wf_file,
                            "detail": (
                                f"Workflow '{wf_file}' uses "
                                f"dangerous pattern: {pattern}"
                            ),
                            "chain_potential": True,
                            "cloud": "supply_chain",
                        }
                        self.findings.append(finding)
                        console.print(
                            f"  [orange3]🟠 HIGH: Dangerous pattern "
                            f"'{pattern}' → {wf_file}[/orange3]"
                        )

                # Check for secrets in env
                secret_matches = re.findall(
                    r"(?i)(password|secret|key|token):\s*['\"]?([^'\"\n]{8,})['\"]?",
                    content
                )
                for match in secret_matches:
                    if "${{" not in match[1]:  # Not a GitHub secret reference
                        finding = {
                            "type":    "SUPPLY_CHAIN_HARDCODED_SECRET",
                            "severity": "CRITICAL",
                            "resource": wf_file,
                            "detail": (
                                f"Hardcoded {match[0]} found "
                                f"in workflow '{wf_file}'"
                            ),
                            "chain_potential": True,
                            "cloud": "supply_chain",
                        }
                        self.findings.append(finding)
                        console.print(
                            f"  [red]🔴 CRITICAL: Hardcoded secret "
                            f"in {wf_file}[/red]"
                        )

            except Exception as e:
                console.print(f"  [red]✗ Error reading {wf_file}: {e}[/red]")

        console.print(
            f"  [green]✓ Scanned {len(workflow_files)} workflow files[/green]"
        )

    # ─────────────────────────────────────────────
    #  3. SCAN PACKAGE FILES
    # ─────────────────────────────────────────────
    def scan_packages(self):
        console.print("\n[yellow]💀 Scanning package dependencies...[/yellow]")

        # Check requirements.txt
        req_file = os.path.join(self.project_path, "requirements.txt")
        if os.path.exists(req_file):
            with open(req_file, "r") as f:
                packages = f.read().splitlines()

            for pkg in packages:
                pkg_name = pkg.split("==")[0].split(">=")[0].strip().lower()
                if pkg_name in SUSPICIOUS_PACKAGES["pypi"]:
                    finding = {
                        "type":    "SUPPLY_CHAIN_MALICIOUS_PACKAGE",
                        "severity": "CRITICAL",
                        "resource": f"requirements.txt → {pkg_name}",
                        "detail": (
                            f"Suspicious PyPI package detected: {pkg_name}"
                        ),
                        "chain_potential": True,
                        "cloud": "supply_chain",
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [red]🔴 CRITICAL: Suspicious package → {pkg_name}[/red]"
                    )

        # Check package.json
        pkg_json = os.path.join(self.project_path, "package.json")
        if os.path.exists(pkg_json):
            try:
                with open(pkg_json, "r") as f:
                    data = json.load(f)

                all_deps = {}
                all_deps.update(data.get("dependencies", {}))
                all_deps.update(data.get("devDependencies", {}))

                for pkg_name in all_deps:
                    if pkg_name.lower() in SUSPICIOUS_PACKAGES["npm"]:
                        finding = {
                            "type":    "SUPPLY_CHAIN_MALICIOUS_NPM",
                            "severity": "CRITICAL",
                            "resource": f"package.json → {pkg_name}",
                            "detail": (
                                f"Suspicious npm package detected: {pkg_name}"
                            ),
                            "chain_potential": True,
                            "cloud": "supply_chain",
                        }
                        self.findings.append(finding)
                        console.print(
                            f"  [red]🔴 CRITICAL: Suspicious npm package "
                            f"→ {pkg_name}[/red]"
                        )

            except Exception:
                pass

        console.print("  [green]✓ Package scan complete[/green]")

    # ─────────────────────────────────────────────
    #  4. SCAN TERRAFORM / IaC FILES
    # ─────────────────────────────────────────────
    def scan_iac_files(self):
        console.print("\n[yellow]💀 Scanning IaC files (Terraform/CloudFormation)...[/yellow]")

        iac_extensions = [".tf", ".tfvars", ".json", ".yaml", ".yml"]
        iac_found = 0

        for root, dirs, files in os.walk(self.project_path):
            dirs[:] = [d for d in dirs if d not in [".git", "node_modules"]]

            for file in files:
                ext = os.path.splitext(file)[1].lower()
                if ext not in iac_extensions:
                    continue

                filepath = os.path.join(root, file)

                try:
                    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()

                    # Check for hardcoded credentials in IaC
                    iac_patterns = {
                        "Hardcoded password": r"(?i)password\s*=\s*['\"][^'\"${}]{6,}['\"]",
                        "Hardcoded access key": r"AKIA[0-9A-Z]{16}",
                        "Public S3 bucket": r"acl\s*=\s*['\"]public-read['\"]",
                        "Open security group": r"cidr_blocks\s*=\s*\[.*0\.0\.0\.0/0.*\]",
                    }

                    for issue_name, pattern in iac_patterns.items():
                        if re.search(pattern, content):
                            iac_found += 1
                            severity = "CRITICAL" if "key" in issue_name.lower() or "password" in issue_name.lower() else "HIGH"
                            finding  = {
                                "type":    "SUPPLY_CHAIN_IAC_MISCONFIGURATION",
                                "severity": severity,
                                "resource": os.path.basename(filepath),
                                "detail": (
                                    f"{issue_name} found in "
                                    f"{os.path.basename(filepath)}"
                                ),
                                "chain_potential": True,
                                "cloud": "supply_chain",
                            }
                            self.findings.append(finding)
                            color = "red" if severity == "CRITICAL" else "orange3"
                            emoji = "🔴" if severity == "CRITICAL" else "🟠"
                            console.print(
                                f"  [{color}]{emoji} {severity}: "
                                f"{issue_name} → "
                                f"{os.path.basename(filepath)}[/{color}]"
                            )

                except Exception:
                    pass

        console.print(
            f"  [green]✓ IaC scan complete — {iac_found} issues found[/green]"
        )

    # ─────────────────────────────────────────────
    #  FULL SCAN
    # ─────────────────────────────────────────────
    def run_full_scan(self):
        console.print(Panel.fit(
            "[bold red]💀 SkullMap Supply Chain Detector[/bold red]\n"
            f"[white]Path: {self.project_path}[/white]\n"
            "[dim]Scanning: Secrets | Actions | Packages | IaC[/dim]",
            border_style="red"
        ))

        self.scan_files_for_secrets()
        self.scan_github_actions()
        self.scan_packages()
        self.scan_iac_files()

        self._show_results()
        return self.findings

    def _show_results(self):
        if not self.findings:
            console.print(
                "\n[green]✓ No supply chain issues found![/green]"
            )
            return

        table = Table(
            title="💀 Supply Chain Findings",
            border_style="red"
        )
        table.add_column("Severity",  style="bold", width=10)
        table.add_column("Type",                    width=30)
        table.add_column("Resource",                width=30)
        table.add_column("Chain Risk",              width=10)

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
                f["resource"][:28],
                "[red]YES 🔗[/red]" if f["chain_potential"] else "[green]NO[/green]"
            )

        console.print(table)
        console.print(
            f"\n[bold]Supply chain findings: {len(self.findings)}[/bold]"
        )
        chain_risks = [f for f in self.findings if f["chain_potential"]]
        console.print(f"[red]Chain-exploitable: {len(chain_risks)}[/red]")