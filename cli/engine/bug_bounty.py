from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# CVSS Base Scores
CVSS_SCORES = {
    "PUBLIC_BUCKET":              {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "OVERPRIVILEGED_IAM":         {"score": 9.1, "vector": "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"},
    "UNAUTHENTICATED_FUNCTION":   {"score": 8.6, "vector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:L"},
    "AWS_PUBLIC_S3":              {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "AWS_OVERPRIVILEGED_IAM":     {"score": 9.1, "vector": "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"},
    "AWS_ROOT_ACCESS_KEY":        {"score": 10.0,"vector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
    "AWS_OPEN_SECURITY_GROUP":    {"score": 8.2, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"},
    "AZURE_PUBLIC_STORAGE":       {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "AZURE_OVERPRIVILEGED_RBAC":  {"score": 9.1, "vector": "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"},
    "AZURE_PUBLIC_KEYVAULT":      {"score": 9.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L"},
    "OCI_PUBLIC_BUCKET":          {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "OCI_DANGEROUS_POLICY":       {"score": 9.1, "vector": "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"},
    "K8S_OPEN_DASHBOARD":         {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
    "K8S_PRIVILEGED_POD":         {"score": 9.0, "vector": "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"},
    "SUPPLY_CHAIN_SECRET_EXPOSED":{"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
}

# Bounty estimates per CVSS score
BOUNTY_RANGES = {
    (9.0, 10.0): (15000, 25000, "Critical"),
    (7.0,  9.0): (5000,  15000, "High"),
    (4.0,  7.0): (1000,   5000, "Medium"),
    (0.0,  4.0): (100,    1000, "Low"),
}

# HackerOne / Bugcrowd severity mapping
PLATFORM_SEVERITY = {
    "Critical": {"hackerone": "critical", "bugcrowd": "P1"},
    "High":     {"hackerone": "high",     "bugcrowd": "P2"},
    "Medium":   {"hackerone": "medium",   "bugcrowd": "P3"},
    "Low":      {"hackerone": "low",      "bugcrowd": "P4"},
}

class BugBountyMode:
    def __init__(self, chains, findings, target="target-company"):
        self.chains   = chains
        self.findings = findings
        self.target   = target
        self.reports  = []

    def _get_cvss(self, finding_type):
        return CVSS_SCORES.get(
            finding_type,
            {"score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"}
        )

    def _get_bounty_range(self, cvss_score):
        for (low, high), (min_b, max_b, severity) in BOUNTY_RANGES.items():
            if low <= cvss_score <= high:
                return min_b, max_b, severity
        return 100, 500, "Low"

    def _generate_poc(self, chain, finding):
        poc_templates = {
            "PUBLIC_BUCKET": f"""
## Proof of Concept — Public Storage Bucket

### Steps to Reproduce:
1. Navigate to: https://storage.googleapis.com/{finding['resource']}/
2. Or run: `gsutil ls gs://{finding['resource']}/`
3. Files are accessible without authentication

### Impact:
- Unauthorized access to all stored data
- Potential credential exposure
- Data exfiltration possible

### Evidence:
```bash
curl https://storage.googleapis.com/{finding['resource']}/
# Returns: List of all files (no auth required)
```
""",
            "AWS_PUBLIC_S3": f"""
## Proof of Concept — Public S3 Bucket

### Steps to Reproduce:
1. Run: `aws s3 ls s3://{finding['resource']} --no-sign-request`
2. Or navigate to: https://{finding['resource']}.s3.amazonaws.com/

### Impact:
- Public read access to all bucket contents
- Sensitive data exposure risk
- Potential credential leakage

### Evidence:
```bash
aws s3 ls s3://{finding['resource']} --no-sign-request
# Returns: List of files without authentication
```
""",
            "K8S_OPEN_DASHBOARD": f"""
## Proof of Concept — Exposed Kubernetes Dashboard

### Steps to Reproduce:
1. Access: http://[CLUSTER-IP]/api/v1/namespaces/kubernetes-dashboard/services/https:kubernetes-dashboard:/proxy/
2. Dashboard loads without authentication

### Impact:
- Full cluster visibility
- Pod deployment possible
- Secret extraction possible

### Evidence:
```bash
kubectl proxy &
curl http://localhost:8001/api/v1/namespaces/kubernetes-dashboard/services/
```
""",
        }

        finding_type = finding.get("type", "")
        for key in poc_templates:
            if key in finding_type:
                return poc_templates[key]

        # FIX: Closed the unterminated f-string (was missing closing """)
        return f"""
## Proof of Concept — {finding_type}

### Steps to Reproduce:
1. {finding.get('detail', 'See finding details')}
2. Verify access using appropriate cloud CLI tool
3. Confirm unauthorized access

### Impact:
- Security misconfiguration confirmed
- Potential for privilege escalation
- Attack chain possible

### Evidence:
```bash
# Use appropriate CLI tool to verify access
# Example: gcloud, aws, az, kubectl
```
"""

    def generate_report(self, finding):
        finding_type = finding.get("type", "UNKNOWN")
        resource     = finding.get("resource", "unknown-resource")
        cvss_info    = self._get_cvss(finding_type)
        cvss_score   = cvss_info["score"]
        cvss_vector  = cvss_info["vector"]
        min_b, max_b, severity = self._get_bounty_range(cvss_score)
        platform     = PLATFORM_SEVERITY.get(severity, {"hackerone": "low", "bugcrowd": "P4"})
        poc          = self._generate_poc(None, finding)

        report = {
            "title":        f"Security Misconfiguration: {finding_type} on {resource}",
            "severity":     severity,
            "cvss_score":   cvss_score,
            "cvss_vector":  cvss_vector,
            "bounty_range": f"${min_b:,} - ${max_b:,}",
            "hackerone":    platform["hackerone"],
            "bugcrowd":     platform["bugcrowd"],
            "poc":          poc,
            "finding":      finding,
            "timestamp":    datetime.now().isoformat(),
        }
        self.reports.append(report)
        return report

    def display_reports(self):
        if not self.reports:
            console.print("[yellow]No bug bounty reports generated.[/yellow]")
            return

        console.print(Panel(
            f"[bold red]BUG BOUNTY REPORTS — {self.target.upper()}[/bold red]\n"
            f"Total Findings: {len(self.reports)}",
            border_style="red"
        ))

        for i, report in enumerate(self.reports, 1):
            severity_color = {
                "Critical": "red",
                "High":     "orange3",
                "Medium":   "yellow",
                "Low":      "green",
            }.get(report["severity"], "white")

            table = Table(title=f"Finding #{i}: {report['title']}", border_style=severity_color)
            table.add_column("Field",  style="bold cyan", width=20)
            table.add_column("Value",  style="white")

            table.add_row("Severity",     f"[{severity_color}]{report['severity']}[/{severity_color}]")
            table.add_row("CVSS Score",   str(report["cvss_score"]))
            table.add_row("CVSS Vector",  report["cvss_vector"])
            table.add_row("Bounty Range", report["bounty_range"])
            table.add_row("HackerOne",    report["hackerone"])
            table.add_row("Bugcrowd",     report["bugcrowd"])
            table.add_row("Timestamp",    report["timestamp"])

            console.print(table)
            console.print(Panel(report["poc"], title="Proof of Concept", border_style="dim"))
            console.print()

    def run(self):
        if not self.findings:
            console.print("[yellow]No findings to report.[/yellow]")
            return

        for finding in self.findings:
            self.generate_report(finding)

        self.display_reports()
