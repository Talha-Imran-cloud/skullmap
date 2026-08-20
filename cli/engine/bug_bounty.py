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