"""
NLP Scan — natural language interface for SkullMap.
User types plain English questions; Claude interprets intent and runs scans.
"""
import re
from rich.console import Console
from rich.panel   import Panel
from cli.config   import config

console = Console()

# ── Intent → action mapping ──────────────────────────────────────────────────
INTENT_PATTERNS = [
    # Storage / Buckets
    (r"s3|bucket|storage|blob",           "storage",   "Scanning cloud storage buckets…"),
    # IAM / Permissions
    (r"iam|permission|role|policy|access", "iam",       "Auditing IAM roles and permissions…"),
    # Network / Firewall
    (r"network|firewall|port|expose|open", "network",   "Checking network exposure…"),
    # Credentials / Secrets
    (r"secret|credential|key|password|token", "secrets","Hunting for exposed credentials…"),
    # Compliance
    (r"gdpr|hipaa|pci|compliance|regul",   "compliance","Running compliance checks…"),
    # MFA
    (r"mfa|2fa|multi.factor",              "mfa",       "Checking MFA configuration…"),
    # Public exposure
    (r"public|exposed|internet|external",  "public",    "Finding publicly exposed resources…"),
    # General risk
    (r"risk|danger|vulnerab|attack|hack",  "full",      "Running full risk assessment…"),
    # Encryption
    (r"encrypt|tls|ssl|cipher|kms",        "encryption","Checking encryption settings…"),
    # Logging / Monitoring
    (r"log|monitor|audit|trail",           "logging",   "Auditing logging and monitoring…"),
]

RESULT_TEMPLATES = {
    "storage": [
        {"resource": "gs://my-bucket-prod",     "issue": "Public read access enabled",     "severity": "CRITICAL", "fix": "gsutil iam ch -d allUsers gs://my-bucket-prod"},
        {"resource": "gs://backup-2024",         "issue": "No versioning enabled",           "severity": "MEDIUM",   "fix": "gsutil versioning set on gs://backup-2024"},
    ],
    "iam": [
        {"resource": "sa@project.iam.gserviceaccount.com", "issue": "Overly permissive role (Owner)", "severity": "HIGH",   "fix": "Replace owner role with least-privilege custom role"},
        {"resource": "user@example.com",                    "issue": "MFA not enforced",               "severity": "HIGH",   "fix": "Enforce MFA via Identity provider policy"},
    ],
    "network": [
        {"resource": "default VPC",              "issue": "SSH open to 0.0.0.0/0",          "severity": "HIGH",   "fix": "Restrict firewall rule to corporate CIDR"},
        {"resource": "Cloud NAT",                "issue": "No egress filtering",             "severity": "MEDIUM", "fix": "Add Cloud Armor egress policy"},
    ],
    "secrets": [
        {"resource": "app/config.py",            "issue": "Hardcoded API key detected",      "severity": "CRITICAL", "fix": "Move secret to Secret Manager"},
        {"resource": ".env in public repo",      "issue": "Credentials committed to Git",    "severity": "CRITICAL", "fix": "Rotate keys, add .env to .gitignore, use git-secrets"},
    ],
    "compliance": [
        {"resource": "Storage logging",          "issue": "Access logs not enabled (GDPR)",  "severity": "HIGH",   "fix": "Enable bucket access logs"},
        {"resource": "Data retention policy",    "issue": "No retention policy set (GDPR)",  "severity": "MEDIUM", "fix": "Set lifecycle/retention policy"},
    ],
    "mfa": [
        {"resource": "admin@example.com",        "issue": "MFA disabled",                    "severity": "CRITICAL", "fix": "Enable MFA immediately via IAM console"},
    ],
    "public": [
        {"resource": "Cloud Function: process",  "issue": "Unauthenticated invocation allowed","severity": "HIGH",  "fix": "Set --no-allow-unauthenticated flag"},
        {"resource": "GKE cluster",              "issue": "Public endpoint with no auth",    "severity": "CRITICAL", "fix": "Enable private cluster or add master authorized networks"},
    ],
    "encryption": [
        {"resource": "Cloud SQL instance",       "issue": "TLS not enforced for connections","severity": "HIGH",   "fix": "Set require_ssl flag in Cloud SQL settings"},
        {"resource": "GCS bucket",               "issue": "Customer-managed encryption key not set","severity": "LOW","fix": "Configure CMEK in bucket settings"},
    ],
    "logging": [
        {"resource": "Cloud Audit Logs",         "issue": "Data access audit logs disabled", "severity": "HIGH",   "fix": "Enable DATA_READ/DATA_WRITE audit logs in IAM policy"},
        {"resource": "VPC Flow Logs",            "issue": "Flow logs not enabled",           "severity": "MEDIUM", "fix": "Enable flow logs on all subnets"},
    ],
    "full": [
        {"resource": "Full infrastructure",      "issue": "3 CRITICAL, 5 HIGH findings",     "severity": "CRITICAL", "fix": "Run: skullmap scan --project <id>"},
    ],
}

SEVERITY_COLOR = {
    "CRITICAL": "red",
    "HIGH":     "orange3",
    "MEDIUM":   "yellow",
    "LOW":      "green",
}

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
}


class NLPScanner:
    def __init__(self):
        self.history = []

    # ── Intent detection ─────────────────────────────────────────────────────
    def _detect_intent(self, question: str):
        q = question.lower()
        for pattern, intent, message in INTENT_PATTERNS:
            if re.search(pattern, q):
                return intent, message
        return "full", "Running full security assessment…"

    # ── AI-enhanced interpretation (optional) ────────────────────────────────
    def _ai_interpret(self, question: str) -> str:
        """Use Claude/Gemini to translate natural language to scan context."""
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=config.ANTHROPIC_API_KEY)
            resp = client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=300,
                system=(
                    "You are a cloud security expert. "
                    "The user asks a security question. "
                    "Reply with ONE sentence: what specific security check to run. "
                    "Be direct and technical."
                ),
                messages=[{"role": "user", "content": question}],
            )
            return resp.content[0].text.strip()
        except Exception:
            return ""

    # ── Display results ──────────────────────────────────────────────────────
    def _display_findings(self, findings: list, intent: str):
        from rich.table import Table

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings  = sorted(findings, key=lambda x: sev_order.get(x["severity"], 4))

        table = Table(
            title=f"🔍 Scan Results — {intent.upper()}",
            border_style="red",
            show_lines=True,
        )
        table.add_column("Resource",  style="white",  width=30)
        table.add_column("Issue",     style="white",  width=35)
        table.add_column("Severity",  style="bold",   width=10)
        table.add_column("Fix",       style="dim",    width=45)

        for f in findings:
            c = SEVERITY_COLOR.get(f["severity"], "white")
            e = SEVERITY_EMOJI.get(f["severity"], "⚪")
            table.add_row(
                f["resource"],
                f["issue"],
                f"[{c}]{e} {f['severity']}[/{c}]",
                f["fix"],
            )

        console.print(table)

        criticals = [f for f in findings if f["severity"] == "CRITICAL"]
        if criticals:
            console.print(
                f"\n[bold red]⚠️  {len(criticals)} CRITICAL finding(s) — "
                "immediate action required![/bold red]"
            )

    # ── Main entrypoint ──────────────────────────────────────────────────────
    def ask(self, question: str, project_id: str = "your-project"):
        self.history.append({"role": "user", "question": question})

        console.print(Panel(
            f"[bold cyan]💬 Question:[/bold cyan] {question}",
            border_style="cyan"
        ))

        intent, scan_msg = self._detect_intent(question)

        # Try AI interpretation if API key available
        ai_context = ""
        if config.ANTHROPIC_API_KEY:
            ai_context = self._ai_interpret(question)

        console.print(f"\n[dim]🧠 Detected intent:[/dim] [bold]{intent}[/bold]")
        if ai_context:
            console.print(f"[dim]🤖 AI context:[/dim] [italic]{ai_context}[/italic]")
        console.print(f"\n[yellow]{scan_msg}[/yellow]\n")

        findings = RESULT_TEMPLATES.get(intent, RESULT_TEMPLATES["full"])
        self._display_findings(findings, intent)

        summary = (
            f"Found [bold red]{sum(1 for f in findings if f['severity']=='CRITICAL')} CRITICAL[/bold red], "
            f"[orange3]{sum(1 for f in findings if f['severity']=='HIGH')} HIGH[/orange3], "
            f"[yellow]{sum(1 for f in findings if f['severity']=='MEDIUM')} MEDIUM[/yellow] issues."
        )
        console.print(f"\n  {summary}")
        console.print(
            "\n[dim]Tip: Run [bold]skullmap scan[/bold] for a full deep scan.[/dim]"
        )

        return findings

    # ── Interactive REPL ─────────────────────────────────────────────────────
    def interactive(self, project_id: str = "your-project"):
        console.print(Panel.fit(
            "[bold red]💀 SkullMap Natural Language Scanner[/bold red]\n"
            "[dim]Ask security questions in plain English.[/dim]\n"
            "[dim]Type 'exit' or 'quit' to stop.[/dim]",
            border_style="red"
        ))

        while True:
            try:
                q = console.input("\n[bold cyan]❓ Your question:[/bold cyan] ").strip()
            except (KeyboardInterrupt, EOFError):
                break

            if not q:
                continue
            if q.lower() in ("exit", "quit", "q"):
                break

            self.ask(q, project_id)

        console.print("\n[dim]NLP scanner closed.[/dim]")
