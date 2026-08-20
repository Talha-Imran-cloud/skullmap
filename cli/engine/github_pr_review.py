"""
GitHub PR Security Reviewer — auto-scans PRs for secrets, misconfigs, and vuln patterns.
Integrates as a webhook receiver or CLI command.
"""
import re
import json
import os
from datetime import datetime
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table
from cli.config   import config

console = Console()

# ── Secret patterns to scan in diffs ─────────────────────────────────────────
SECRET_PATTERNS = [
    (r'(?i)(aws_access_key_id|aws_secret|aws_session_token)\s*[=:]\s*["\']?[A-Za-z0-9/+]{16,}',
     "AWS Credential", "CRITICAL"),
    (r'(?i)(password|passwd|pwd)\s*[=:]\s*["\'][^"\']{6,}["\']',
     "Hardcoded Password", "CRITICAL"),
    (r'(?i)(api_key|apikey|secret_key)\s*[=:]\s*["\'][A-Za-z0-9_\-]{16,}["\']',
     "API Key", "HIGH"),
    (r'AIza[0-9A-Za-z\-_]{35}',
     "Google API Key", "HIGH"),
    (r'ghp_[A-Za-z0-9]{36}',
     "GitHub Personal Access Token", "CRITICAL"),
    (r'(?i)private[_\s]key\s*[=:]\s*["\']-----BEGIN',
     "Private Key", "CRITICAL"),
    (r'(?i)(slack_token|slack_webhook)\s*[=:]\s*["\']xox[bpoa]-[A-Za-z0-9\-]+',
     "Slack Token", "HIGH"),
    (r'(?i)(telegram_token|bot_token)\s*[=:]\s*["\'][0-9]{8,10}:[A-Za-z0-9_\-]{35}["\']',
     "Telegram Bot Token", "HIGH"),
    (r'(?i)(database_url|db_url|connection_string)\s*[=:]\s*["\'](?:postgres|mysql|mongodb)[^"\']+["\']',
     "Database Connection String", "CRITICAL"),
]

# ── Dangerous code patterns ───────────────────────────────────────────────────
CODE_PATTERNS = [
    (r'subprocess\.call\(.+shell\s*=\s*True',  "Shell Injection Risk", "HIGH"),
    (r'eval\s*\(',                              "Dangerous eval() usage", "HIGH"),
    (r'pickle\.loads?\s*\(',                   "Insecure deserialization (pickle)", "HIGH"),
    (r'os\.system\s*\(',                       "os.system() shell call", "MEDIUM"),
    (r'(?i)allow_unauthenticated\s*=\s*true',  "Unauthenticated access enabled", "CRITICAL"),
    (r'(?i)(no_verify|verify\s*=\s*False)',    "TLS verification disabled", "HIGH"),
    (r'(?i)debug\s*=\s*True',                 "Debug mode enabled", "MEDIUM"),
    (r'(?i)0\.0\.0\.0',                       "Service bound to all interfaces", "MEDIUM"),
]

# ── IaC misconfigurations (Terraform / YAML patterns) ────────────────────────
IAC_PATTERNS = [
    (r'(?i)(public_access_block|block_public_acls)\s*[=:]\s*(false|False|no)',
     "Public bucket access not blocked", "CRITICAL"),
    (r'(?i)encrypted\s*[=:]\s*(false|False|no)',
     "Encryption disabled", "HIGH"),
    (r'(?i)ingress.*0\.0\.0\.0/0.*22',
     "SSH open to internet in security group", "HIGH"),
    (r'(?i)ingress.*0\.0\.0\.0/0.*3389',
     "RDP open to internet", "HIGH"),
    (r'(?i)multi_az\s*[=:]\s*(false|False|no)',
     "Multi-AZ not enabled (availability risk)", "MEDIUM"),
]

SEVERITY_COLOR = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow", "LOW": "green"}
SEVERITY_EMOJI = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}


class GitHubPRReviewer:
    def __init__(self):
        self.github_token = os.getenv("GITHUB_TOKEN", "")

    # ── Scan diff text ─────────────────────────────────────────────────────────
    def scan_diff(self, diff_text: str, filename: str = "unknown") -> list:
        findings = []

        for pattern, label, severity in SECRET_PATTERNS:
            matches = re.findall(pattern, diff_text)
            if matches:
                findings.append({
                    "file":     filename,
                    "type":     "Secret",
                    "issue":    label,
                    "severity": severity,
                    "fix":      "Remove secret, rotate credentials, use Secret Manager",
                    "line":     self._find_line(diff_text, pattern),
                })

        for pattern, label, severity in CODE_PATTERNS:
            if re.search(pattern, diff_text):
                findings.append({
                    "file":     filename,
                    "type":     "Code",
                    "issue":    label,
                    "severity": severity,
                    "fix":      "Review and remediate dangerous code pattern",
                    "line":     self._find_line(diff_text, pattern),
                })

        for pattern, label, severity in IAC_PATTERNS:
            if re.search(pattern, diff_text):
                findings.append({
                    "file":     filename,
                    "type":     "IaC",
                    "issue":    label,
                    "severity": severity,
                    "fix":      "Fix Terraform/CloudFormation misconfiguration",
                    "line":     self._find_line(diff_text, pattern),
                })

        return findings

    def _find_line(self, text: str, pattern: str) -> int:
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(pattern, line):
                return i
        return 0

    # ── Fetch PR from GitHub API ──────────────────────────────────────────────
    def fetch_pr_diff(self, owner: str, repo: str, pr_number: int) -> dict:
        try:
            import urllib.request
            url     = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}/files"
            headers = {
                "Accept": "application/vnd.github.v3+json",
                "User-Agent": "SkullMap/2.0",
            }
            if self.github_token:
                headers["Authorization"] = f"token {self.github_token}"

            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode())
        except Exception as e:
            console.print(f"[yellow]⚠ GitHub API error: {e}[/yellow]")
            return []

    # ── Review a real PR ──────────────────────────────────────────────────────
    def review_pr(self, owner: str, repo: str, pr_number: int) -> list:
        console.print(Panel.fit(
            f"[bold red]🔍 Scanning PR #{pr_number}[/bold red]\n"
            f"[dim]{owner}/{repo}[/dim]",
            border_style="red"
        ))

        files    = self.fetch_pr_diff(owner, repo, pr_number)
        all_findings = []

        for f in files:
            patch    = f.get("patch", "")
            filename = f.get("filename", "unknown")
            if patch:
                found = self.scan_diff(patch, filename)
                all_findings.extend(found)
                if found:
                    console.print(
                        f"  [red]⚠[/red] {filename} — {len(found)} issue(s)"
                    )
                else:
                    console.print(f"  [green]✓[/green] {filename}")

        self._display_findings(all_findings, f"PR #{pr_number} — {owner}/{repo}")
        return all_findings

    # ── Scan local diff file ──────────────────────────────────────────────────
    def scan_local_diff(self, diff_file: str) -> list:
        try:
            with open(diff_file, "r", errors="ignore") as fh:
                diff_text = fh.read()
        except FileNotFoundError:
            console.print(f"[red]File not found: {diff_file}[/red]")
            return []

        console.print(Panel.fit(
            f"[bold red]🔍 Scanning diff file: {diff_file}[/bold red]",
            border_style="red"
        ))

        findings = self.scan_diff(diff_text, diff_file)
        self._display_findings(findings, diff_file)
        return findings

    # ── Demo scan (no GitHub token needed) ───────────────────────────────────
    def demo_scan(self):
        SAMPLE_DIFF = """
+AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
+AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
+password = "super_secret_password123"
+subprocess.call("rm -rf /", shell=True)
+allow_unauthenticated = true
+public_access_block = false
+debug = True
"""
        console.print(Panel.fit(
            "[bold red]🔍 SkullMap PR Demo Scan[/bold red]\n"
            "[dim]Scanning sample diff with known vulnerabilities[/dim]",
            border_style="red"
        ))
        findings = self.scan_diff(SAMPLE_DIFF, "demo_pr.py")
        self._display_findings(findings, "Demo PR")
        return findings

    # ── Display ───────────────────────────────────────────────────────────────
    def _display_findings(self, findings: list, title: str):
        if not findings:
            console.print("\n[bold green]✅ No security issues found in PR![/bold green]")
            return

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings  = sorted(findings, key=lambda x: sev_order.get(x["severity"], 4))

        table = Table(
            title=f"🔍 PR Security Review — {title}",
            border_style="red",
            show_lines=True,
        )
        table.add_column("File",     style="white",  width=20)
        table.add_column("Type",     style="cyan",   width=8)
        table.add_column("Issue",    style="white",  width=32)
        table.add_column("Severity", style="bold",   width=12)
        table.add_column("Line",     style="dim",    width=6)
        table.add_column("Fix",      style="dim",    width=30)

        for f in findings:
            c = SEVERITY_COLOR.get(f["severity"], "white")
            e = SEVERITY_EMOJI.get(f["severity"], "⚪")
            table.add_row(
                f.get("file", "—"),
                f.get("type", "—"),
                f.get("issue", "—"),
                f"[{c}]{e} {f['severity']}[/{c}]",
                str(f.get("line", "—")),
                f.get("fix", "—"),
            )

        console.print(table)

        criticals = [f for f in findings if f["severity"] == "CRITICAL"]
        if criticals:
            console.print(Panel(
                f"[bold red]❌ PR BLOCKED — {len(criticals)} CRITICAL issue(s) found![/bold red]\n\n"
                "[white]Fix these before merging:[/white]\n" +
                "\n".join(f"  • {f['issue']}" for f in criticals),
                title="[bold red]🚨 PR Review Failed[/bold red]",
                border_style="red",
            ))
        else:
            highs = [f for f in findings if f["severity"] == "HIGH"]
            console.print(Panel(
                f"[yellow]⚠️  {len(highs)} HIGH issue(s) — review before merging[/yellow]",
                border_style="yellow",
            ))

    # ── Webhook server (lightweight) ──────────────────────────────────────────
    def start_webhook_server(self, port: int = 8765):
        """Start a tiny HTTP webhook server for GitHub PR events."""
        import http.server
        import threading

        reviewer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length  = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(length))
                event   = self.headers.get("X-GitHub-Event", "")

                if event == "pull_request" and payload.get("action") == "opened":
                    pr     = payload["pull_request"]
                    repo   = payload["repository"]
                    owner  = repo["owner"]["login"]
                    rname  = repo["name"]
                    pr_num = pr["number"]
                    console.print(f"\n[yellow]📥 PR #{pr_num} opened — scanning…[/yellow]")
                    reviewer.review_pr(owner, rname, pr_num)

                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass  # Suppress default HTTP logs

        server = http.server.HTTPServer(("0.0.0.0", port), Handler)
        console.print(Panel.fit(
            f"[bold red]🔌 GitHub Webhook Server[/bold red]\n"
            f"[dim]Listening on port {port}[/dim]\n"
            "[dim]Set GitHub webhook URL to: http://your-server:{port}[/dim]\n"
            "[yellow]CTRL+C to stop[/yellow]",
            border_style="red"
        ))
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            console.print("\n[yellow]⚠ Webhook server stopped.[/yellow]")
