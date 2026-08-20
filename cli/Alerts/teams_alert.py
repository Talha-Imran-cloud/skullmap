import requests
import json
from datetime import datetime
from rich.console import Console
from cli.config import config

console = Console()

class TeamsAlerter:
    def __init__(self):
        self.webhook_url = config.TEAMS_WEBHOOK_URL

    def send_chain_alert(self, chain):
        if not self.webhook_url:
            console.print("[yellow]⚠ Teams webhook not configured![/yellow]")
            return False

        severity_colors = {
            "CRITICAL": "FF0000",
            "HIGH":     "FF6600",
            "MEDIUM":   "FFCC00",
            "LOW":      "00CC00"
        }

        color = severity_colors.get(chain["severity"], "FFFFFF")

        steps_text = ""
        for step in chain["steps"]:
            steps_text += f"**Step {step['step']}:** {step['action']} → `{step['resource']}`\n\n"

        payload = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": color,
            "summary": f"SkullMap Alert — {chain['severity']} Chain Detected",
            "sections": [
                {
                    "activityTitle": f"💀 SKULLMAP — {chain['severity']} CHAIN DETECTED",
                    "activitySubtitle": f"Chain: {chain['title']}",
                    "activityImage": "https://img.icons8.com/color/48/skull.png",
                    "facts": [
                        {
                            "name": "Chain ID",
                            "value": chain["id"]
                        },
                        {
                            "name": "Severity",
                            "value": chain["severity"]
                        },
                        {
                            "name": "Risk Score",
                            "value": f"{chain['risk_score']}/100"
                        },
                        {
                            "name": "Beginner Time",
                            "value": chain["exploit_time"]["beginner"]
                        },
                        {
                            "name": "APT Group Time",
                            "value": chain["exploit_time"]["apt"]
                        },
                        {
                            "name": "Detected At",
                            "value": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        }
                    ],
                    "markdown": True
                },
                {
                    "title": "Attack Steps",
                    "text": steps_text,
                    "markdown": True
                }
            ],
            "potentialAction": [
                {
                    "@type": "OpenUri",
                    "name": "View Full Report",
                    "targets": [
                        {
                            "os": "default",
                            "uri": "http://localhost:5000/dashboard"
                        }
                    ]
                }
            ]
        }

        try:
            response = requests.post(
                self.webhook_url,
                data=json.dumps(payload),
                headers={"Content-Type": "application/json"},
                timeout=10
            )

            if response.status_code == 200:
                console.print(f"  [green]✓ Teams alert sent: {chain['title']}[/green]")
                return True
            else:
                console.print(f"  [red]✗ Teams error: {response.status_code}[/red]")
                return False

        except Exception as e:
            console.print(f"  [red]✗ Teams send error: {e}[/red]")
            return False

    def send_scan_summary(self, findings, chains, project_id):
        if not self.webhook_url:
            return False

        critical = len([c for c in chains if c["severity"] == "CRITICAL"])
        high     = len([c for c in chains if c["severity"] == "HIGH"])
        total    = len(findings)

        payload = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": "FF0000" if critical > 0 else "FF6600",
            "summary": "SkullMap Scan Complete",
            "sections": [
                {
                    "activityTitle": "💀 SKULLMAP — Scan Complete",
                    "activitySubtitle": f"Project: {project_id}",
                    "facts": [
                        {
                            "name": "Total Findings",
                            "value": str(total)
                        },
                        {
                            "name": "Critical Chains",
                            "value": f"🔴 {critical}"
                        },
                        {
                            "name": "High Chains",
                            "value": f"🟠 {high}"
                        },
                        {
                            "name": "Scan Time",
                            "value": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        }
                    ],
                    "markdown": True
                }
            ]
        }

        try:
            response = requests.post(
                self.webhook_url,
                data=json.dumps(payload),
                headers={"Content-Type": "application/json"},
                timeout=10
            )
            if response.status_code == 200:
                console.print("[green]✓ Teams summary sent![/green]")
                return True
        except Exception as e:
            console.print(f"[red]✗ Teams summary error: {e}[/red]")
            return False

    def send_all_chain_alerts(self, chains):
        console.print("\n[yellow]📢 Sending Teams alerts...[/yellow]")
        for chain in chains:
            self.send_chain_alert(chain)