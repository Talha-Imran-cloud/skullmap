import requests
import json
from datetime import datetime
from rich.console import Console
from cli.config import config

console = Console()

class SlackAlerter:
    def __init__(self):
        self.webhook_url = config.SLACK_WEBHOOK_URL

    def send_chain_alert(self, chain):
        if not self.webhook_url:
            console.print("[yellow]⚠ Slack webhook not configured![/yellow]")
            return False

        severity_emoji = {
            "CRITICAL": "🔴",
            "HIGH": "🟠",
            "MEDIUM": "🟡",
            "LOW": "🟢"
        }

        emoji = severity_emoji.get(chain["severity"], "⚪")
        steps_text = ""
        for step in chain["steps"]:
            steps_text += f"*Step {step['step']}:* {step['action']} → `{step['resource']}`\n"

        payload = {
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"💀 SKULLMAP ALERT — {chain['severity']} CHAIN DETECTED"
                    }
                },
                {
                    "type": "section",
                    "fields": [
                        {
                            "type": "mrkdwn",
                            "text": f"*Chain ID:*\n{chain['id']}"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Severity:*\n{emoji} {chain['severity']}"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Risk Score:*\n{chain['risk_score']}/100"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*APT Exploit Time:*\n{chain['exploit_time']['apt']}"
                        }
                    ]
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*Attack Chain:*\n{chain['title']}"
                    }
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*Steps:*\n{steps_text}"
                    }
                },
                {
                    "type": "divider"
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"⏰ *Detected at:* {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n_SkullMap — Multi-Cloud Attack Chain Intelligence_"
                    }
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
                console.print(f"  [green]✓ Slack alert sent: {chain['title']}[/green]")
                return True
            else:
                console.print(f"  [red]✗ Slack error: {response.status_code}[/red]")
                return False

        except Exception as e:
            console.print(f"  [red]✗ Slack send error: {e}[/red]")
            return False

    def send_scan_summary(self, findings, chains, project_id):
        if not self.webhook_url:
            return False

        critical = len([c for c in chains if c["severity"] == "CRITICAL"])
        high = len([c for c in chains if c["severity"] == "HIGH"])

        payload = {
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": "💀 SKULLMAP — Scan Complete"
                    }
                },
                {
                    "type": "section",
                    "fields": [
                        {
                            "type": "mrkdwn",
                            "text": f"*Project:*\n`{project_id}`"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Total Findings:*\n{len(findings)}"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Critical Chains:*\n🔴 {critical}"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*High Chains:*\n🟠 {high}"
                        }
                    ]
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"⏰ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | _SkullMap Security_"
                    }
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
                console.print("[green]✓ Slack summary sent![/green]")
                return True
        except Exception as e:
            console.print(f"[red]✗ Slack summary error: {e}[/red]")
            return False

    def send_all_chain_alerts(self, chains):
        console.print("\n[yellow]📢 Sending Slack alerts...[/yellow]")
        for chain in chains:
            self.send_chain_alert(chain)