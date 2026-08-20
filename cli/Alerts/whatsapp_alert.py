import requests
import json
from datetime import datetime
from rich.console import Console
from cli.config import config

console = Console()

class WhatsAppAlerter:
    def __init__(self):
        # Twilio WhatsApp API
        self.account_sid  = config.TWILIO_ACCOUNT_SID
        self.auth_token   = config.TWILIO_AUTH_TOKEN
        self.from_number  = config.TWILIO_WHATSAPP_FROM
        self.to_number    = config.TWILIO_WHATSAPP_TO
        self.base_url     = f"https://api.twilio.com/2010-04-01/Accounts/{self.account_sid}/Messages.json"

    def send_message(self, message):
        if not self.account_sid or not self.auth_token:
            console.print("[yellow]⚠ WhatsApp (Twilio) not configured![/yellow]")
            return False

        try:
            data = {
                "From": f"whatsapp:{self.from_number}",
                "To":   f"whatsapp:{self.to_number}",
                "Body": message
            }

            response = requests.post(
                self.base_url,
                data=data,
                auth=(self.account_sid, self.auth_token),
                timeout=10
            )

            if response.status_code in [200, 201]:
                console.print("[green]✓ WhatsApp alert sent![/green]")
                return True
            else:
                console.print(
                    f"[red]✗ WhatsApp error: {response.status_code}[/red]"
                )
                return False

        except Exception as e:
            console.print(f"[red]✗ WhatsApp send error: {e}[/red]")
            return False

    def send_chain_alert(self, chain):
        severity_emoji = {
            "CRITICAL": "🔴",
            "HIGH":     "🟠",
            "MEDIUM":   "🟡",
            "LOW":      "🟢"
        }
        emoji = severity_emoji.get(chain["severity"], "⚪")

        steps_text = ""
        for step in chain["steps"]:
            steps_text += (
                f"\n  ➡️ {step['step']}. {step['action']}"
            )

        message = (
            f"💀 *SKULLMAP SECURITY ALERT*\n\n"
            f"{emoji} *Severity:* {chain['severity']}\n"
            f"🔗 *Chain:* {chain['title']}\n"
            f"⚠️ *Risk Score:* {chain['risk_score']}/100\n"
            f"⏱ *APT Time:* {chain['exploit_time']['apt']}\n\n"
            f"*Attack Steps:*{steps_text}\n\n"
            f"🕐 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"_SkullMap — Multi-Cloud Attack Chain Intelligence_"
        )
        return self.send_message(message)

    def send_scan_summary(self, findings, chains, project_id):
        critical = len([c for c in chains if c["severity"] == "CRITICAL"])
        high     = len([c for c in chains if c["severity"] == "HIGH"])
        medium   = len([c for c in chains if c["severity"] == "MEDIUM"])

        message = (
            f"💀 *SKULLMAP — Scan Complete*\n\n"
            f"📁 *Project:* {project_id}\n"
            f"🔍 *Total Findings:* {len(findings)}\n"
            f"🔴 *Critical Chains:* {critical}\n"
            f"🟠 *High Chains:* {high}\n"
            f"🟡 *Medium Chains:* {medium}\n\n"
            f"💰 *Action Required:* {'YES — Fix immediately!' if critical > 0 else 'Review recommended'}\n\n"
            f"🕐 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"_SkullMap Security_"
        )
        return self.send_message(message)

    def send_critical_only(self, chains):
        console.print("\n[yellow]📢 Sending WhatsApp alerts...[/yellow]")
        critical_chains = [
            c for c in chains
            if c["severity"] == "CRITICAL"
        ]
        if not critical_chains:
            console.print(
                "[green]✓ No critical chains — no WhatsApp alert needed[/green]"
            )
            return

        for chain in critical_chains:
            self.send_chain_alert(chain)

    def send_all_chain_alerts(self, chains):
        console.print("\n[yellow]📢 Sending WhatsApp alerts...[/yellow]")
        for chain in chains:
            self.send_chain_alert(chain)