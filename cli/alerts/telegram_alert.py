import requests
import json
from datetime import datetime
from rich.console import Console
from cli.config import config

console = Console()

class TelegramAlerter:
    def __init__(self):
        self.bot_token = config.TELEGRAM_BOT_TOKEN
        self.chat_id   = config.TELEGRAM_CHAT_ID
        self.base_url  = f"https://api.telegram.org/bot{self.bot_token}"

    def send_message(self, message):
        if not self.bot_token or not self.chat_id:
            console.print("[yellow]⚠ Telegram not configured![/yellow]")
            return False
        try:
            url  = f"{self.base_url}/sendMessage"
            data = {
                "chat_id":    self.chat_id,
                "text":       message,
                "parse_mode": "HTML"
            }
            response = requests.post(url, json=data, timeout=10)
            if response.status_code == 200:
                console.print("[green]✓ Telegram alert sent![/green]")
                return True
            else:
                console.print(f"[red]✗ Telegram error: {response.status_code}[/red]")
                return False
        except Exception as e:
            console.print(f"[red]✗ Telegram send error: {e}[/red]")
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
                f"\n  ➡️ Step {step['step']}: "
                f"{step['action']}"
            )

        message = (
            f"💀 <b>SKULLMAP ALERT</b>\n\n"
            f"{emoji} <b>Severity:</b> {chain['severity']}\n"
            f"🔗 <b>Chain:</b> {chain['title']}\n"
            f"⚠️ <b>Risk Score:</b> {chain['risk_score']}/100\n"
            f"⏱ <b>APT Time:</b> {chain['exploit_time']['apt']}\n\n"
            f"<b>Attack Steps:</b>{steps_text}\n\n"
            f"🕐 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"<i>SkullMap — Multi-Cloud Attack Chain Intelligence</i>"
        )
        return self.send_message(message)

    def send_scan_summary(self, findings, chains, project_id):
        critical = len([c for c in chains if c["severity"] == "CRITICAL"])
        high     = len([c for c in chains if c["severity"] == "HIGH"])

        message = (
            f"💀 <b>SKULLMAP — Scan Complete</b>\n\n"
            f"📁 <b>Project:</b> {project_id}\n"
            f"🔍 <b>Total Findings:</b> {len(findings)}\n"
            f"🔴 <b>Critical Chains:</b> {critical}\n"
            f"🟠 <b>High Chains:</b> {high}\n\n"
            f"🕐 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"<i>SkullMap Security</i>"
        )
        return self.send_message(message)

    def send_all_chain_alerts(self, chains):
        console.print("\n[yellow]📢 Sending Telegram alerts...[/yellow]")
        for chain in chains:
            self.send_chain_alert(chain)