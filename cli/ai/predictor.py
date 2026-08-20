import json
import re
import google.generativeai as genai
from rich.console import Console
from rich.table import Table
from cli.config import config

# ═══════════════════════════════════════
# LINE 8 — GEMINI API KEY YAHAN HAI
# config.py mein GEMINI_API_KEY set karo
# ═══════════════════════════════════════
genai.configure(api_key=config.GEMINI_API_KEY)

console = Console()

class AttackPredictor:
    def __init__(self):
        self.model = genai.GenerativeModel("gemini-1.5-flash")

    def predict_next_steps(self, chains, findings):
        console.print("\n[yellow]🔮 AI Predicting Future Attack Steps...[/yellow]")

        if not chains:
            console.print("[green]No chains — nothing to predict![/green]")
            return []

        chains_text = ""
        for chain in chains:
            chains_text += f"\nChain: {chain['title']}\n"
            for step in chain["steps"]:
                chains_text += f"  Step {step['step']}: {step['action']} [{step['type']}]\n"

        findings_text = ""
        for f in findings:
            findings_text += f"- {f['type']}: {f['resource']}\n"

        prompt = f"""You are an elite red team operator predicting next attack steps.

Current misconfigurations:
{findings_text}

Current attack chains:
{chains_text}

Predict the NEXT 5 attack steps if these are NOT fixed.
Respond ONLY in this exact JSON format, no other text:
{{
  "predictions": [
    {{
      "step": 1,
      "action": "description of next attack step",
      "target_service": "GCP service name",
      "likelihood": 85,
      "days_until": 7,
      "severity": "CRITICAL"
    }}
  ]
}}"""

        try:
            response = self.model.generate_content(prompt)
            response_text = response.text

            json_match = re.search(r'\{.*\}', response_text, re.DOTALL)
            if json_match:
                data = json.loads(json_match.group())
                predictions = data.get("predictions", [])
                self._display_predictions(predictions)
                return predictions

        except Exception as e:
            console.print(f"[red]✗ Prediction error: {e}[/red]")
            return []

    def _display_predictions(self, predictions):
        table = Table(
            title="🔮 Predicted Next Attack Steps",
            border_style="red"
        )
        table.add_column("Step",       style="bold white", width=6)
        table.add_column("Next Action",                    width=35)
        table.add_column("Target",                         width=18)
        table.add_column("Likelihood",                     width=12)
        table.add_column("Days Until",                     width=10)
        table.add_column("Severity",                       width=10)

        severity_colors = {
            "CRITICAL": "[red]CRITICAL[/red]",
            "HIGH":     "[orange3]HIGH[/orange3]",
            "MEDIUM":   "[yellow]MEDIUM[/yellow]",
            "LOW":      "[green]LOW[/green]"
        }

        for p in predictions:
            likelihood = p.get("likelihood", 0)
            like_color = (
                "red"    if likelihood >= 80 else
                "yellow" if likelihood >= 50 else
                "green"
            )
            table.add_row(
                str(p.get("step", "")),
                p.get("action", ""),
                p.get("target_service", ""),
                f"[{like_color}]{likelihood}%[/{like_color}]",
                f"{p.get('days_until', '?')} days",
                severity_colors.get(p.get("severity", ""), p.get("severity", ""))
            )

        console.print(table)

    def predict_chain_evolution(self, current_chains):
        console.print("\n[yellow]📈 Predicting Chain Evolution...[/yellow]")

        chains_summary = ""
        for c in current_chains:
            chains_summary += (
                f"- {c['title']} | "
                f"Steps: {len(c['steps'])} | "
                f"Risk: {c['risk_score']}\n"
            )

        prompt = f"""You are predicting how GCP attack chains will GROW over time if unfixed.

Current chains:
{chains_summary}

Predict evolution over 7, 30, 90 days.
Respond ONLY in JSON, no other text:
{{
  "evolution": [
    {{
      "chain_title": "chain name",
      "day_7":  {{"new_steps": 2, "new_risk": 97, "description": "what gets worse"}},
      "day_30": {{"new_steps": 4, "new_risk": 99, "description": "what gets worse"}},
      "day_90": {{"new_steps": 6, "new_risk": 100, "description": "what gets worse"}}
    }}
  ]
}}"""

        try:
            response = self.model.generate_content(prompt)
            response_text = response.text

            json_match = re.search(r'\{.*\}', response_text, re.DOTALL)
            if json_match:
                data = json.loads(json_match.group())
                evolution = data.get("evolution", [])
                self._display_evolution(evolution)
                return evolution

        except Exception as e:
            console.print(f"[red]✗ Evolution prediction error: {e}[/red]")
            return []

    def _display_evolution(self, evolution):
        console.print("\n[bold red]📈 Chain Evolution Timeline[/bold red]\n")

        for item in evolution:
            console.print(f"[bold white]{item['chain_title']}[/bold white]")

            d7  = item.get("day_7",  {})
            d30 = item.get("day_30", {})
            d90 = item.get("day_90", {})

            console.print(
                f"  [green]Day 7[/green]  → "
                f"Steps: +{d7.get('new_steps','?')} | "
                f"Risk: {d7.get('new_risk','?')}/100 | "
                f"{d7.get('description','')}"
            )
            console.print(
                f"  [yellow]Day 30[/yellow] → "
                f"Steps: +{d30.get('new_steps','?')} | "
                f"Risk: {d30.get('new_risk','?')}/100 | "
                f"{d30.get('description','')}"
            )
            console.print(
                f"  [red]Day 90[/red] → "
                f"Steps: +{d90.get('new_steps','?')} | "
                f"Risk: {d90.get('new_risk','?')}/100 | "
                f"{d90.get('description','')}"
            )
            console.print()