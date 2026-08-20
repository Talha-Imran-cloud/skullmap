import google.generativeai as genai
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from cli.config import config

# ═══════════════════════════════════════
# LINE 8 — GEMINI API KEY YAHAN HAI
# config.py mein GEMINI_API_KEY set karo
# ═══════════════════════════════════════
genai.configure(api_key=config.GEMINI_API_KEY)

console = Console()

class AttackNarrator:
    def __init__(self):
        self.model = genai.GenerativeModel("gemini-1.5-flash")

    def generate_narrative(self, chains, findings, project_id):
        console.print("\n[yellow]🧠 AI Generating Attack Narrative...[/yellow]")

        if not chains:
            console.print("[green]No chains found — nothing to narrate![/green]")
            return ""

        chains_text = ""
        for chain in chains:
            chains_text += f"\nChain: {chain['title']} (Risk: {chain['risk_score']}/100)\n"
            for step in chain["steps"]:
                chains_text += f"  Step {step['step']}: {step['action']} → {step['resource']}\n"
            chains_text += (
                f"  Exploit time - "
                f"Beginner: {chain['exploit_time']['beginner']} | "
                f"APT: {chain['exploit_time']['apt']}\n"
            )

        findings_text = ""
        for f in findings:
            findings_text += f"- [{f['severity']}] {f['type']}: {f['detail']}\n"

        prompt = f"""You are a senior penetration tester writing an attack narrative report.

GCP Project: {project_id}

FINDINGS:
{findings_text}

ATTACK CHAINS DISCOVERED:
{chains_text}

Write a detailed realistic attack narrative from attacker perspective.
Include:
1. How attacker discovered the target
2. Step by step what they did
3. What data/access they gained
4. How long it took
5. Real-world impact

Write in story format — realistic and technical.
Keep under 400 words."""

        try:
            response = self.model.generate_content(prompt)
            narrative = response.text

            console.print(Panel(
                Markdown(narrative),
                title="[bold red]💀 AI Attack Narrative[/bold red]",
                border_style="red"
            ))

            return narrative

        except Exception as e:
            console.print(f"[red]✗ AI narrative error: {e}[/red]")
            return ""

    def generate_persona_narrative(self, chains, persona="apt"):
        console.print(
            f"\n[yellow]🎭 Generating {persona.upper()} Persona Narrative...[/yellow]"
        )

        personas = {
            "script_kiddie": {
                "name": "Script Kiddie",
                "description": "beginner hacker using automated tools",
                "focus": "easy wins, automated scanning, public exploits"
            },
            "apt": {
                "name": "APT Group",
                "description": "nation-state advanced persistent threat actor",
                "focus": "stealth, long-term access, data exfiltration, no noise"
            },
            "ransomware": {
                "name": "Ransomware Gang",
                "description": "financially motivated criminal group",
                "focus": "encrypt data, maximum damage, quick monetization"
            }
        }

        p = personas.get(persona, personas["apt"])

        chains_text = ""
        for chain in chains:
            chains_text += f"- {chain['title']}: {chain['risk_score']}/100 risk\n"
            for step in chain["steps"]:
                chains_text += f"  → {step['action']}\n"

        prompt = f"""You are simulating a {p['name']} — {p['description']}.

Your focus: {p['focus']}

Available attack chains:
{chains_text}

Write a short tactical narrative (150 words) of how THIS specific attacker
would exploit these chains differently from others.
Focus on their unique methods, priorities, and end goals."""

        try:
            response = self.model.generate_content(prompt)
            narrative = response.text

            persona_colors = {
                "script_kiddie": "green",
                "apt":           "red",
                "ransomware":    "yellow"
            }
            color = persona_colors.get(persona, "white")

            console.print(Panel(
                narrative,
                title=f"[bold {color}]🎭 {p['name']} Perspective[/bold {color}]",
                border_style=color
            ))

            return narrative

        except Exception as e:
            console.print(f"[red]✗ Persona narrative error: {e}[/red]")
            return ""

    def generate_all_personas(self, chains):
        narratives = {}
        for persona in ["script_kiddie", "apt", "ransomware"]:
            narratives[persona] = self.generate_persona_narrative(chains, persona)
        return narratives