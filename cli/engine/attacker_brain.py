import google.generativeai as genai
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from cli.config import config

console = Console()
genai.configure(api_key=config.GEMINI_API_KEY)

class AttackerBrain:
    def __init__(self, chains, findings, project_id="unknown"):
        self.chains     = chains
        self.findings   = findings
        self.project_id = project_id
        self.model      = genai.GenerativeModel("gemini-1.5-flash")

    def _build_findings_text(self):
        text = ""
        for f in self.findings:
            text += (
                f"- [{f['severity']}] {f['type']}: "
                f"{f['resource']} — {f['detail']}\n"
            )
        return text or "No findings"

    def _build_chains_text(self):
        text = ""
        for c in self.chains:
            text += f"\nChain: {c['title']} (Risk: {c['risk_score']}/100)\n"
            for step in c["steps"]:
                text += f"  → {step['action']} [{step['type']}]\n"
        return text or "No chains"

    def simulate_script_kiddie(self):
        console.print(
            "\n[green]👶 Simulating Script Kiddie Brain...[/green]\n"
        )

        prompt = f"""You are simulating the THOUGHT PROCESS of a script kiddie 
(beginner hacker) who just discovered this target infrastructure.

TARGET: {self.project_id}

MISCONFIGURATIONS FOUND:
{self._build_findings_text()}

ATTACK CHAINS:
{self._build_chains_text()}

Write their internal monologue — what are they thinking step by step?
Include:
- Their excitement when finding easy vulnerabilities
- Which automated tools they would use
- What they would try first (easy wins)
- Their mistakes and oversights
- What they would do with access

Write in first person, casual language, like a teenager thinking out loud.
Include realistic hacker slang. Max 250 words.
Make it feel REAL and authentic."""

        try:
            response = self.model.generate_content(prompt)
            console.print(Panel(
                response.text,
                title="[bold green]👶 Script Kiddie Brain[/bold green]",
                border_style="green"
            ))
            return response.text
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            return ""

    def simulate_apt_group(self):
        console.print(
            "\n[red]🕵️ Simulating APT Group Brain...[/red]\n"
        )

        prompt = f"""You are simulating the THOUGHT PROCESS of a nation-state 
APT (Advanced Persistent Threat) operator who has been assigned to 
infiltrate this target infrastructure.

TARGET: {self.project_id}

MISCONFIGURATIONS FOUND:
{self._build_findings_text()}

ATTACK CHAINS:
{self._build_chains_text()}

Write their internal tactical analysis — what are they thinking?
Include:
- Initial reconnaissance strategy
- How they would stay hidden and undetected
- Which vulnerabilities they would exploit first and why
- Long-term persistence strategy
- Data exfiltration plan
- How they would cover their tracks

Write in first person, highly technical, methodical, patient tone.
This is a professional operator — calm, calculated, precise.
Max 300 words. Make it feel REAL and chilling."""

        try:
            response = self.model.generate_content(prompt)
            console.print(Panel(
                response.text,
                title="[bold red]🕵️ APT Group Brain[/bold red]",
                border_style="red"
            ))
            return response.text
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            return ""

    def simulate_ransomware_gang(self):
        console.print(
            "\n[yellow]💰 Simulating Ransomware Gang Brain...[/yellow]\n"
        )

        prompt = f"""You are simulating the THOUGHT PROCESS of a ransomware gang 
member who has identified this cloud infrastructure as a target.

TARGET: {self.project_id}

MISCONFIGURATIONS FOUND:
{self._build_findings_text()}

ATTACK CHAINS:
{self._build_chains_text()}

Write their internal business analysis — what are they thinking?
Include:
- How much ransom they would demand and why
- Which data is most valuable to encrypt/steal
- Their double extortion strategy (encrypt + threaten to leak)
- Timeline — how fast they would move
- Which backups to destroy first
- How they would negotiate the ransom

Write in first person, business-like but criminal tone.
They treat this like a business operation.
Max 280 words. Make it feel REAL and scary."""

        try:
            response = self.model.generate_content(prompt)
            console.print(Panel(
                response.text,
                title="[bold yellow]💰 Ransomware Gang Brain[/bold yellow]",
                border_style="yellow"
            ))
            return response.text
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            return ""

    def simulate_all_personas(self):
        console.print(Panel.fit(
            "[bold red]🧠 Attacker Brain Simulator[/bold red]\n"
            f"[white]Target: {self.project_id}[/white]\n"
            "[dim]3 attacker perspectives — script kiddie, APT, ransomware[/dim]",
            border_style="red"
        ))

        results = {}
        results["script_kiddie"] = self.simulate_script_kiddie()
        results["apt"]           = self.simulate_apt_group()
        results["ransomware"]    = self.simulate_ransomware_gang()
        return results

    def get_first_move(self):
        console.print(
            "\n[yellow]🎯 What would attacker do FIRST?[/yellow]\n"
        )

        prompt = f"""Based on these cloud misconfigurations, what would 
a skilled attacker do in the FIRST 5 MINUTES?

TARGET: {self.project_id}

MISCONFIGURATIONS:
{self._build_findings_text()}

Give a precise, step-by-step answer of exactly what happens 
in the first 5 minutes of an attack.

Format:
[00:00] Action taken
[00:30] Next action  
[01:00] Next action
...up to 5 minutes

Be specific with tool names and commands.
Max 200 words."""

        try:
            response = self.model.generate_content(prompt)
            console.print(Panel(
                response.text,
                title="[bold red]⚡ First 5 Minutes Attack[/bold red]",
                border_style="red"
            ))
            return response.text
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            return ""

    def get_stealth_strategy(self):
        console.print(
            "\n[yellow]👻 Stealth Attack Strategy...[/yellow]\n"
        )

        prompt = f"""How would an APT group attack this infrastructure 
WITHOUT being detected by security tools?

TARGET: {self.project_id}

MISCONFIGURATIONS:
{self._build_findings_text()}

Explain:
1. How to avoid CloudTrail/audit logs
2. Which normal-looking API calls to use
3. How to blend in with legitimate traffic
4. Timing strategy (when to attack)
5. How to maintain access without triggering alerts

Max 250 words. Be specific and technical."""

        try:
            response = self.model.generate_content(prompt)
            console.print(Panel(
                response.text,
                title="[bold red]👻 Stealth Strategy[/bold red]",
                border_style="red"
            ))
            return response.text
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            return ""