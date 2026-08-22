import time
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

class AttackReplayTimeline:
    def __init__(self, chains, findings):
        self.chains   = chains
        self.findings = findings

    def _get_timing(self, step_index, persona="apt"):
        timings = {
            "apt": [0, 8, 15, 23, 31, 42, 55, 67, 78, 90],
            "intermediate": [0, 15, 35, 60, 90, 120, 150, 180, 210, 240],
            "script_kiddie": [0, 30, 90, 180, 300, 420, 540, 660, 780, 900],
        }
        times = timings.get(persona, timings["apt"])
        if step_index < len(times):
            return times[step_index]
        return times[-1] + (step_index * 15)

    def _format_time(self, seconds):
        mins = seconds // 60
        secs = seconds % 60
        return f"{mins:02d}:{secs:02d}"

    def _get_cinematic_action(self, step):
        action_map = {
            "RECONNAISSANCE": [
                "Attacker opens browser — searches Google for target",
                "Runs automated recon tool against target domain",
                "Discovers cloud infrastructure via Shodan",
            ],
            "INITIAL_ACCESS": [
                "Finds publicly exposed cloud resource",
                "Downloads exposed credentials file",
                "Accesses unauthenticated endpoint",
            ],
            "CREDENTIAL_ACCESS": [
                "Extracts API keys from exposed storage",
                "Decodes base64 credentials from config file",
                "Finds hardcoded secrets in exposed repository",
            ],
            "PRIVILEGE_ESCALATION": [
                "Uses stolen credentials to assume admin role",
                "Exploits overprivileged service account",
                "Escalates from viewer to owner permissions",
            ],
            "LATERAL_MOVEMENT": [
                "Pivots from storage to compute resources",
                "Uses service account to access adjacent services",
                "Moves from cloud function to database",
            ],
            "DARK_WEB_RECON": [
                "Purchases leaked credentials from dark web forum",
                "Finds target employee credentials in paste site",
                "Downloads breach dump containing target emails",
            ],
            "EXFILTRATION": [
                "Begins silent download of entire database",
                "Exfiltrates sensitive files to attacker server",
                "Copies customer data to external storage",
            ],
            "EXECUTION": [
                "Executes malicious code inside cloud function",
                "Deploys cryptominer on compromised compute",
                "Installs backdoor for persistent access",
            ],
            "IMPACT": [
                "Full project access achieved — game over",
                "Ransomware deployed across all resources",
                "All data exfiltrated — breach complete",
            ],
        }

        step_type   = step.get("type", "RECONNAISSANCE")
        actions     = action_map.get(step_type, [step.get("action", "")])
        step_num    = step.get("step", 1)
        action_idx  = (step_num - 1) % len(actions)
        return actions[action_idx]

    def generate_timeline(self, chain, persona="apt"):
        steps    = chain["steps"]
        timeline = []

        for i, step in enumerate(steps):
            seconds = self._get_timing(i, persona)
            timeline.append({
                "time":     self._format_time(seconds),
                "seconds":  seconds,
                "action":   self._get_cinematic_action(step),
                "resource": step.get("resource", ""),
                "type":     step.get("type", ""),
                "step":     i + 1,
            })

        return timeline

    def display_timeline(self, chain, persona="apt"):
        persona_labels = {
            "apt":          ("APT Group",    "red"),
            "intermediate": ("Intermediate", "yellow"),
            "script_kiddie":("Script Kiddie","green"),
        }

        label, color = persona_labels.get(persona, ("APT Group", "red"))

        console.print(Panel.fit(
            f"[bold {color}]🎬 Attack Replay Timeline[/bold {color}]\n"
            f"[white]Chain: {chain['title']}[/white]\n"
            f"[white]Attacker: {label}[/white]\n"
            f"[dim]Risk Score: {chain['risk_score']}/100[/dim]",
            border_style=color
        ))

        timeline = self.generate_timeline(chain, persona)

        console.print()

        type_colors = {
            "RECONNAISSANCE":     "dim white",
            "INITIAL_ACCESS":     "yellow",
            "CREDENTIAL_ACCESS":  "orange3",
            "PRIVILEGE_ESCALATION":"red",
            "LATERAL_MOVEMENT":   "orange3",
            "DARK_WEB_RECON":     "magenta",
            "EXFILTRATION":       "red",
            "EXECUTION":          "red",
            "IMPACT":             "bold red",
        }

        type_emojis = {
            "RECONNAISSANCE":     "🔍",
            "INITIAL_ACCESS":     "🚪",
            "CREDENTIAL_ACCESS":  "🔑",
            "PRIVILEGE_ESCALATION":"⬆️",
            "LATERAL_MOVEMENT":   "➡️",
            "DARK_WEB_RECON":     "🌍",
            "EXFILTRATION":       "📤",
            "EXECUTION":          "💻",
            "IMPACT":             "💀",
        }

        for i, event in enumerate(timeline):
            step_color = type_colors.get(event["type"], "white")
            emoji      = type_emojis.get(event["type"], "•")

            is_last = i == len(timeline) - 1

            console.print(
                f"  [{color}][{event['time']}][/{color}] "
                f"{emoji} "
                f"[{step_color}]{event['action']}[/{step_color}]"
            )

            if event["resource"]:
                console.print(
                    f"           [dim]→ Resource: {event['resource']}[/dim]"
                )

            if not is_last:
                console.print(f"  [dim]       │[/dim]")

        # Final impact
        total_time = self._format_time(
            self._get_timing(len(timeline), persona)
        )
        console.print()
        console.print(Panel(
            f"[bold red]💀 BREACH COMPLETE[/bold red]\n"
            f"[white]Total time: {total_time}[/white]\n"
            f"[white]Attacker: {label}[/white]\n"
            f"[red]Chain: {chain['title']}[/red]",
            border_style="red"
        ))

    def display_all_personas(self, chain):
        console.print(
            f"\n[bold red]🎬 Full Attack Replay — All Personas[/bold red]\n"
            f"[dim]Chain: {chain['title']}[/dim]\n"
        )
        for persona in ["script_kiddie", "intermediate", "apt"]:
            self.display_timeline(chain, persona)
            console.print()

    def display_all_chains(self, persona="apt"):
        console.print(
            "\n[bold red]🎬 Attack Replay Timeline — All Chains[/bold red]\n"
        )
        for chain in self.chains:
            self.display_timeline(chain, persona)
            console.print()

    def generate_script(self, chain, persona="apt"):
        timeline = self.generate_timeline(chain, persona)
        script   = []

        script.append("=" * 60)
        script.append(f"ATTACK REPLAY SCRIPT")
        script.append(f"Chain: {chain['title']}")
        script.append(
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )
        script.append("=" * 60)
        script.append("")

        for event in timeline:
            script.append(f"[{event['time']}] {event['action']}")
            if event["resource"]:
                script.append(f"         Resource: {event['resource']}")
            script.append("")

        return "\n".join(script)