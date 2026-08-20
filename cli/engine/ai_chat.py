import google.generativeai as genai
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from cli.config import config

console = Console()

genai.configure(api_key=config.GEMINI_API_KEY)

class AISecurityChat:
    def __init__(self, findings=None, chains=None, project_id="unknown"):
        self.findings   = findings or []
        self.chains     = chains or []
        self.project_id = project_id
        self.model      = genai.GenerativeModel("gemini-1.5-flash")
        self.history    = []

        # Build context
        self.context = self._build_context()

    def _build_context(self):
        findings_text = ""
        for f in self.findings:
            findings_text += (
                f"- [{f['severity']}] {f['type']}: "
                f"{f['resource']} — {f['detail']}\n"
            )

        chains_text = ""
        for c in self.chains:
            chains_text += f"- {c['title']} (Risk: {c['risk_score']}/100)\n"
            for step in c["steps"]:
                chains_text += f"  → {step['action']}\n"

        return f"""You are SkullMap AI — an elite cloud security expert and penetration tester.

You have just scanned the following infrastructure:

PROJECT: {self.project_id}

FINDINGS:
{findings_text if findings_text else "No findings yet — scan not run"}

ATTACK CHAINS:
{chains_text if chains_text else "No chains found yet"}

Your personality:
- You are direct, technical, and knowledgeable
- You speak like a senior pentester
- You give actionable advice
- You warn about real dangers
- You use emojis occasionally
- Keep responses under 300 words unless asked for detail
- Always relate answers back to the actual findings above

Answer questions about:
- Security risks in their infrastructure
- How to fix specific issues
- What attackers would do
- Compliance status
- Cloud security best practices
- The specific findings and chains found"""

    def _send_message(self, user_message):
        try:
            # Build full conversation
            messages = [{"role": "user", "parts": [self.context]}]

            for h in self.history:
                messages.append({
                    "role":  h["role"],
                    "parts": [h["content"]]
                })

            messages.append({
                "role":  "user",
                "parts": [user_message]
            })

            response = self.model.generate_content(
                messages[-1]["parts"][0]
                if len(messages) == 1
                else "\n\n".join([
                    f"CONTEXT: {self.context}",
                    "CONVERSATION SO FAR:",
                    *[
                        f"{h['role'].upper()}: {h['content']}"
                        for h in self.history
                    ],
                    f"USER: {user_message}",
                    "Respond as SkullMap AI:"
                ])
            )

            ai_response = response.text

            # Save to history
            self.history.append({
                "role":    "user",
                "content": user_message
            })
            self.history.append({
                "role":    "assistant",
                "content": ai_response
            })

            return ai_response

        except Exception as e:
            return f"Error: {e}"

    def quick_answer(self, question):
        console.print(
            f"\n[bold red]💀 SkullMap AI:[/bold red] "
            f"[dim]{question}[/dim]\n"
        )
        response = self._send_message(question)
        console.print(Panel(
            Markdown(response),
            title="[bold red]💀 SkullMap AI Response[/bold red]",
            border_style="red"
        ))
        return response

    def start_chat(self):
        console.print()
        console.print(
            "  ╔══════════════════════════════════════════╗",
            style="bold red"
        )
        console.print(
            "  ║     🤖  SKULLMAP AI SECURITY CHAT        ║",
            style="bold red"
        )
        console.print(
            "  ║     Type 'exit' to quit                  ║",
            style="bold red"
        )
        console.print(
            "  ╚══════════════════════════════════════════╝",
            style="bold red"
        )
        console.print()

        console.print(
            "[dim]Example questions:[/dim]"
        )
        console.print(
            "[dim]  → What is the biggest risk in my infrastructure?[/dim]"
        )
        console.print(
            "[dim]  → What would a hacker do first?[/dim]"
        )
        console.print(
            "[dim]  → How do I fix the public S3 bucket?[/dim]"
        )
        console.print(
            "[dim]  → Am I GDPR compliant?[/dim]"
        )
        console.print(
            "[dim]  → Show me the worst attack chain[/dim]"
        )
        console.print()

        while True:
            try:
                user_input = input("  You: ").strip()

                if not user_input:
                    continue

                if user_input.lower() in ["exit", "quit", "q", "bye"]:
                    console.print(
                        "\n  [bold red]💀 SkullMap AI: "
                        "Stay secure! Goodbye.[/bold red]\n"
                    )
                    break

                console.print(
                    "\n  [bold red]💀 SkullMap AI is thinking...[/bold red]"
                )

                response = self._send_message(user_input)

                console.print(Panel(
                    Markdown(response),
                    title="[bold red]💀 SkullMap AI[/bold red]",
                    border_style="red"
                ))
                console.print()

            except KeyboardInterrupt:
                console.print(
                    "\n\n  [yellow]Chat ended.[/yellow]\n"
                )
                break
            except Exception as e:
                console.print(f"  [red]Error: {e}[/red]")

    def natural_language_scan(self, question):
        console.print(
            f"\n[yellow]🔍 Processing: {question}[/yellow]\n"
        )

        prompt = f"""The user asked: "{question}"

Based on this question, determine:
1. What type of scan they need
2. What specific check to perform
3. Answer their question based on current findings

Current findings:
{chr(10).join([f"- {f['type']}: {f['resource']}" for f in self.findings])}

Respond with:
- Direct answer to their question
- Relevant findings from the scan
- Recommended action

Keep it concise and actionable."""

        response = self._send_message(prompt)

        console.print(Panel(
            Markdown(response),
            title=f"[bold red]💀 Answer: {question[:40]}...[/bold red]",
            border_style="red"
        ))

        return response