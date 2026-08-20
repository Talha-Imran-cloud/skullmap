import google.generativeai as genai
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from cli.config import config

console = Console()
genai.configure(api_key=config.GEMINI_API_KEY)

TOPICS = {
    "1": {
        "name": "S3 Bucket Attacks",
        "cloud": "AWS",
        "description": "Learn how attackers find and exploit public S3 buckets"
    },
    "2": {
        "name": "IAM Privilege Escalation",
        "cloud": "Multi-Cloud",
        "description": "How attackers abuse overprivileged IAM roles"
    },
    "3": {
        "name": "Kubernetes Attack Chains",
        "cloud": "K8s",
        "description": "Dashboard exposure to full cluster compromise"
    },
    "4": {
        "name": "Supply Chain Attacks",
        "cloud": "Multi-Cloud",
        "description": "How attackers use your dependencies against you"
    },
    "5": {
        "name": "Cloud Lateral Movement",
        "cloud": "GCP/AWS/Azure",
        "description": "Moving from one service to another undetected"
    },
    "6": {
        "name": "Dark Web Credential Attacks",
        "cloud": "Multi-Cloud",
        "description": "How leaked creds lead to full cloud takeover"
    },
    "7": {
        "name": "Zero Trust Architecture",
        "cloud": "Multi-Cloud",
        "description": "Understanding and implementing Zero Trust"
    },
    "8": {
        "name": "Cloud Ransomware",
        "cloud": "Multi-Cloud",
        "description": "How ransomware gangs target cloud infrastructure"
    },
}

class TrainingMode:
    def __init__(self):
        self.model = genai.GenerativeModel("gemini-1.5-flash")
        self.score = 0
        self.total = 0

    def _generate_lesson(self, topic):
        prompt = f"""You are a senior cloud security trainer teaching: {topic['name']}

Create a concise security lesson that includes:

1. **What is it?** (2-3 sentences)
2. **Real World Example** (a famous breach that used this attack)
3. **How Attackers Do It** (step by step — 3-4 steps)
4. **How to Detect It** (2-3 detection methods)
5. **How to Fix It** (2-3 specific fixes with commands)

Keep it technical but clear. Use emojis. Max 400 words.
Cloud context: {topic['cloud']}"""

        try:
            response = self.model.generate_content(prompt)
            return response.text
        except Exception as e:
            return f"Error generating lesson: {e}"

    def _generate_quiz(self, topic):
        prompt = f"""Create exactly 3 multiple choice quiz questions about: {topic['name']}

Format EXACTLY like this for each question:

Q1: [Question text]
A) [Option A]
B) [Option B]
C) [Option C]
D) [Option D]
ANSWER: [Correct letter]
EXPLANATION: [Why this is correct — 1 sentence]

Q2: [Question text]
A) [Option A]
B) [Option B]
C) [Option C]
D) [Option D]
ANSWER: [Correct letter]
EXPLANATION: [Why this is correct — 1 sentence]

Q3: [Question text]
A) [Option A]
B) [Option B]
C) [Option C]
D) [Option D]
ANSWER: [Correct letter]
EXPLANATION: [Why this is correct — 1 sentence]

Make questions practical and scenario-based."""

        try:
            response = self.model.generate_content(prompt)
            return response.text
        except Exception as e:
            return f"Error generating quiz: {e}"

    def _parse_quiz(self, quiz_text):
        questions = []
        blocks    = quiz_text.strip().split("\n\n")

        for block in blocks:
            lines = block.strip().split("\n")
            if not lines or not lines[0].startswith("Q"):
                continue

            q = {
                "question":    "",
                "options":     {},
                "answer":      "",
                "explanation": ""
            }

            for line in lines:
                line = line.strip()
                if line.startswith("Q") and ":" in line:
                    q["question"] = line.split(":", 1)[1].strip()
                elif line.startswith("A)"):
                    q["options"]["A"] = line[2:].strip()
                elif line.startswith("B)"):
                    q["options"]["B"] = line[2:].strip()
                elif line.startswith("C)"):
                    q["options"]["C"] = line[2:].strip()
                elif line.startswith("D)"):
                    q["options"]["D"] = line[2:].strip()
                elif line.startswith("ANSWER:"):
                    q["answer"] = line.split(":", 1)[1].strip()
                elif line.startswith("EXPLANATION:"):
                    q["explanation"] = line.split(":", 1)[1].strip()

            if q["question"] and q["options"] and q["answer"]:
                questions.append(q)

        return questions

    def _run_quiz(self, questions, topic_name):
        console.print(Panel(
            f"[bold red]🎯 Quiz Time — {topic_name}[/bold red]\n"
            "[dim]Answer each question (A/B/C/D)[/dim]",
            border_style="red"
        ))

        correct = 0

        for i, q in enumerate(questions, 1):
            console.print(
                f"\n[bold white]Q{i}: {q['question']}[/bold white]\n"
            )
            for letter, option in q["options"].items():
                console.print(f"  [cyan]{letter})[/cyan] {option}")

            console.print()
            while True:
                try:
                    answer = input("  Your answer (A/B/C/D): ").strip().upper()
                    if answer in ["A", "B", "C", "D"]:
                        break
                    console.print("[red]Please enter A, B, C or D[/red]")
                except KeyboardInterrupt:
                    return 0

            if answer == q["answer"]:
                correct += 1
                self.score += 1
                console.print(
                    f"  [green]✅ Correct! +1 point[/green]"
                )
            else:
                console.print(
                    f"  [red]❌ Wrong! Correct answer: {q['answer']}[/red]"
                )

            console.print(
                f"  [dim]💡 {q['explanation']}[/dim]"
            )

        self.total += len(questions)
        return correct

    def _show_topic_menu(self):
        console.print()
        console.print(
            "  ╔══════════════════════════════════════════╗",
            style="bold red"
        )
        console.print(
            "  ║     🎓  SKULLMAP TRAINING MODE           ║",
            style="bold red"
        )
        console.print(
            "  ╚══════════════════════════════════════════╝",
            style="bold red"
        )
        console.print()

        table_data = []
        for num, topic in TOPICS.items():
            table_data.append((num, topic["name"], topic["cloud"]))

        from rich.table import Table
        table = Table(border_style="red")
        table.add_column("No.", style="bold red",   width=5)
        table.add_column("Topic",                   width=30)
        table.add_column("Cloud",  style="dim",     width=15)

        for num, name, cloud in table_data:
            table.add_row(num, name, cloud)

        console.print(table)
        console.print()

    def learn_topic(self, topic_key):
        if topic_key not in TOPICS:
            console.print("[red]Invalid topic![/red]")
            return

        topic = TOPICS[topic_key]

        console.print(Panel(
            f"[bold red]🎓 Topic: {topic['name']}[/bold red]\n"
            f"[white]Cloud: {topic['cloud']}[/white]\n"
            f"[dim]{topic['description']}[/dim]",
            border_style="red"
        ))

        console.print(
            "\n[yellow]📚 Generating lesson...[/yellow]\n"
        )
        lesson = self._generate_lesson(topic)
        console.print(Panel(
            Markdown(lesson),
            title="[bold red]📚 Lesson[/bold red]",
            border_style="red"
        ))

        console.print(
            "\n[yellow]🎯 Generating quiz...[/yellow]\n"
        )
        quiz_text = self._generate_quiz(topic)
        questions = self._parse_quiz(quiz_text)

        if questions:
            correct = self._run_quiz(questions, topic["name"])
            pct     = int((correct / len(questions)) * 100) if questions else 0

            color = (
                "green"  if pct >= 80 else
                "yellow" if pct >= 50 else
                "red"
            )

            console.print(Panel(
                f"[bold {color}]Quiz Score: {correct}/{len(questions)} ({pct}%)[/bold {color}]\n\n"
                f"[white]Total XP earned: +{correct * 100} XP[/white]\n"
                f"[dim]Keep learning to improve your score![/dim]",
                title="[bold yellow]🏆 Quiz Result[/bold yellow]",
                border_style=color
            ))
        else:
            console.print(
                "[yellow]Quiz generation failed — try again[/yellow]"
            )

    def start_training(self):
        while True:
            self._show_topic_menu()

            try:
                choice = input(
                    "  Select topic (1-8) or 'q' to quit: "
                ).strip()

                if choice.lower() in ["q", "quit", "exit"]:
                    console.print(Panel(
                        f"[bold green]🏆 Training Session Complete![/bold green]\n\n"
                        f"[white]Total Score: {self.score}/{self.total}[/white]\n"
                        f"[white]XP Earned:   +{self.score * 100} XP[/white]\n"
                        f"[dim]Keep training to master cloud security![/dim]",
                        title="[bold green]🎓 Session Summary[/bold green]",
                        border_style="green"
                    ))
                    break

                if choice in TOPICS:
                    self.learn_topic(choice)
                else:
                    console.print(
                        "[red]Invalid choice — enter 1-8 or q[/red]"
                    )

            except KeyboardInterrupt:
                console.print(
                    "\n[yellow]Training ended.[/yellow]"
                )
                break