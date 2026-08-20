from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

class ZeroTrustScorer:
    def __init__(self, chains, findings):
        self.chains   = chains
        self.findings = findings

    def _score_identity(self):
        score    = 10
        issues   = []
        demerits = 0

        bad_types = [
            "OVERPRIVILEGED_IAM",
            "AWS_OVERPRIVILEGED_IAM",
            "AZURE_OVERPRIVILEGED_RBAC",
            "OCI_DANGEROUS_POLICY",
            "AWS_ROOT_ACCESS_KEY",
            "K8S_RBAC_MISCONFIG",
        ]

        for f in self.findings:
            if f["type"] in bad_types:
                if f["severity"] == "CRITICAL":
                    demerits += 3
                    issues.append(f"Critical IAM issue: {f['resource']}")
                elif f["severity"] == "HIGH":
                    demerits += 2
                    issues.append(f"High IAM issue: {f['resource']}")
                else:
                    demerits += 1

        score = max(0, score - demerits)
        return score, issues

    def _score_device(self):
        score  = 10
        issues = []

        k8s_bad = [
            "K8S_PRIVILEGED_POD",
            "K8S_OPEN_DASHBOARD",
            "K8S_NO_NETWORK_POLICY",
        ]

        demerits = 0
        for f in self.findings:
            if f["type"] in k8s_bad:
                demerits += 2
                issues.append(f"Device security issue: {f['resource']}")

        score = max(0, score - demerits)
        return score, issues

    def _score_network(self):
        score  = 10
        issues = []

        network_bad = [
            "AWS_OPEN_SECURITY_GROUP",
            "OCI_OPEN_SECURITY_LIST",
            "AZURE_OPEN_NSG",
            "K8S_NO_NETWORK_POLICY",
        ]

        demerits = 0
        for f in self.findings:
            if f["type"] in network_bad:
                if f["severity"] == "CRITICAL":
                    demerits += 3
                    issues.append(
                        f"Critical network exposure: {f['resource']}"
                    )
                elif f["severity"] == "HIGH":
                    demerits += 2
                    issues.append(
                        f"High network risk: {f['resource']}"
                    )
                else:
                    demerits += 1

        score = max(0, score - demerits)
        return score, issues

    def _score_application(self):
        score  = 10
        issues = []

        app_bad = [
            "UNAUTHENTICATED_FUNCTION",
            "AWS_PUBLIC_LAMBDA",
            "AZURE_FUNCTION_NO_AUTH",
            "AWS_LAMBDA_ENV_SECRET",
            "SUPPLY_CHAIN_SECRET_EXPOSED",
        ]

        demerits = 0
        for f in self.findings:
            if f["type"] in app_bad:
                demerits += 2
                issues.append(
                    f"Application security issue: {f['resource']}"
                )

        score = max(0, score - demerits)
        return score, issues

    def _score_data(self):
        score  = 10
        issues = []

        data_bad = [
            "PUBLIC_BUCKET",
            "AWS_PUBLIC_S3",
            "AWS_S3_NO_ENCRYPTION",
            "AZURE_PUBLIC_STORAGE",
            "OCI_PUBLIC_BUCKET",
            "BUCKET_NO_VERSIONING",
        ]

        demerits = 0
        for f in self.findings:
            if f["type"] in data_bad:
                if f["severity"] == "CRITICAL":
                    demerits += 3
                    issues.append(
                        f"Critical data exposure: {f['resource']}"
                    )
                elif f["severity"] == "HIGH":
                    demerits += 2
                else:
                    demerits += 1

        score = max(0, score - demerits)
        return score, issues

    def _score_visibility(self):
        score  = 10
        issues = []

        vis_bad = [
            "AWS_NO_CLOUDTRAIL",
            "AWS_CLOUDTRAIL_DISABLED",
            "OCI_SHORT_AUDIT_RETENTION",
        ]

        demerits = 0
        for f in self.findings:
            if f["type"] in vis_bad:
                demerits += 3
                issues.append(
                    f"Logging/visibility issue: {f['resource']}"
                )

        score = max(0, score - demerits)
        return score, issues

    def _get_star_rating(self, score, max_score=10):
        percentage = (score / max_score) * 5
        full_stars = int(percentage)
        empty      = 5 - full_stars
        return "⭐" * full_stars + "☆" * empty

    def _get_grade(self, total, max_total=60):
        pct = (total / max_total) * 100
        if pct >= 90: return "A", "green"
        if pct >= 75: return "B", "yellow"
        if pct >= 60: return "C", "orange3"
        if pct >= 40: return "D", "red"
        return "F", "bold red"

    def calculate_scores(self):
        id_score,  id_issues  = self._score_identity()
        dev_score, dev_issues = self._score_device()
        net_score, net_issues = self._score_network()
        app_score, app_issues = self._score_application()
        dat_score, dat_issues = self._score_data()
        vis_score, vis_issues = self._score_visibility()

        total = (
            id_score + dev_score + net_score +
            app_score + dat_score + vis_score
        )

        return {
            "identity":    {"score": id_score,  "issues": id_issues,  "max": 10},
            "device":      {"score": dev_score, "issues": dev_issues, "max": 10},
            "network":     {"score": net_score, "issues": net_issues, "max": 10},
            "application": {"score": app_score, "issues": app_issues, "max": 10},
            "data":        {"score": dat_score, "issues": dat_issues, "max": 10},
            "visibility":  {"score": vis_score, "issues": vis_issues, "max": 10},
            "total":       total,
            "max_total":   60,
        }

    def display_zero_trust_report(self):
        scores = self.calculate_scores()
        total  = scores["total"]
        grade, gcolor = self._get_grade(total)

        console.print()
        console.print(
            "  ╔══════════════════════════════════════════╗",
            style="bold red"
        )
        console.print(
            "  ║     🔐  ZERO TRUST ASSESSMENT REPORT     ║",
            style="bold red"
        )
        console.print(
            "  ╚══════════════════════════════════════════╝",
            style="bold red"
        )
        console.print()

        # Pillars table
        table = Table(
            title="🔐 Zero Trust Pillars",
            border_style="red"
        )
        table.add_column("Pillar",       style="white",  width=15)
        table.add_column("Score",        style="bold",   width=10)
        table.add_column("Rating",       style="yellow", width=12)
        table.add_column("Status",       style="bold",   width=10)
        table.add_column("Issues",       style="dim",    width=30)

        pillar_labels = {
            "identity":    "🧑 Identity",
            "device":      "💻 Device",
            "network":     "🌐 Network",
            "application": "⚙️  Application",
            "data":        "📊 Data",
            "visibility":  "👁  Visibility",
        }

        for key, label in pillar_labels.items():
            pillar = scores[key]
            score  = pillar["score"]
            stars  = self._get_star_rating(score)
            pct    = (score / pillar["max"]) * 100

            if pct >= 80:
                status = "[green]✅ GOOD[/green]"
            elif pct >= 50:
                status = "[yellow]⚠️  WARN[/yellow]"
            else:
                status = "[red]❌ FAIL[/red]"

            issues_text = (
                pillar["issues"][0][:28]
                if pillar["issues"]
                else "No issues"
            )

            table.add_row(
                label,
                f"{score}/{pillar['max']}",
                stars,
                status,
                issues_text
            )

        console.print(table)

        # Overall score
        pct = int((total / 60) * 100)
        console.print(Panel(
            f"[bold {gcolor}]  Zero Trust Grade:  {grade}[/bold {gcolor}]\n"
            f"[white]  Overall Score:     {total}/60 ({pct}%)[/white]\n"
            f"[white]  Rating:            "
            f"{self._get_star_rating(total, 60)}[/white]\n\n"
            f"[dim]  Based on NIST Zero Trust Architecture (SP 800-207)[/dim]",
            title="[bold red]🔐 Zero Trust Overall Score[/bold red]",
            border_style="red"
        ))

        # Recommendations
        failed = [
            k for k, v in scores.items()
            if k not in ["total", "max_total"]
            and v["score"] < 5
        ]

        if failed:
            recs = "\n".join([
                f"  [red]❌ Fix {f.upper()} pillar immediately[/red]"
                for f in failed
            ])
            console.print(Panel(
                recs,
                title="[bold yellow]⚡ Zero Trust Recommendations[/bold yellow]",
                border_style="yellow"
            ))

        return scores