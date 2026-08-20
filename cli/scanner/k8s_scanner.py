import requests
import subprocess
import json
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from cli.config import config

console = Console()

class K8sScanner:
    def __init__(self, project_id=None):
        self.project_id = project_id
        self.findings = []

    def _run_kubectl(self, command):
        try:
            result = subprocess.run(
                f"kubectl {command} -o json",
                shell=True,
                capture_output=True,
                text=True,
                timeout=30
            )
            if result.returncode == 0:
                return json.loads(result.stdout)
            return None
        except Exception as e:
            console.print(f"  [red]✗ kubectl error: {e}[/red]")
            return None

    def scan_open_dashboard(self):
        console.print("\n[yellow]💀 Scanning Kubernetes Dashboard...[/yellow]")
        try:
            result = self._run_kubectl(
                "get svc -n kubernetes-dashboard kubernetes-dashboard"
            )
            if result:
                spec = result.get("spec", {})
                svc_type = spec.get("type", "")

                if svc_type in ["LoadBalancer", "NodePort"]:
                    finding = {
                        "type": "K8S_OPEN_DASHBOARD",
                        "severity": "CRITICAL",
                        "resource": "kubernetes-dashboard",
                        "detail": f"K8s Dashboard exposed via {svc_type}",
                        "chain_potential": True
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [red]🔴 CRITICAL: Dashboard exposed via {svc_type}![/red]"
                    )
                else:
                    console.print("  [green]✓ Dashboard not publicly exposed[/green]")

        except Exception as e:
            console.print(f"  [dim]Dashboard not found or kubectl not configured[/dim]")

    def scan_privileged_pods(self):
        console.print("\n[yellow]💀 Scanning Privileged Pods...[/yellow]")
        try:
            result = self._run_kubectl("get pods --all-namespaces")
            if not result:
                console.print("  [dim]No pods found or kubectl not configured[/dim]")
                return

            items = result.get("items", [])
            for pod in items:
                name = pod.get("metadata", {}).get("name", "unknown")
                namespace = pod.get("metadata", {}).get("namespace", "default")
                containers = pod.get("spec", {}).get("containers", [])

                for container in containers:
                    sec_ctx = container.get("securityContext", {})
                    privileged = sec_ctx.get("privileged", False)

                    if privileged:
                        finding = {
                            "type": "K8S_PRIVILEGED_POD",
                            "severity": "CRITICAL",
                            "resource": f"{namespace}/{name}",
                            "detail": f"Pod '{name}' running in privileged mode",
                            "chain_potential": True
                        }
                        self.findings.append(finding)
                        console.print(
                            f"  [red]🔴 CRITICAL: Privileged pod → {namespace}/{name}[/red]"
                        )

            console.print(f"  [green]✓ Scanned {len(items)} pods[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Pod scan error: {e}[/red]")

    def scan_rbac_misconfig(self):
        console.print("\n[yellow]💀 Scanning RBAC Misconfigurations...[/yellow]")
        try:
            result = self._run_kubectl("get clusterrolebindings")
            if not result:
                console.print("  [dim]RBAC not accessible[/dim]")
                return

            items = result.get("items", [])
            dangerous_roles = [
                "cluster-admin",
                "system:masters",
                "admin"
            ]

            for binding in items:
                role_ref = binding.get("roleRef", {})
                role_name = role_ref.get("name", "")
                subjects = binding.get("subjects", [])

                if role_name in dangerous_roles:
                    for subject in subjects:
                        subject_name = subject.get("name", "")
                        subject_kind = subject.get("kind", "")

                        if subject_name in ["system:anonymous", "system:unauthenticated"]:
                            finding = {
                                "type": "K8S_RBAC_MISCONFIG",
                                "severity": "CRITICAL",
                                "resource": f"ClusterRole: {role_name}",
                                "detail": f"Dangerous role '{role_name}' bound to '{subject_name}'",
                                "chain_potential": True
                            }
                            self.findings.append(finding)
                            console.print(
                                f"  [red]🔴 CRITICAL: {role_name} → {subject_name}[/red]"
                            )

            console.print(f"  [green]✓ Scanned {len(items)} RBAC bindings[/green]")

        except Exception as e:
            console.print(f"  [red]✗ RBAC scan error: {e}[/red]")

    def scan_exposed_secrets(self):
        console.print("\n[yellow]💀 Scanning Exposed K8s Secrets...[/yellow]")
        try:
            result = self._run_kubectl("get secrets --all-namespaces")
            if not result:
                console.print("  [dim]Secrets not accessible[/dim]")
                return

            items = result.get("items", [])
            risky_secrets = []

            for secret in items:
                name = secret.get("metadata", {}).get("name", "")
                namespace = secret.get("metadata", {}).get("namespace", "")
                secret_type = secret.get("type", "")

                # Check for default service account tokens
                if secret_type == "kubernetes.io/service-account-token":
                    annotations = secret.get("metadata", {}).get("annotations", {})
                    sa_name = annotations.get(
                        "kubernetes.io/service-account.name", ""
                    )
                    if sa_name == "default":
                        finding = {
                            "type": "K8S_EXPOSED_SECRET",
                            "severity": "HIGH",
                            "resource": f"{namespace}/{name}",
                            "detail": f"Default service account token exposed in {namespace}",
                            "chain_potential": True
                        }
                        self.findings.append(finding)
                        risky_secrets.append(name)

            if risky_secrets:
                console.print(
                    f"  [orange3]🟠 HIGH: {len(risky_secrets)} risky secrets found![/orange3]"
                )
            console.print(f"  [green]✓ Scanned {len(items)} secrets[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Secret scan error: {e}[/red]")

    def scan_network_policies(self):
        console.print("\n[yellow]💀 Scanning Network Policies...[/yellow]")
        try:
            result = self._run_kubectl("get networkpolicies --all-namespaces")
            if not result:
                finding = {
                    "type": "K8S_NO_NETWORK_POLICY",
                    "severity": "MEDIUM",
                    "resource": "cluster-wide",
                    "detail": "No network policies found — all pods can talk to each other",
                    "chain_potential": True
                }
                self.findings.append(finding)
                console.print(
                    "  [yellow]🟡 MEDIUM: No network policies — open pod communication![/yellow]"
                )
                return

            items = result.get("items", [])
            if len(items) == 0:
                finding = {
                    "type": "K8S_NO_NETWORK_POLICY",
                    "severity": "MEDIUM",
                    "resource": "cluster-wide",
                    "detail": "No network policies configured",
                    "chain_potential": False
                }
                self.findings.append(finding)
                console.print("  [yellow]🟡 MEDIUM: No network policies found[/yellow]")
            else:
                console.print(f"  [green]✓ {len(items)} network policies configured[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Network policy scan error: {e}[/red]")

    def run_full_scan(self):
        console.print(Panel.fit(
            "[bold red]💀 SkullMap Kubernetes Scanner[/bold red]\n"
            f"[white]Project: {self.project_id}[/white]\n"
            "[dim]Scanning: Dashboard | Pods | RBAC | Secrets | Network[/dim]",
            border_style="red"
        ))

        self.scan_open_dashboard()
        self.scan_privileged_pods()
        self.scan_rbac_misconfig()
        self.scan_exposed_secrets()
        self.scan_network_policies()

        # Show results
        self._display_results()
        return self.findings

    def _display_results(self):
        if not self.findings:
            console.print("\n[green]✓ No K8s misconfigurations found![/green]")
            return

        table = Table(
            title="💀 Kubernetes Findings",
            border_style="red"
        )
        table.add_column("Severity", style="bold", width=10)
        table.add_column("Type", width=25)
        table.add_column("Resource", width=30)
        table.add_column("Chain Risk", width=10)

        severity_colors = {
            "CRITICAL": "[red]CRITICAL[/red]",
            "HIGH":     "[orange3]HIGH[/orange3]",
            "MEDIUM":   "[yellow]MEDIUM[/yellow]",
            "LOW":      "[green]LOW[/green]"
        }

        for f in self.findings:
            table.add_row(
                severity_colors.get(f["severity"], f["severity"]),
                f["type"],
                f["resource"],
                "[red]YES 🔗[/red]" if f["chain_potential"] else "[green]NO[/green]"
            )

        console.print(table)
        console.print(f"\n[bold]K8s findings: {len(self.findings)}[/bold]")
        chain_risks = [f for f in self.findings if f["chain_potential"]]
        console.print(f"[red]Chain-exploitable: {len(chain_risks)}[/red]")