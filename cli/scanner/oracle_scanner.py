import requests
import json
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from cli.config import config

console = Console()

class OracleScanner:
    def __init__(self, tenancy_id=None, region=None):
        self.tenancy_id = tenancy_id or config.ORACLE_TENANCY_ID
        self.region     = region or config.ORACLE_REGION
        self.findings   = []
        self.oci        = None
        self._authenticate()

    # ─────────────────────────────────────────────
    #  AUTH
    # ─────────────────────────────────────────────
    def _authenticate(self):
        try:
            import oci
            if config.ORACLE_CONFIG_FILE:
                self.oci_config = oci.config.from_file(
                    config.ORACLE_CONFIG_FILE
                )
            else:
                self.oci_config = {
                    "tenancy":     config.ORACLE_TENANCY_ID,
                    "user":        config.ORACLE_USER_ID,
                    "fingerprint": config.ORACLE_FINGERPRINT,
                    "key_file":    config.ORACLE_KEY_FILE,
                    "region":      config.ORACLE_REGION,
                }
                oci.config.validate_config(self.oci_config)

            console.print("[green]✓ Oracle Cloud Authentication successful[/green]")

        except Exception as e:
            console.print(f"[red]✗ Oracle Auth failed: {e}[/red]")
            self.oci_config = None

    # ─────────────────────────────────────────────
    #  1. OBJECT STORAGE BUCKETS
    # ─────────────────────────────────────────────
    def scan_object_storage(self):
        console.print("\n[yellow]💀 Scanning Oracle Object Storage...[/yellow]")
        try:
            import oci

            os_client = oci.object_storage.ObjectStorageClient(self.oci_config)
            namespace  = os_client.get_namespace().data

            # List all compartments first
            identity = oci.identity.IdentityClient(self.oci_config)
            compartments = identity.list_compartments(
                self.tenancy_id,
                compartment_id_in_subtree=True
            ).data

            all_compartments = [self.tenancy_id] + [c.id for c in compartments]

            for comp_id in all_compartments:
                try:
                    buckets = os_client.list_buckets(
                        namespace_name=namespace,
                        compartment_id=comp_id
                    ).data

                    for bucket in buckets:
                        name = bucket.name

                        # Get bucket details
                        try:
                            details = os_client.get_bucket(
                                namespace_name=namespace,
                                bucket_name=name
                            ).data

                            # Check public access
                            if details.public_access_type != "NoPublicAccess":
                                finding = {
                                    "type": "OCI_PUBLIC_BUCKET",
                                    "severity": "CRITICAL",
                                    "resource": name,
                                    "detail": (
                                        f"Oracle bucket '{name}' is public: "
                                        f"{details.public_access_type}"
                                    ),
                                    "chain_potential": True,
                                    "cloud": "oracle"
                                }
                                self.findings.append(finding)
                                console.print(
                                    f"  [red]🔴 CRITICAL: Public bucket → {name}[/red]"
                                )

                            # Check versioning
                            if details.versioning != "Enabled":
                                finding = {
                                    "type": "OCI_BUCKET_NO_VERSIONING",
                                    "severity": "LOW",
                                    "resource": name,
                                    "detail": f"Bucket '{name}' has no versioning",
                                    "chain_potential": False,
                                    "cloud": "oracle"
                                }
                                self.findings.append(finding)

                        except Exception:
                            pass

                except Exception:
                    pass

            console.print("[green]  ✓ Object Storage scan complete[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Object Storage scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  2. IAM POLICIES
    # ─────────────────────────────────────────────
    def scan_iam_policies(self):
        console.print("\n[yellow]💀 Scanning Oracle IAM Policies...[/yellow]")
        try:
            import oci

            identity = oci.identity.IdentityClient(self.oci_config)
            policies = identity.list_policies(self.tenancy_id).data

            dangerous_keywords = [
                "allow any-user",
                "allow group administrators",
                "manage all-resources",
                "inspect all-resources",
            ]

            for policy in policies:
                name       = policy.name
                statements = policy.statements or []

                for stmt in statements:
                    stmt_lower = stmt.lower()
                    for keyword in dangerous_keywords:
                        if keyword in stmt_lower:
                            finding = {
                                "type": "OCI_DANGEROUS_POLICY",
                                "severity": "CRITICAL",
                                "resource": f"Policy: {name}",
                                "detail": (
                                    f"Dangerous IAM policy '{name}': {stmt[:80]}"
                                ),
                                "chain_potential": True,
                                "cloud": "oracle"
                            }
                            self.findings.append(finding)
                            console.print(
                                f"  [red]🔴 CRITICAL: Dangerous policy → {name}[/red]"
                            )
                            break

            console.print(
                f"  [green]✓ Scanned {len(policies)} IAM policies[/green]"
            )

        except Exception as e:
            console.print(f"  [red]✗ IAM policy scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  3. NETWORK SECURITY GROUPS
    # ─────────────────────────────────────────────
    def scan_network_security(self):
        console.print("\n[yellow]💀 Scanning Oracle Network Security...[/yellow]")
        try:
            import oci

            identity = oci.identity.IdentityClient(self.oci_config)
            compartments = identity.list_compartments(
                self.tenancy_id,
                compartment_id_in_subtree=True
            ).data

            all_compartments = [self.tenancy_id] + [c.id for c in compartments]
            network = oci.core.VirtualNetworkClient(self.oci_config)

            for comp_id in all_compartments:
                try:
                    # Check Security Lists
                    sec_lists = network.list_security_lists(
                        compartment_id=comp_id
                    ).data

                    for sl in sec_lists:
                        name   = sl.display_name
                        rules  = sl.ingress_security_rules or []

                        for rule in rules:
                            source = rule.source or ""
                            if source == "0.0.0.0/0":
                                tcp = rule.tcp_options
                                port = "ALL"
                                if tcp and tcp.destination_port_range:
                                    port = (
                                        f"{tcp.destination_port_range.min}"
                                        f"-{tcp.destination_port_range.max}"
                                    )

                                severity = "CRITICAL" if port in ["22", "3389", "22-22", "3389-3389"] else "HIGH"
                                finding  = {
                                    "type": "OCI_OPEN_SECURITY_LIST",
                                    "severity": severity,
                                    "resource": name,
                                    "detail": (
                                        f"Security list '{name}' allows "
                                        f"port {port} from 0.0.0.0/0"
                                    ),
                                    "chain_potential": True,
                                    "cloud": "oracle"
                                }
                                self.findings.append(finding)
                                color = "red" if severity == "CRITICAL" else "orange3"
                                emoji = "🔴" if severity == "CRITICAL" else "🟠"
                                console.print(
                                    f"  [{color}]{emoji} {severity}: "
                                    f"Port {port} open → {name}[/{color}]"
                                )

                except Exception:
                    pass

            console.print("[green]  ✓ Network security scan complete[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Network security scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  4. COMPUTE INSTANCES
    # ─────────────────────────────────────────────
    def scan_compute_instances(self):
        console.print("\n[yellow]💀 Scanning Oracle Compute Instances...[/yellow]")
        try:
            import oci

            identity = oci.identity.IdentityClient(self.oci_config)
            compartments = identity.list_compartments(
                self.tenancy_id,
                compartment_id_in_subtree=True
            ).data

            all_compartments = [self.tenancy_id] + [c.id for c in compartments]
            compute = oci.core.ComputeClient(self.oci_config)

            total_instances = 0

            for comp_id in all_compartments:
                try:
                    instances = compute.list_instances(
                        compartment_id=comp_id
                    ).data

                    for instance in instances:
                        total_instances += 1
                        name  = instance.display_name
                        state = instance.lifecycle_state

                        # Check metadata service v1 (no auth required)
                        metadata = instance.instance_options
                        if metadata and hasattr(metadata, 'are_legacy_imds_endpoints_disabled'):
                            if not metadata.are_legacy_imds_endpoints_disabled:
                                finding = {
                                    "type": "OCI_INSTANCE_IMDS_V1",
                                    "severity": "HIGH",
                                    "resource": name,
                                    "detail": (
                                        f"Instance '{name}' has IMDSv1 enabled "
                                        f"— metadata service without auth"
                                    ),
                                    "chain_potential": True,
                                    "cloud": "oracle"
                                }
                                self.findings.append(finding)
                                console.print(
                                    f"  [orange3]🟠 HIGH: IMDSv1 enabled → {name}[/orange3]"
                                )

                except Exception:
                    pass

            console.print(
                f"  [green]✓ Scanned {total_instances} compute instances[/green]"
            )

        except Exception as e:
            console.print(f"  [red]✗ Compute scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  5. AUDIT LOGGING
    # ─────────────────────────────────────────────
    def scan_audit_logging(self):
        console.print("\n[yellow]💀 Scanning Oracle Audit Logging...[/yellow]")
        try:
            import oci

            audit = oci.audit.AuditClient(self.oci_config)
            config_data = audit.get_configuration(
                tenancy_id=self.tenancy_id
            ).data

            retention = config_data.retention_period_days or 0

            if retention < 90:
                finding = {
                    "type": "OCI_SHORT_AUDIT_RETENTION",
                    "severity": "MEDIUM",
                    "resource": "Tenancy Audit",
                    "detail": (
                        f"Audit log retention is only {retention} days "
                        f"(recommended: 90+ days)"
                    ),
                    "chain_potential": False,
                    "cloud": "oracle"
                }
                self.findings.append(finding)
                console.print(
                    f"  [yellow]🟡 MEDIUM: Short audit retention: {retention} days[/yellow]"
                )
            else:
                console.print(
                    f"  [green]✓ Audit retention OK: {retention} days[/green]"
                )

        except Exception as e:
            console.print(f"  [red]✗ Audit scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  FULL SCAN
    # ─────────────────────────────────────────────
    def run_full_scan(self):
        console.print(Panel.fit(
            "[bold red]💀 SkullMap Oracle Cloud Scanner[/bold red]\n"
            f"[white]Tenancy: {self.tenancy_id}[/white]\n"
            f"[white]Region:  {self.region}[/white]\n"
            "[dim]Scanning: Storage | IAM | Network | Compute | Audit[/dim]",
            border_style="red"
        ))

        self.scan_object_storage()
        self.scan_iam_policies()
        self.scan_network_security()
        self.scan_compute_instances()
        self.scan_audit_logging()

        self._show_results()
        return self.findings

    def _show_results(self):
        console.print("\n")
        table = Table(
            title="💀 SkullMap Oracle Cloud Findings",
            border_style="red"
        )
        table.add_column("Severity", style="bold")
        table.add_column("Type")
        table.add_column("Resource")
        table.add_column("Chain Risk")

        severity_colors = {
            "CRITICAL": "[red]CRITICAL[/red]",
            "HIGH":     "[orange3]HIGH[/orange3]",
            "MEDIUM":   "[yellow]MEDIUM[/yellow]",
            "LOW":      "[green]LOW[/green]",
        }

        for f in self.findings:
            table.add_row(
                severity_colors.get(f["severity"], f["severity"]),
                f["type"],
                f["resource"],
                "[red]YES 🔗[/red]" if f["chain_potential"] else "[green]NO[/green]"
            )

        console.print(table)
        console.print(f"\n[bold]Total Oracle findings: {len(self.findings)}[/bold]")
        chain_risks = [f for f in self.findings if f["chain_potential"]]
        console.print(f"[red]Chain-exploitable: {len(chain_risks)}[/red]")