import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from cli.config import config

console = Console()

class AWSScanner:
    def __init__(self, profile=None, region="us-east-1"):
        self.profile = profile
        self.region  = region
        self.findings = []
        self.session  = None
        self._authenticate()

    def _authenticate(self):
        try:
            if self.profile:
                self.session = boto3.Session(
                    profile_name=self.profile,
                    region_name=self.region
                )
            else:
                self.session = boto3.Session(
                    aws_access_key_id     = config.AWS_ACCESS_KEY_ID,
                    aws_secret_access_key = config.AWS_SECRET_ACCESS_KEY,
                    aws_session_token     = config.AWS_SESSION_TOKEN,
                    region_name           = self.region
                )
            # Test connection
            sts = self.session.client("sts")
            identity = sts.get_caller_identity()
            account  = identity.get("Account", "unknown")
            console.print(f"[green]✓ AWS Authentication successful — Account: {account}[/green]")

        except NoCredentialsError:
            console.print("[red]✗ AWS credentials not found![/red]")
        except Exception as e:
            console.print(f"[red]✗ AWS Auth failed: {e}[/red]")

    # ─────────────────────────────────────────────
    #  1. S3 BUCKETS
    # ─────────────────────────────────────────────
    def scan_s3_buckets(self):
        console.print("\n[yellow]💀 Scanning AWS S3 Buckets...[/yellow]")
        try:
            s3 = self.session.client("s3")
            buckets = s3.list_buckets().get("Buckets", [])

            for bucket in buckets:
                name = bucket["Name"]

                # Check public ACL
                try:
                    acl = s3.get_bucket_acl(Bucket=name)
                    for grant in acl.get("Grants", []):
                        grantee = grant.get("Grantee", {})
                        uri = grantee.get("URI", "")
                        if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                            finding = {
                                "type": "AWS_PUBLIC_S3",
                                "severity": "CRITICAL",
                                "resource": name,
                                "detail": f"S3 bucket '{name}' is publicly accessible via ACL",
                                "chain_potential": True,
                                "cloud": "aws"
                            }
                            self.findings.append(finding)
                            console.print(f"  [red]🔴 CRITICAL: Public S3 bucket → {name}[/red]")
                except ClientError:
                    pass

                # Check public access block
                try:
                    pub = s3.get_public_access_block(Bucket=name)
                    config_block = pub.get("PublicAccessBlockConfiguration", {})
                    if not config_block.get("BlockPublicAcls", False):
                        finding = {
                            "type": "AWS_S3_NO_PUBLIC_BLOCK",
                            "severity": "HIGH",
                            "resource": name,
                            "detail": f"S3 bucket '{name}' — BlockPublicAcls is disabled",
                            "chain_potential": True,
                            "cloud": "aws"
                        }
                        self.findings.append(finding)
                        console.print(f"  [orange3]🟠 HIGH: No public block → {name}[/orange3]")
                except ClientError:
                    pass

                # Check encryption
                try:
                    s3.get_bucket_encryption(Bucket=name)
                except ClientError as e:
                    if "ServerSideEncryptionConfigurationNotFoundError" in str(e):
                        finding = {
                            "type": "AWS_S3_NO_ENCRYPTION",
                            "severity": "MEDIUM",
                            "resource": name,
                            "detail": f"S3 bucket '{name}' has no server-side encryption",
                            "chain_potential": False,
                            "cloud": "aws"
                        }
                        self.findings.append(finding)
                        console.print(f"  [yellow]🟡 MEDIUM: No encryption → {name}[/yellow]")

            console.print(f"  [green]✓ Scanned {len(buckets)} S3 buckets[/green]")

        except Exception as e:
            console.print(f"  [red]✗ S3 scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  2. IAM USERS & POLICIES
    # ─────────────────────────────────────────────
    def scan_iam(self):
        console.print("\n[yellow]💀 Scanning AWS IAM Users & Policies...[/yellow]")
        try:
            iam   = self.session.client("iam")
            users = iam.list_users().get("Users", [])

            dangerous_policies = [
                "arn:aws:iam::aws:policy/AdministratorAccess",
                "arn:aws:iam::aws:policy/IAMFullAccess",
                "arn:aws:iam::aws:policy/PowerUserAccess",
            ]

            for user in users:
                username = user["UserName"]

                # Check attached policies
                attached = iam.list_attached_user_policies(
                    UserName=username
                ).get("AttachedPolicies", [])

                for policy in attached:
                    if policy["PolicyArn"] in dangerous_policies:
                        finding = {
                            "type": "AWS_OVERPRIVILEGED_IAM",
                            "severity": "CRITICAL",
                            "resource": f"User: {username}",
                            "detail": (
                                f"User '{username}' has dangerous policy: "
                                f"{policy['PolicyName']}"
                            ),
                            "chain_potential": True,
                            "cloud": "aws"
                        }
                        self.findings.append(finding)
                        console.print(
                            f"  [red]🔴 CRITICAL: {policy['PolicyName']} → {username}[/red]"
                        )

                # Check old access keys
                keys = iam.list_access_keys(
                    UserName=username
                ).get("AccessKeyMetadata", [])

                for key in keys:
                    from datetime import datetime, timezone
                    created = key["CreateDate"]
                    now     = datetime.now(timezone.utc)
                    age_days = (now - created).days

                    if age_days > 90:
                        finding = {
                            "type": "AWS_OLD_ACCESS_KEY",
                            "severity": "HIGH",
                            "resource": f"User: {username}",
                            "detail": (
                                f"Access key for '{username}' is {age_days} days old "
                                f"(Key: {key['AccessKeyId'][:8]}...)"
                            ),
                            "chain_potential": True,
                            "cloud": "aws"
                        }
                        self.findings.append(finding)
                        console.print(
                            f"  [orange3]🟠 HIGH: Old key ({age_days}d) → {username}[/orange3]"
                        )

            # Check root account access keys
            try:
                summary = iam.get_account_summary()["SummaryMap"]
                if summary.get("AccountAccessKeysPresent", 0) > 0:
                    finding = {
                        "type": "AWS_ROOT_ACCESS_KEY",
                        "severity": "CRITICAL",
                        "resource": "Root Account",
                        "detail": "AWS root account has active access keys — EXTREMELY DANGEROUS",
                        "chain_potential": True,
                        "cloud": "aws"
                    }
                    self.findings.append(finding)
                    console.print("  [red]🔴 CRITICAL: Root account has access keys![/red]")
            except Exception:
                pass

            console.print(f"  [green]✓ Scanned {len(users)} IAM users[/green]")

        except Exception as e:
            console.print(f"  [red]✗ IAM scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  3. SECURITY GROUPS
    # ─────────────────────────────────────────────
    def scan_security_groups(self):
        console.print("\n[yellow]💀 Scanning AWS Security Groups...[/yellow]")
        try:
            ec2 = self.session.client("ec2")
            sgs = ec2.describe_security_groups().get("SecurityGroups", [])

            dangerous_ports = [22, 3389, 80, 8080, 3306, 5432, 27017]

            for sg in sgs:
                name    = sg.get("GroupName", "unknown")
                sg_id   = sg.get("GroupId", "")
                ingress = sg.get("IpPermissions", [])

                for rule in ingress:
                    from_port = rule.get("FromPort", 0)
                    to_port   = rule.get("ToPort", 65535)
                    ip_ranges = rule.get("IpRanges", [])

                    for ip in ip_ranges:
                        cidr = ip.get("CidrIp", "")
                        if cidr == "0.0.0.0/0":
                            severity = "CRITICAL" if from_port in [22, 3389] else "HIGH"
                            finding  = {
                                "type": "AWS_OPEN_SECURITY_GROUP",
                                "severity": severity,
                                "resource": f"{name} ({sg_id})",
                                "detail": (
                                    f"Security group '{name}' allows port "
                                    f"{from_port}-{to_port} from 0.0.0.0/0"
                                ),
                                "chain_potential": True,
                                "cloud": "aws"
                            }
                            self.findings.append(finding)
                            color = "red" if severity == "CRITICAL" else "orange3"
                            emoji = "🔴" if severity == "CRITICAL" else "🟠"
                            console.print(
                                f"  [{color}]{emoji} {severity}: "
                                f"Port {from_port} open → {name}[/{color}]"
                            )

            console.print(f"  [green]✓ Scanned {len(sgs)} security groups[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Security group scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  4. LAMBDA FUNCTIONS
    # ─────────────────────────────────────────────
    def scan_lambda(self):
        console.print("\n[yellow]💀 Scanning AWS Lambda Functions...[/yellow]")
        try:
            lmb       = self.session.client("lambda")
            functions = lmb.list_functions().get("Functions", [])

            for func in functions:
                name = func["FunctionName"]

                # Check resource policy for public access
                try:
                    policy_resp = lmb.get_policy(FunctionName=name)
                    import json
                    policy = json.loads(policy_resp["Policy"])

                    for stmt in policy.get("Statement", []):
                        principal = stmt.get("Principal", "")
                        if principal == "*" or principal == {"AWS": "*"}:
                            finding = {
                                "type": "AWS_PUBLIC_LAMBDA",
                                "severity": "HIGH",
                                "resource": name,
                                "detail": (
                                    f"Lambda function '{name}' allows "
                                    f"public invocation"
                                ),
                                "chain_potential": True,
                                "cloud": "aws"
                            }
                            self.findings.append(finding)
                            console.print(
                                f"  [orange3]🟠 HIGH: Public Lambda → {name}[/orange3]"
                            )
                except ClientError:
                    pass

                # Check environment variables for secrets
                env_vars = func.get("Environment", {}).get("Variables", {})
                secret_keywords = [
                    "password", "secret", "key", "token",
                    "pwd", "passwd", "api_key", "apikey"
                ]
                for var_name in env_vars.keys():
                    if any(kw in var_name.lower() for kw in secret_keywords):
                        finding = {
                            "type": "AWS_LAMBDA_ENV_SECRET",
                            "severity": "HIGH",
                            "resource": name,
                            "detail": (
                                f"Lambda '{name}' has potential secret "
                                f"in env var: {var_name}"
                            ),
                            "chain_potential": True,
                            "cloud": "aws"
                        }
                        self.findings.append(finding)
                        console.print(
                            f"  [orange3]🟠 HIGH: Secret in env → {name}:{var_name}[/orange3]"
                        )

            console.print(f"  [green]✓ Scanned {len(functions)} Lambda functions[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Lambda scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  5. CLOUDTRAIL LOGGING
    # ─────────────────────────────────────────────
    def scan_cloudtrail(self):
        console.print("\n[yellow]💀 Scanning AWS CloudTrail...[/yellow]")
        try:
            ct     = self.session.client("cloudtrail")
            trails = ct.describe_trails().get("trailList", [])

            if not trails:
                finding = {
                    "type": "AWS_NO_CLOUDTRAIL",
                    "severity": "HIGH",
                    "resource": "Account-wide",
                    "detail": "No CloudTrail configured — attacker actions not logged!",
                    "chain_potential": False,
                    "cloud": "aws"
                }
                self.findings.append(finding)
                console.print("  [red]🔴 HIGH: No CloudTrail found![/red]")
                return

            for trail in trails:
                name = trail.get("Name", "unknown")

                # Check if logging is enabled
                status = ct.get_trail_status(Name=trail["TrailARN"])
                if not status.get("IsLogging", False):
                    finding = {
                        "type": "AWS_CLOUDTRAIL_DISABLED",
                        "severity": "HIGH",
                        "resource": name,
                        "detail": f"CloudTrail '{name}' exists but logging is DISABLED",
                        "chain_potential": False,
                        "cloud": "aws"
                    }
                    self.findings.append(finding)
                    console.print(
                        f"  [orange3]🟠 HIGH: CloudTrail disabled → {name}[/orange3]"
                    )
                else:
                    console.print(f"  [green]✓ CloudTrail active → {name}[/green]")

            console.print(f"  [green]✓ Scanned {len(trails)} CloudTrail trails[/green]")

        except Exception as e:
            console.print(f"  [red]✗ CloudTrail scan error: {e}[/red]")

    # ─────────────────────────────────────────────
    #  FULL SCAN
    # ─────────────────────────────────────────────
    def run_full_scan(self):
        console.print(Panel.fit(
            "[bold red]💀 SkullMap AWS Scanner[/bold red]\n"
            f"[white]Region: {self.region}[/white]\n"
            "[dim]Scanning: S3 | IAM | Security Groups | Lambda | CloudTrail[/dim]",
            border_style="red"
        ))

        self.scan_s3_buckets()
        self.scan_iam()
        self.scan_security_groups()
        self.scan_lambda()
        self.scan_cloudtrail()

        self._show_results()
        return self.findings

    def _show_results(self):
        console.print("\n")
        table = Table(
            title="💀 SkullMap AWS Findings",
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
        console.print(f"\n[bold]Total AWS findings: {len(self.findings)}[/bold]")
        chain_risks = [f for f in self.findings if f["chain_potential"]]
        console.print(f"[red]Chain-exploitable: {len(chain_risks)}[/red]")