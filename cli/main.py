import click
import sys
import colorama
colorama.init(autoreset=True)  # Windows ANSI fix
from rich.console import Console

console = Console()

def print_banner():
    RED   = "\033[31m"
    RESET = "\033[0m"

    W  = 64
    HR = "═" * W
    skull = [
        "  ⠀⠀⠀⠀⢀⣀⣤⣤⣤⣤⣄⡀⠀⠀⠀⠀",
        "  ⠀⢀⣤⣾⣿⣾⣿⣿⣿⣿⣿⣿⣷⣄⠀⠀",
        "  ⢠⣾⣿⢛⣼⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⡀",
        "  ⣾⣯⣷⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧",
        "  ⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
        "  ⣿⡿⠻⢿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠻⢿⡵",
        "  ⢸⡇⠀⠀⠉⠛⠛⣿⣿⠛⠛⠉⠀⠀⣿⡇",
        "  ⢸⣿⣀⠀⢀⣠⣴⡇⠹⣦⣄⡀⠀⣠⣿⡇",
        "  ⠈⠻⠿⠿⣟⣿⣿⣦⣤⣼⣿⣿⠿⠿⠟⠀",
        "  ⠀⠀⠀⠀⠸⡿⣿⣿⢿⡿⢿⠇⠀⠀⠀⠀",
        "  ⠀⠀⠀⠀⠀⠀⠈⠁⠈⠁⠀⠀⠀⠀⠀⠀",
        "",
        f"  ╔{HR}╗",
        f"  ║  {'SKULLMAP v2.0.0  |  Multi-Cloud Attack Chain Intelligence'.ljust(W-2)}║",
        f"  ║  {'GCP  .  AWS  .  Azure  .  Oracle  .  K8s  .  Cross-Cloud'.ljust(W-2)}║",
        f"  ╚{HR}╝",
        "",
    ]

    for line in skull:
        sys.stdout.write(RED + line + RESET + "\n")
    sys.stdout.flush()

@click.group()
def cli():
    """💀 SkullMap — Multi-Cloud Attack Chain Intelligence Tool"""
    print_banner()

# ─────────────────────────────────────────────
#  GCP SCAN
# ─────────────────────────────────────────────
@cli.command()
@click.option("--project",      "-p", required=True,   help="GCP Project ID")
@click.option("--watch",        "-w", is_flag=True,    help="Enable watch mode")
@click.option("--interval",     "-i", default=300,     help="Watch interval (seconds)")
@click.option("--ai",                 is_flag=True,    help="Generate AI attack narrative")
@click.option("--predict",            is_flag=True,    help="Predict next attack steps")
@click.option("--darkweb",            is_flag=True,    help="Check dark web leaks")
@click.option("--emails",       "-e", multiple=True,   help="Emails to check on dark web")
@click.option("--persona",
    type=click.Choice(["script_kiddie", "apt", "ransomware"]),
    help="Attacker persona mode")
@click.option("--slack",              is_flag=True,    help="Send Slack alerts")
@click.option("--teams",              is_flag=True,    help="Send Teams alerts")
@click.option("--telegram",           is_flag=True,    help="Send Telegram alerts")
@click.option("--whatsapp",           is_flag=True,    help="Send WhatsApp alerts")
@click.option("--economics",          is_flag=True,    help="Show attacker economics")
@click.option("--dna",                is_flag=True,    help="Generate chain DNA fingerprint")
@click.option("--optimize",           is_flag=True,    help="Show max chain disruption fix")
@click.option("--k8s",                is_flag=True,    help="Include Kubernetes scan")
@click.option("--replay",             is_flag=True,    help="Show attack replay timeline")
@click.option("--supply-chain",       is_flag=True,    help="Scan supply chain")
@click.option("--executive",          is_flag=True,    help="Show executive dashboard")
@click.option("--retest",             is_flag=True,    help="Auto retest after fix")
@click.option("--bounty",             is_flag=True,    help="Bug bounty mode")
@click.option("--target",       "-t", default="target",help="Bug bounty target name")
@click.option("--zero-trust",         is_flag=True,    help="Zero trust assessment")
@click.option("--brain",              is_flag=True,    help="Attacker brain simulator")
@click.option("--threat-intel",       is_flag=True,    help="Live threat intelligence")
@click.option("--heatmap",            is_flag=True,    help="Attack probability heatmap")
@click.option("--benchmark",          is_flag=True,    help="Industry benchmark comparison")
@click.option("--industry",           default="general",help="Industry for benchmark")
@click.option("--blast-radius",       is_flag=True,    help="Blast radius calculator")
@click.option("--breach-cost",        is_flag=True,    help="Breach cost estimator")
@click.option("--timeline",           is_flag=True,    help="Security posture timeline")
@click.option("--twin",               is_flag=True,    help="Digital twin attack simulation")
@click.option("--simulate",           is_flag=True,    help="Red vs Blue team simulation")
@click.option("--gamify",             is_flag=True,    help="Gamification & XP system")
@click.option("--nlp",                is_flag=True,    help="Natural language scan")
@click.option("--evidence",           is_flag=True,    help="Generate evidence report")
@click.option("--geo",                is_flag=True,    help="Geo-location attack tracker")
@click.option("--chat",               is_flag=True,    help="AI security chat mode")
@click.option("--output",       "-o", default="reports",help="Output directory")
def scan(project, watch, interval, ai, predict, darkweb, emails,
         persona, slack, teams, telegram, whatsapp, economics, dna,
         optimize, k8s, replay, supply_chain, executive, retest,
         bounty, target, zero_trust, brain, threat_intel, heatmap,
         benchmark, industry, blast_radius, breach_cost, timeline,
         twin, simulate, gamify, nlp, evidence, geo, chat, output):
    """💀 Scan GCP project for attack chains"""

    from cli.scanner.gcp_scanner         import GCPScanner
    from cli.engine.chain_builder        import ChainBuilder
    from cli.engine.risk_scorer          import RiskScorer
    from cli.engine.economics            import AttackerEconomics
    from cli.engine.chain_dna           import ChainDNA
    from cli.engine.smart_fix           import SmartFix
    from cli.engine.replay_timeline     import AttackReplayTimeline
    from cli.engine.supply_chain        import SupplyChainDetector
    from cli.engine.executive_dashboard import ExecutiveDashboard
    from cli.engine.auto_retest         import AutoRetest
    from cli.engine.bug_bounty          import BugBountyMode
    from cli.engine.zero_trust          import ZeroTrustScorer
    from cli.engine.attacker_brain      import AttackerBrain
    from cli.engine.threat_intel        import ThreatIntelFeed
    from cli.engine.heatmap             import AttackHeatmap
    from cli.engine.benchmarking        import SecurityBenchmarking
    from cli.engine.ai_chat             import AISecurityChat
    from cli.scanner.live_watch         import LiveWatcher

    if watch:
        LiveWatcher(project, interval).run_watch()
        return

    console.print(
        f"\n  💀 Starting SkullMap GCP scan on: {project}\n",
        style="bold red"
    )

    scanner  = GCPScanner(project)
    findings = scanner.run_full_scan()

    if k8s:
        from cli.scanner.k8s_scanner import K8sScanner
        findings.extend(K8sScanner(project).run_full_scan())

    if supply_chain:
        findings.extend(SupplyChainDetector(".").run_full_scan())

    if not findings:
        console.print("\n  ✓ No misconfigurations found!\n", style="bold green")
        return

    builder = ChainBuilder(findings)
    chains  = builder.build_chains()
    builder.display_chains()

    if darkweb:
        from cli.ai.darkweb import DarkWebLinker
        linker = DarkWebLinker()
        linker.run_full_darkweb_scan(emails=list(emails))
        chains = linker.merge_with_chains(chains, findings)

    scorer      = RiskScorer(chains, findings)
    risk_report = scorer.display_risk_report()

    # ── Original features ──────────────────────────────────────────────
    if economics:     AttackerEconomics(chains, findings).display_economics_report()
    if dna:           ChainDNA(chains).display_dna_report()
    if optimize:      SmartFix(chains, findings).display_fix_report()
    if replay:        AttackReplayTimeline(chains, findings).display_all_chains()
    if executive:     ExecutiveDashboard(chains, findings, risk_report).display_dashboard()
    if zero_trust:    ZeroTrustScorer(chains, findings).display_zero_trust_report()
    if brain:         AttackerBrain(chains, findings, project).simulate_all_personas()
    if threat_intel:  ThreatIntelFeed().display_live_threats(project)
    if heatmap:       AttackHeatmap().display(project, findings)
    if benchmark:     SecurityBenchmarking(chains, findings, risk_report, industry).display_benchmark_report()
    if bounty:        BugBountyMode(chains, findings, target=target).display_bounty_report()

    # ── NEW features ───────────────────────────────────────────────────
    if blast_radius:
        from cli.engine.blast_radius import BlastRadiusCalculator
        BlastRadiusCalculator().display(
            resource=f"GCP Project: {project}",
            resource_type="Storage Buckets",
            findings=findings,
            project_id=project,
        )

    if breach_cost:
        from cli.engine.breach_cost import BreachCostEstimator
        BreachCostEstimator().display(
            findings=findings, project_id=project
        )

    if timeline:
        from cli.engine.security_timeline import SecurityTimeline
        tl = SecurityTimeline()
        tl.record(project, risk_report.get("score", 50) if isinstance(risk_report, dict) else 50, findings)
        tl.display(project)

    if twin:
        from cli.engine.digital_twin import DigitalTwin
        DigitalTwin().display_summary(project, findings)

    if simulate:
        from cli.engine.redblue_sim import RedBlueSim
        RedBlueSim().run(project, findings)

    if gamify:
        from cli.engine.gamification import GamificationEngine
        gam = GamificationEngine()
        gam.record_scan(findings)
        gam.display_profile()

    if nlp:
        from cli.engine.nlp_scan import NLPScanner
        NLPScanner().interactive(project)

    if evidence:
        from cli.engine.evidence_generator import EvidenceGenerator
        EvidenceGenerator(output).generate(findings, project)

    if geo:
        from cli.engine.geo_tracker import GeoTracker
        GeoTracker().display_live_map(project)

    # ── AI features ───────────────────────────────────────────────────
    if ai:
        from cli.ai.narrator import AttackNarrator
        narrator = AttackNarrator()
        narrator.generate_narrative(chains, findings, project)
        if persona:
            narrator.generate_persona_narrative(chains, persona)
        else:
            narrator.generate_all_personas(chains)

    if predict:
        from cli.ai.predictor import AttackPredictor
        AttackPredictor().predict_next_steps(chains, findings)
        AttackPredictor().predict_chain_evolution(chains)

    # ── Alerts ────────────────────────────────────────────────────────
    if slack:
        from cli.alerts.slack_alert import SlackAlerter
        alerter = SlackAlerter()
        alerter.send_all_chain_alerts(chains)
        alerter.send_scan_summary(findings, chains, project)

    if teams:
        from cli.alerts.teams_alert import TeamsAlerter
        alerter = TeamsAlerter()
        alerter.send_all_chain_alerts(chains)
        alerter.send_scan_summary(findings, chains, project)

    if telegram:
        from cli.alerts.telegram_alert import TelegramAlerter
        alerter = TelegramAlerter()
        alerter.send_all_chain_alerts(chains)
        alerter.send_scan_summary(findings, chains, project)

    if whatsapp:
        from cli.alerts.whatsapp_alert import WhatsAppAlerter
        alerter = WhatsAppAlerter()
        alerter.send_all_chain_alerts(chains)
        alerter.send_scan_summary(findings, chains, project)

    if chat:
        AISecurityChat(findings, chains, project).start_chat()

    if retest:
        AutoRetest(project, cloud="gcp").run_full_retest()

    _save_report(findings, chains, risk_report, project, output)

# ─────────────────────────────────────────────
#  AWS SCAN
# ─────────────────────────────────────────────
@cli.command("aws-scan")
@click.option("--region",       "-r", default="us-east-1", help="AWS Region")
@click.option("--profile",      "-p", default=None,        help="AWS Profile name")
@click.option("--ai",                 is_flag=True,        help="AI attack narrative")
@click.option("--predict",            is_flag=True,        help="Predict next steps")
@click.option("--economics",          is_flag=True,        help="Attacker economics")
@click.option("--dna",                is_flag=True,        help="Chain DNA fingerprint")
@click.option("--optimize",           is_flag=True,        help="Max disruption fix")
@click.option("--replay",             is_flag=True,        help="Attack replay timeline")
@click.option("--executive",          is_flag=True,        help="Executive dashboard")
@click.option("--bounty",             is_flag=True,        help="Bug bounty mode")
@click.option("--target",       "-t", default="target",    help="Bounty target name")
@click.option("--zero-trust",         is_flag=True,        help="Zero trust assessment")
@click.option("--brain",              is_flag=True,        help="Attacker brain simulator")
@click.option("--heatmap",            is_flag=True,        help="Attack probability heatmap")
@click.option("--benchmark",          is_flag=True,        help="Industry benchmark")
@click.option("--industry",           default="general",   help="Industry for benchmark")
@click.option("--blast-radius",       is_flag=True,        help="Blast radius calculator")
@click.option("--breach-cost",        is_flag=True,        help="Breach cost estimator")
@click.option("--twin",               is_flag=True,        help="Digital twin simulation")
@click.option("--simulate",           is_flag=True,        help="Red vs Blue simulation")
@click.option("--evidence",           is_flag=True,        help="Generate evidence report")
@click.option("--slack",              is_flag=True,        help="Slack alerts")
@click.option("--teams",              is_flag=True,        help="Teams alerts")
@click.option("--telegram",           is_flag=True,        help="Telegram alerts")
@click.option("--whatsapp",           is_flag=True,        help="WhatsApp alerts")
@click.option("--chat",               is_flag=True,        help="AI security chat")
@click.option("--output",       "-o", default="reports",   help="Output directory")
def aws_scan(region, profile, ai, predict, economics, dna, optimize,
             replay, executive, bounty, target, zero_trust, brain,
             heatmap, benchmark, industry, blast_radius, breach_cost,
             twin, simulate, evidence,
             slack, teams, telegram, whatsapp, chat, output):
    """🟡 Scan AWS account for attack chains"""

    from cli.scanner.aws_scanner         import AWSScanner
    from cli.engine.chain_builder        import ChainBuilder
    from cli.engine.risk_scorer          import RiskScorer
    from cli.engine.economics            import AttackerEconomics
    from cli.engine.chain_dna           import ChainDNA
    from cli.engine.smart_fix           import SmartFix
    from cli.engine.replay_timeline     import AttackReplayTimeline
    from cli.engine.executive_dashboard import ExecutiveDashboard
    from cli.engine.bug_bounty          import BugBountyMode
    from cli.engine.zero_trust          import ZeroTrustScorer
    from cli.engine.attacker_brain      import AttackerBrain
    from cli.engine.heatmap             import AttackHeatmap
    from cli.engine.benchmarking        import SecurityBenchmarking
    from cli.engine.ai_chat             import AISecurityChat

    console.print(
        f"\n  💀 Starting SkullMap AWS scan — Region: {region}\n",
        style="bold red"
    )

    scanner  = AWSScanner(profile=profile, region=region)
    findings = scanner.run_full_scan()

    if not findings:
        console.print("\n  ✓ No AWS misconfigurations found!\n", style="bold green")
        return

    builder = ChainBuilder(findings)
    chains  = builder.build_chains()
    builder.display_chains()

    scorer      = RiskScorer(chains, findings)
    risk_report = scorer.display_risk_report()

    if economics:     AttackerEconomics(chains, findings).display_economics_report()
    if dna:           ChainDNA(chains).display_dna_report()
    if optimize:      SmartFix(chains, findings).display_fix_report()
    if replay:        AttackReplayTimeline(chains, findings).display_all_chains()
    if executive:     ExecutiveDashboard(chains, findings, risk_report).display_dashboard()
    if zero_trust:    ZeroTrustScorer(chains, findings).display_zero_trust_report()
    if brain:         AttackerBrain(chains, findings, f"AWS-{region}").simulate_all_personas()
    if heatmap:       AttackHeatmap().display(f"AWS-{region}", findings)
    if benchmark:     SecurityBenchmarking(chains, findings, risk_report, industry).display_benchmark_report()
    if bounty:        BugBountyMode(chains, findings, target=target).display_bounty_report()

    if blast_radius:
        from cli.engine.blast_radius import BlastRadiusCalculator
        BlastRadiusCalculator().display("AWS Account", "IAM Roles", findings, f"AWS-{region}")
    if breach_cost:
        from cli.engine.breach_cost import BreachCostEstimator
        BreachCostEstimator().display(findings=findings, project_id=f"AWS-{region}")
    if twin:
        from cli.engine.digital_twin import DigitalTwin
        DigitalTwin().display_summary(f"AWS-{region}", findings)
    if simulate:
        from cli.engine.redblue_sim import RedBlueSim
        RedBlueSim().run(f"AWS-{region}", findings)
    if evidence:
        from cli.engine.evidence_generator import EvidenceGenerator
        EvidenceGenerator(output).generate(findings, f"AWS-{region}")

    if ai:
        from cli.ai.narrator import AttackNarrator
        AttackNarrator().generate_narrative(chains, findings, f"AWS-{region}")
    if predict:
        from cli.ai.predictor import AttackPredictor
        AttackPredictor().predict_next_steps(chains, findings)
    if slack:
        from cli.alerts.slack_alert import SlackAlerter
        s = SlackAlerter()
        s.send_all_chain_alerts(chains)
        s.send_scan_summary(findings, chains, f"AWS-{region}")
    if teams:
        from cli.alerts.teams_alert import TeamsAlerter
        t = TeamsAlerter()
        t.send_all_chain_alerts(chains)
        t.send_scan_summary(findings, chains, f"AWS-{region}")
    if telegram:
        from cli.alerts.telegram_alert import TelegramAlerter
        tg = TelegramAlerter()
        tg.send_all_chain_alerts(chains)
        tg.send_scan_summary(findings, chains, f"AWS-{region}")
    if whatsapp:
        from cli.alerts.whatsapp_alert import WhatsAppAlerter
        wa = WhatsAppAlerter()
        wa.send_all_chain_alerts(chains)
        wa.send_scan_summary(findings, chains, f"AWS-{region}")
    if chat:
        AISecurityChat(findings, chains, f"AWS-{region}").start_chat()

    _save_report(findings, chains, risk_report, f"aws_{region}", output)

# ─────────────────────────────────────────────
#  AZURE SCAN
# ─────────────────────────────────────────────
@cli.command("azure-scan")
@click.option("--subscription", "-s", required=True,    help="Azure Subscription ID")
@click.option("--ai",                 is_flag=True,     help="AI attack narrative")
@click.option("--economics",          is_flag=True,     help="Attacker economics")
@click.option("--dna",                is_flag=True,     help="Chain DNA fingerprint")
@click.option("--optimize",           is_flag=True,     help="Max disruption fix")
@click.option("--replay",             is_flag=True,     help="Attack replay timeline")
@click.option("--executive",          is_flag=True,     help="Executive dashboard")
@click.option("--bounty",             is_flag=True,     help="Bug bounty mode")
@click.option("--target",       "-t", default="target", help="Bounty target name")
@click.option("--zero-trust",         is_flag=True,     help="Zero trust assessment")
@click.option("--brain",              is_flag=True,     help="Attacker brain simulator")
@click.option("--heatmap",            is_flag=True,     help="Attack probability heatmap")
@click.option("--benchmark",          is_flag=True,     help="Industry benchmark")
@click.option("--industry",           default="general",help="Industry for benchmark")
@click.option("--blast-radius",       is_flag=True,     help="Blast radius calculator")
@click.option("--breach-cost",        is_flag=True,     help="Breach cost estimator")
@click.option("--twin",               is_flag=True,     help="Digital twin simulation")
@click.option("--simulate",           is_flag=True,     help="Red vs Blue simulation")
@click.option("--evidence",           is_flag=True,     help="Generate evidence report")
@click.option("--slack",              is_flag=True,     help="Slack alerts")
@click.option("--teams",              is_flag=True,     help="Teams alerts")
@click.option("--telegram",           is_flag=True,     help="Telegram alerts")
@click.option("--whatsapp",           is_flag=True,     help="WhatsApp alerts")
@click.option("--chat",               is_flag=True,     help="AI security chat")
@click.option("--output",       "-o", default="reports",help="Output directory")
def azure_scan(subscription, ai, economics, dna, optimize, replay,
               executive, bounty, target, zero_trust, brain, heatmap,
               benchmark, industry, blast_radius, breach_cost,
               twin, simulate, evidence,
               slack, teams, telegram, whatsapp, chat, output):
    """🔵 Scan Azure subscription for attack chains"""

    from cli.scanner.azure_scanner       import AzureScanner
    from cli.engine.chain_builder        import ChainBuilder
    from cli.engine.risk_scorer          import RiskScorer
    from cli.engine.economics            import AttackerEconomics
    from cli.engine.chain_dna           import ChainDNA
    from cli.engine.smart_fix           import SmartFix
    from cli.engine.replay_timeline     import AttackReplayTimeline
    from cli.engine.executive_dashboard import ExecutiveDashboard
    from cli.engine.bug_bounty          import BugBountyMode
    from cli.engine.zero_trust          import ZeroTrustScorer
    from cli.engine.attacker_brain      import AttackerBrain
    from cli.engine.heatmap             import AttackHeatmap
    from cli.engine.benchmarking        import SecurityBenchmarking
    from cli.engine.ai_chat             import AISecurityChat

    console.print(
        f"\n  💀 Starting SkullMap Azure scan — Subscription: {subscription}\n",
        style="bold red"
    )

    scanner  = AzureScanner(subscription)
    findings = scanner.run_full_scan()

    if not findings:
        console.print("\n  ✓ No Azure misconfigurations found!\n", style="bold green")
        return

    builder = ChainBuilder(findings)
    chains  = builder.build_chains()
    builder.display_chains()

    scorer      = RiskScorer(chains, findings)
    risk_report = scorer.display_risk_report()

    if economics:     AttackerEconomics(chains, findings).display_economics_report()
    if dna:           ChainDNA(chains).display_dna_report()
    if optimize:      SmartFix(chains, findings).display_fix_report()
    if replay:        AttackReplayTimeline(chains, findings).display_all_chains()
    if executive:     ExecutiveDashboard(chains, findings, risk_report).display_dashboard()
    if zero_trust:    ZeroTrustScorer(chains, findings).display_zero_trust_report()
    if brain:         AttackerBrain(chains, findings, subscription).simulate_all_personas()
    if heatmap:       AttackHeatmap().display(subscription, findings)
    if benchmark:     SecurityBenchmarking(chains, findings, risk_report, industry).display_benchmark_report()
    if bounty:        BugBountyMode(chains, findings, target=target).display_bounty_report()

    if blast_radius:
        from cli.engine.blast_radius import BlastRadiusCalculator
        BlastRadiusCalculator().display("Azure Subscription", "IAM Roles", findings, subscription)
    if breach_cost:
        from cli.engine.breach_cost import BreachCostEstimator
        BreachCostEstimator().display(findings=findings, project_id=subscription)
    if twin:
        from cli.engine.digital_twin import DigitalTwin
        DigitalTwin().display_summary(subscription, findings)
    if simulate:
        from cli.engine.redblue_sim import RedBlueSim
        RedBlueSim().run(subscription, findings)
    if evidence:
        from cli.engine.evidence_generator import EvidenceGenerator
        EvidenceGenerator(output).generate(findings, subscription)

    if ai:
        from cli.ai.narrator import AttackNarrator
        AttackNarrator().generate_narrative(chains, findings, subscription)
    if slack:
        from cli.alerts.slack_alert import SlackAlerter
        s = SlackAlerter()
        s.send_all_chain_alerts(chains)
        s.send_scan_summary(findings, chains, subscription)
    if teams:
        from cli.alerts.teams_alert import TeamsAlerter
        t = TeamsAlerter()
        t.send_all_chain_alerts(chains)
        t.send_scan_summary(findings, chains, subscription)
    if telegram:
        from cli.alerts.telegram_alert import TelegramAlerter
        tg = TelegramAlerter()
        tg.send_all_chain_alerts(chains)
        tg.send_scan_summary(findings, chains, subscription)
    if whatsapp:
        from cli.alerts.whatsapp_alert import WhatsAppAlerter
        wa = WhatsAppAlerter()
        wa.send_all_chain_alerts(chains)
        wa.send_scan_summary(findings, chains, subscription)
    if chat:
        AISecurityChat(findings, chains, subscription).start_chat()

    _save_report(findings, chains, risk_report, subscription, output)

# ─────────────────────────────────────────────
#  ORACLE SCAN
# ─────────────────────────────────────────────
@cli.command("oracle-scan")
@click.option("--tenancy",  "-t", required=True,        help="Oracle Tenancy ID")
@click.option("--region",   "-r", default="us-ashburn-1",help="Oracle Region")
@click.option("--ai",             is_flag=True,         help="AI attack narrative")
@click.option("--economics",      is_flag=True,         help="Attacker economics")
@click.option("--dna",            is_flag=True,         help="Chain DNA fingerprint")
@click.option("--optimize",       is_flag=True,         help="Max disruption fix")
@click.option("--replay",         is_flag=True,         help="Attack replay timeline")
@click.option("--executive",      is_flag=True,         help="Executive dashboard")
@click.option("--bounty",         is_flag=True,         help="Bug bounty mode")
@click.option("--zero-trust",     is_flag=True,         help="Zero trust assessment")
@click.option("--brain",          is_flag=True,         help="Attacker brain simulator")
@click.option("--heatmap",        is_flag=True,         help="Attack probability heatmap")
@click.option("--blast-radius",   is_flag=True,         help="Blast radius calculator")
@click.option("--breach-cost",    is_flag=True,         help="Breach cost estimator")
@click.option("--evidence",       is_flag=True,         help="Generate evidence report")
@click.option("--slack",          is_flag=True,         help="Slack alerts")
@click.option("--teams",          is_flag=True,         help="Teams alerts")
@click.option("--telegram",       is_flag=True,         help="Telegram alerts")
@click.option("--whatsapp",       is_flag=True,         help="WhatsApp alerts")
@click.option("--output",   "-o", default="reports",    help="Output directory")
def oracle_scan(tenancy, region, ai, economics, dna, optimize, replay,
                executive, bounty, zero_trust, brain, heatmap,
                blast_radius, breach_cost, evidence,
                slack, teams, telegram, whatsapp, output):
    """🟠 Scan Oracle Cloud for attack chains"""

    from cli.scanner.oracle_scanner      import OracleScanner
    from cli.engine.chain_builder        import ChainBuilder
    from cli.engine.risk_scorer          import RiskScorer
    from cli.engine.economics            import AttackerEconomics
    from cli.engine.chain_dna           import ChainDNA
    from cli.engine.smart_fix           import SmartFix
    from cli.engine.replay_timeline     import AttackReplayTimeline
    from cli.engine.executive_dashboard import ExecutiveDashboard
    from cli.engine.bug_bounty          import BugBountyMode
    from cli.engine.zero_trust          import ZeroTrustScorer
    from cli.engine.attacker_brain      import AttackerBrain
    from cli.engine.heatmap             import AttackHeatmap

    console.print(
        f"\n  💀 Starting SkullMap Oracle scan — Tenancy: {tenancy}\n",
        style="bold red"
    )

    scanner  = OracleScanner(tenancy_id=tenancy, region=region)
    findings = scanner.run_full_scan()

    if not findings:
        console.print("\n  ✓ No Oracle misconfigurations found!\n", style="bold green")
        return

    builder = ChainBuilder(findings)
    chains  = builder.build_chains()
    builder.display_chains()

    scorer      = RiskScorer(chains, findings)
    risk_report = scorer.display_risk_report()

    if economics:     AttackerEconomics(chains, findings).display_economics_report()
    if dna:           ChainDNA(chains).display_dna_report()
    if optimize:      SmartFix(chains, findings).display_fix_report()
    if replay:        AttackReplayTimeline(chains, findings).display_all_chains()
    if executive:     ExecutiveDashboard(chains, findings, risk_report).display_dashboard()
    if zero_trust:    ZeroTrustScorer(chains, findings).display_zero_trust_report()
    if brain:         AttackerBrain(chains, findings, tenancy).simulate_all_personas()
    if heatmap:       AttackHeatmap().display(tenancy, findings)
    if bounty:        BugBountyMode(chains, findings, target=tenancy).display_bounty_report()

    if blast_radius:
        from cli.engine.blast_radius import BlastRadiusCalculator
        BlastRadiusCalculator().display("Oracle Tenancy", "IAM Roles", findings, tenancy)
    if breach_cost:
        from cli.engine.breach_cost import BreachCostEstimator
        BreachCostEstimator().display(findings=findings, project_id=tenancy)
    if evidence:
        from cli.engine.evidence_generator import EvidenceGenerator
        EvidenceGenerator(output).generate(findings, tenancy)

    if ai:
        from cli.ai.narrator import AttackNarrator
        AttackNarrator().generate_narrative(chains, findings, tenancy)
    if slack:
        from cli.alerts.slack_alert import SlackAlerter
        s = SlackAlerter()
        s.send_all_chain_alerts(chains)
        s.send_scan_summary(findings, chains, tenancy)
    if teams:
        from cli.alerts.teams_alert import TeamsAlerter
        t = TeamsAlerter()
        t.send_all_chain_alerts(chains)
        t.send_scan_summary(findings, chains, tenancy)
    if telegram:
        from cli.alerts.telegram_alert import TelegramAlerter
        tg = TelegramAlerter()
        tg.send_all_chain_alerts(chains)
        tg.send_scan_summary(findings, chains, tenancy)
    if whatsapp:
        from cli.alerts.whatsapp_alert import WhatsAppAlerter
        wa = WhatsAppAlerter()
        wa.send_all_chain_alerts(chains)
        wa.send_scan_summary(findings, chains, tenancy)

    _save_report(findings, chains, risk_report, f"oracle_{tenancy}", output)

# ─────────────────────────────────────────────
#  CROSS-CLOUD SCAN
# ─────────────────────────────────────────────
@cli.command("cross-scan")
@click.option("--project",      "-p", required=True,       help="GCP Project ID")
@click.option("--subscription", "-s", required=True,       help="Azure Subscription ID")
@click.option("--region",       "-r", default="us-east-1", help="AWS Region")
@click.option("--ai",                 is_flag=True,        help="AI attack narrative")
@click.option("--economics",          is_flag=True,        help="Attacker economics")
@click.option("--dna",                is_flag=True,        help="Chain DNA fingerprint")
@click.option("--optimize",           is_flag=True,        help="Max disruption fix")
@click.option("--replay",             is_flag=True,        help="Attack replay timeline")
@click.option("--executive",          is_flag=True,        help="Executive dashboard")
@click.option("--bounty",             is_flag=True,        help="Bug bounty mode")
@click.option("--zero-trust",         is_flag=True,        help="Zero trust assessment")
@click.option("--brain",              is_flag=True,        help="Attacker brain simulator")
@click.option("--heatmap",            is_flag=True,        help="Attack probability heatmap")
@click.option("--blast-radius",       is_flag=True,        help="Blast radius calculator")
@click.option("--breach-cost",        is_flag=True,        help="Breach cost estimator")
@click.option("--twin",               is_flag=True,        help="Digital twin simulation")
@click.option("--simulate",           is_flag=True,        help="Red vs Blue simulation")
@click.option("--evidence",           is_flag=True,        help="Generate evidence report")
@click.option("--slack",              is_flag=True,        help="Slack alerts")
@click.option("--teams",              is_flag=True,        help="Teams alerts")
@click.option("--telegram",           is_flag=True,        help="Telegram alerts")
@click.option("--whatsapp",           is_flag=True,        help="WhatsApp alerts")
@click.option("--output",       "-o", default="reports",   help="Output directory")
def cross_scan(project, subscription, region, ai, economics, dna,
               optimize, replay, executive, bounty, zero_trust,
               brain, heatmap, blast_radius, breach_cost,
               twin, simulate, evidence,
               slack, teams, telegram, whatsapp, output):
    """🔴 Cross-cloud scan — GCP + AWS + Azure + Oracle"""

    from cli.scanner.gcp_scanner         import GCPScanner
    from cli.scanner.aws_scanner         import AWSScanner
    from cli.scanner.azure_scanner       import AzureScanner
    from cli.engine.chain_builder        import ChainBuilder
    from cli.engine.risk_scorer          import RiskScorer
    from cli.engine.economics            import AttackerEconomics
    from cli.engine.chain_dna           import ChainDNA
    from cli.engine.smart_fix           import SmartFix
    from cli.engine.replay_timeline     import AttackReplayTimeline
    from cli.engine.executive_dashboard import ExecutiveDashboard
    from cli.engine.bug_bounty          import BugBountyMode
    from cli.engine.zero_trust          import ZeroTrustScorer
    from cli.engine.attacker_brain      import AttackerBrain
    from cli.engine.heatmap             import AttackHeatmap

    console.print(
        f"\n  💀 Cross-Cloud: GCP[{project}] + AWS[{region}] + Azure[{subscription}]\n",
        style="bold red"
    )

    all_findings = (
        GCPScanner(project).run_full_scan() +
        AWSScanner(region=region).run_full_scan() +
        AzureScanner(subscription).run_full_scan()
    )

    if not all_findings:
        console.print("\n  ✓ No misconfigurations found!\n", style="bold green")
        return

    builder = ChainBuilder(all_findings)
    chains  = builder.build_chains()
    builder.display_chains()

    scorer      = RiskScorer(chains, all_findings)
    risk_report = scorer.display_risk_report()

    if economics:     AttackerEconomics(chains, all_findings).display_economics_report()
    if dna:           ChainDNA(chains).display_dna_report()
    if optimize:      SmartFix(chains, all_findings).display_fix_report()
    if replay:        AttackReplayTimeline(chains, all_findings).display_all_chains()
    if executive:     ExecutiveDashboard(chains, all_findings, risk_report).display_dashboard()
    if zero_trust:    ZeroTrustScorer(chains, all_findings).display_zero_trust_report()
    if brain:         AttackerBrain(chains, all_findings, "cross-cloud").simulate_all_personas()
    if heatmap:       AttackHeatmap().display("cross-cloud", all_findings)
    if bounty:        BugBountyMode(chains, all_findings).display_bounty_report()

    if blast_radius:
        from cli.engine.blast_radius import BlastRadiusCalculator
        BlastRadiusCalculator().display("Cross-Cloud", "IAM Roles", all_findings, "cross-cloud")
    if breach_cost:
        from cli.engine.breach_cost import BreachCostEstimator
        BreachCostEstimator().display(findings=all_findings, project_id="cross-cloud")
    if twin:
        from cli.engine.digital_twin import DigitalTwin
        DigitalTwin().display_summary("cross-cloud", all_findings)
    if simulate:
        from cli.engine.redblue_sim import RedBlueSim
        RedBlueSim().run("cross-cloud", all_findings)
    if evidence:
        from cli.engine.evidence_generator import EvidenceGenerator
        EvidenceGenerator(output).generate(all_findings, "cross-cloud")

    if ai:
        from cli.ai.narrator import AttackNarrator
        AttackNarrator().generate_narrative(
            chains, all_findings, f"{project}+AWS+{subscription}"
        )
    if slack:
        from cli.alerts.slack_alert import SlackAlerter
        s = SlackAlerter()
        s.send_all_chain_alerts(chains)
        s.send_scan_summary(all_findings, chains, "cross-cloud")
    if teams:
        from cli.alerts.teams_alert import TeamsAlerter
        t = TeamsAlerter()
        t.send_all_chain_alerts(chains)
        t.send_scan_summary(all_findings, chains, "cross-cloud")
    if telegram:
        from cli.alerts.telegram_alert import TelegramAlerter
        tg = TelegramAlerter()
        tg.send_all_chain_alerts(chains)
        tg.send_scan_summary(all_findings, chains, "cross-cloud")
    if whatsapp:
        from cli.alerts.whatsapp_alert import WhatsAppAlerter
        wa = WhatsAppAlerter()
        wa.send_all_chain_alerts(chains)
        wa.send_scan_summary(all_findings, chains, "cross-cloud")

    _save_report(all_findings, chains, risk_report,
                 f"cross_{project}_aws_{subscription}", output)

# ─────────────────────────────────────────────
#  STANDALONE SPECIAL COMMANDS
# ─────────────────────────────────────────────
@cli.command()
@click.option("--project", "-p", required=True, help="GCP Project ID")
def chat(project):
    """🤖 AI Security Chat — ask anything about your infrastructure"""
    from cli.engine.ai_chat import AISecurityChat
    AISecurityChat(project_id=project).start_chat()

@cli.command()
def train():
    """🎓 Training Mode — learn cloud security topics"""
    from cli.engine.training_mode import TrainingMode
    TrainingMode().start_training()

@cli.command()
@click.option("--project",  "-p", required=True, help="GCP Project ID")
@click.option("--interval", "-i", default=60,    help="Check interval (seconds)")
def monitor(project, interval):
    """📡 Live threat intelligence monitoring"""
    from cli.engine.threat_intel import ThreatIntelFeed
    ThreatIntelFeed().monitor_continuous(project, interval)

@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
@click.option("--cloud",   "-c", default="gcp", help="Cloud provider")
def retest(project, cloud):
    """🔄 Auto-retest after applying fixes"""
    from cli.engine.auto_retest import AutoRetest
    AutoRetest(project, cloud).run_full_retest()

@cli.command()
@click.option("--path", "-p", default=".", help="Project path to scan")
def supply(path):
    """🌐 Supply chain security scan"""
    from cli.engine.supply_chain import SupplyChainDetector
    SupplyChainDetector(path).run_full_scan()

@cli.command("pr-review")
@click.option("--owner",  "-o", required=True, help="GitHub owner/org name")
@click.option("--repo",   "-r", required=True, help="Repository name")
@click.option("--pr",     "-n", required=True, type=int, help="PR number")
@click.option("--demo",         is_flag=True,  help="Run demo scan (no GitHub token needed)")
def pr_review(owner, repo, pr, demo):
    """🔍 GitHub PR security review"""
    from cli.engine.github_pr_review import GitHubPRReviewer
    reviewer = GitHubPRReviewer()
    if demo:
        reviewer.demo_scan()
    else:
        reviewer.review_pr(owner, repo, pr)

@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
@click.option("--interval","-i", default=300,   help="Scan interval (seconds)")
def watch(project, interval):
    """👁  Watch GCP project continuously"""
    from cli.scanner.live_watch import LiveWatcher
    LiveWatcher(project, interval).run_watch()

# ── NEW standalone commands ────────────────────────────────────────────────────
@cli.command()
@click.option("--project",  "-p", required=True, help="Project ID")
@click.option("--resource", "-r", default=None,  help="Specific resource to analyze")
def blast(project, resource):
    """💥 Blast Radius Calculator — domino effect of a breach"""
    from cli.engine.blast_radius import BlastRadiusCalculator
    BlastRadiusCalculator().display(
        resource=resource or f"GCP Project: {project}",
        resource_type="Storage Buckets",
        findings=[],
        project_id=project,
    )

@cli.command("breach-cost")
@click.option("--project",  "-p", required=True,    help="Project ID")
@click.option("--records",  "-n", default=500000,   help="Estimated records at risk")
@click.option("--data",     "-d", default="PII",
    type=click.Choice(["PII","Financial","Healthcare","Generic"]),
    help="Data type")
@click.option("--industry", "-i", default="tech",   help="Industry sector")
@click.option("--downtime", "-t", default=24,       help="Estimated downtime hours")
def breach_cost_cmd(project, records, data, industry, downtime):
    """💰 Breach Cost Estimator — financial impact in dollars"""
    from cli.engine.breach_cost import BreachCostEstimator
    BreachCostEstimator().display(
        findings=[], records_at_risk=records,
        data_type=data, industry=industry,
        downtime_hours=downtime, project_id=project,
    )

@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
def timeline(project):
    """📈 Security Posture Timeline — progress over time"""
    from cli.engine.security_timeline import SecurityTimeline
    SecurityTimeline().display(project)

@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
@click.option("--rounds",  "-n", default=4,     help="Number of attack rounds")
def twin(project, rounds):
    """🪞 Digital Twin — simulate attacks on a virtual copy"""
    from cli.engine.digital_twin import DigitalTwin
    dt = DigitalTwin()
    dt.build_twin(project)
    dt.run_simulation(project)
    dt.display_summary(project)

@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
@click.option("--rounds",  "-n", default=4,     help="Number of battle rounds")
def simulate(project, rounds):
    """⚔️  Red vs Blue Team Simulator"""
    from cli.engine.redblue_sim import RedBlueSim
    RedBlueSim().run(project, rounds=rounds)

@cli.command("dark-web")
@click.option("--domain",  "-d", required=True,  help="Company domain (e.g. myco.com)")
@click.option("--project", "-p", default=None,   help="Project ID")
@click.option("--emails",  "-e", multiple=True,  help="Emails to check")
def dark_web(domain, project, emails):
    """🌑 Dark Web Monitor — check if your assets are exposed"""
    from cli.engine.darkweb_monitor import DarkWebMonitor
    DarkWebMonitor().scan_company(
        domain=domain,
        emails=list(emails) or None,
        project_id=project or domain,
    )

@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
@click.option("--topic",   "-t", default=None,  help="Specific security topic")
def learn(project, topic):
    """🎓 Training Mode with topic selection"""
    from cli.engine.training_mode import TrainingMode
    tm = TrainingMode()
    if topic:
        tm.start_topic(topic)
    else:
        tm.start_training()

@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
def profile(project):
    """🏆 Show your gamification profile and XP"""
    from cli.engine.gamification import GamificationEngine
    GamificationEngine().display_profile()

@cli.command()
@click.option("--project",  "-p", required=True,  help="Project ID")
@click.option("--question", "-q", default=None,   help="Security question in plain English")
def ask(project, question):
    """💬 Natural Language Scanner — ask in plain English"""
    from cli.engine.nlp_scan import NLPScanner
    scanner = NLPScanner()
    if question:
        scanner.ask(question, project)
    else:
        scanner.interactive(project)

@cli.command()
@click.option("--project",  "-p", required=True,  help="Project ID")
@click.option("--interval", "-i", default=30,     help="Refresh interval (seconds)")
def geo(project, interval):
    """🌍 Geo-Location Attack Tracker"""
    from cli.engine.geo_tracker import GeoTracker
    tracker = GeoTracker()
    tracker.display_live_map(project)

@cli.command()
@click.option("--project", "-p", required=True,  help="Project ID")
@click.option("--output",  "-o", default="reports", help="Output directory")
def evidence(project, output):
    """📸 Generate court-ready evidence report"""
    from cli.engine.evidence_generator import EvidenceGenerator
    EvidenceGenerator(output).generate([], project)

# ─────────────────────────────────────────────
#  WEB DASHBOARD
# ─────────────────────────────────────────────
@cli.command()
@click.option("--project",  "-p", required=True, help="GCP Project ID")
@click.option("--live",           is_flag=True,  help="Enable live refresh mode")
@click.option("--interval", "-i", default=300,   help="Refresh interval in seconds")
def dashboard(project, live, interval):
    """🖥️  Launch live security dashboard in browser"""
    from cli.engine.web_dashboard import WebDashboard
    WebDashboard(project).launch(live=live, interval=interval)

# ─────────────────────────────────────────────
#  AUTH TEST — Unauthenticated Access Tester
# ─────────────────────────────────────────────
@cli.command("auth-test")
@click.option("--project",      "-p", default=None, help="GCP Project ID")
@click.option("--region",       "-r", default="us-east-1", help="AWS Region")
@click.option("--subscription", "-s", default=None, help="Azure Subscription ID")
@click.option("--tenancy",      "-t", default=None, help="Oracle Tenancy ID")
@click.option("--account-id",   "-a", default=None, help="AWS Account ID")
@click.option("--all-clouds",         is_flag=True, help="Test all configured clouds")
def auth_test(project, region, subscription, tenancy, account_id, all_clouds):
    """🔓 Unauthenticated Access Tester — find resources exposed WITHOUT credentials

    \b
    Tests across all clouds:
      GCP   — Public buckets, Cloud Functions, Firebase, metadata server
      AWS   — Public S3, EC2 metadata, Lambda URLs, Cognito misconfig
      Azure — Public Blob, App Services, Functions, Key Vault
      Oracle — Public Object Storage, API Gateway, Identity API
    """
    from cli.engine.auth_tester import MultiCloudAuthTester

    tester = MultiCloudAuthTester()
    ran    = False

    if project or all_clouds:
        if project:
            tester.run_gcp(project)
            ran = True

    if all_clouds or (not project and not subscription and not tenancy):
        from cli.config import config
        if config.AWS_ACCESS_KEY_ID or all_clouds:
            tester.run_aws(region, account_id)
            ran = True
        if config.AZURE_SUBSCRIPTION_ID and (all_clouds or subscription):
            tester.run_azure(subscription or config.AZURE_SUBSCRIPTION_ID)
            ran = True
        if config.ORACLE_TENANCY_ID and (all_clouds or tenancy):
            tester.run_oracle(tenancy or config.ORACLE_TENANCY_ID)
            ran = True
    else:
        if subscription:
            tester.run_azure(subscription)
            ran = True
        if tenancy:
            tester.run_oracle(tenancy)
            ran = True
        if region and not project and not subscription and not tenancy:
            tester.run_aws(region, account_id)
            ran = True

    if not ran:
        console.print(
            "  ⚠  Provide at least one of: --project / --region / --subscription / --tenancy / --all-clouds",
            style="bold yellow"
        )
        return

    tester.display_summary()

# ─────────────────────────────────────────────
#  VERSION
# ─────────────────────────────────────────────
@cli.command()
def version():
    """📌 Show SkullMap version"""
    console.print("  💀 SkullMap v2.0.0",                               style="bold red")
    console.print("  Multi-Cloud Attack Chain Intelligence",             style="bold red")
    console.print("  GCP | AWS | Azure | Oracle | K8s | Cross-Cloud\n", style="bold red")

# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────
def _save_report(findings, chains, risk_report, project, output):
    import os
    import json
    from datetime import datetime

    os.makedirs(output, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = f"{output}/skullmap_{project}_{timestamp}.json"

    report = {
        "project":     project,
        "timestamp":   timestamp,
        "findings":    findings,
        "chains":      chains,
        "risk_report": risk_report,
    }

    with open(filename, "w") as f:
        json.dump(report, f, indent=2)

    console.print(f"\n  ✓ Report saved: {filename}\n", style="bold green")

if __name__ == "__main__":
    cli()
