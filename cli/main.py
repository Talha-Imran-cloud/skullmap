import click
import sys
import os
from rich.console import Console

console = Console()

# ── Version — read from installed package metadata so banner/version()
#    can NEVER drift out of sync with setup.py again ─────────────────────
try:
    from importlib.metadata import version as _pkg_version
    __version__ = _pkg_version("skullmap")
except Exception:
    __version__ = "2.0.5"


def print_banner():
    RED   = "\033[31m"
    BOLD  = "\033[1m"
    RESET = "\033[0m"

    if sys.platform == "win32":
        os.system("chcp 65001 > nul 2>&1")

    skull = [
        r"   _____ _          _ ____  ___            ",
        r"  / ____| |        | | |  \/  |            ",
        r"  \ `--.| | ___   _| | | .  . | __ _ _ __  ",
        r"   `--. \ |/ / | | | | | |\/| |/ _` | '_ \ ",
        r"  /\__/ /   <| |_| | | | |  | | (_| | |_) |",
        r"  \____/|_|\_\\__,_|_|_\_|  |_/\__,_| .__/ ",
        r"                                     | |    ",
        r"                                     |_|    ",
    ]

    line1 = f"SKULLMAP v{__version__}  |  Multi-Cloud Attack Chain Intelligence"
    line2 = "GCP . AWS . Azure . Oracle . K8s . Cross-Cloud"

    inner_w = max(len(line1), len(line2)) + 4
    top     = "\u2554" + "\u2550" * inner_w + "\u2557"
    bottom  = "\u255a" + "\u2550" * inner_w + "\u255d"

    def boxed(text):
        return "\u2551" + text.center(inner_w) + "\u2551"

    print("")
    for line in skull:
        print(f"{BOLD}{RED}{line}{RESET}")
    print("")
    print(f"  {RED}{top}{RESET}")
    print(f"  {BOLD}{RED}{boxed(line1)}{RESET}")
    print(f"  {RED}{boxed(line2)}{RESET}")
    print(f"  {RED}{bottom}{RESET}")
    print("")


@click.group()
def cli():
    """💀 SkullMap — Multi-Cloud Attack Chain Intelligence Tool"""
    print_banner()


# ─────────────────────────────────────────────
#  Shared post-scan add-on runner
#  (keeps the 5 scan commands from re-diverging again)
# ─────────────────────────────────────────────
def _run_addons(chains, findings, risk_report, project, opts):
    from cli.engine.economics         import AttackerEconomics
    from cli.engine.chain_dna         import ChainDNA
    from cli.engine.smart_fix         import SmartFix
    from cli.engine.replay_timeline   import AttackReplayTimeline
    from cli.engine.executive_dashboard import ExecutiveDashboard
    from cli.engine.zero_trust        import ZeroTrustScorer
    from cli.engine.attacker_brain    import AttackerBrain
    from cli.engine.heatmap           import AttackHeatmap
    from cli.engine.bug_bounty        import BugBountyMode
    from cli.engine.breach_cost       import BreachCostEstimator
    from cli.engine.security_timeline import SecurityTimeline
    from cli.engine.digital_twin      import DigitalTwin
    from cli.engine.redblue_sim       import RedBlueSim
    from cli.engine.gamification      import GamificationEngine
    from cli.engine.nlp_scan          import NLPScanner
    from cli.engine.evidence_generator import EvidenceGenerator
    from cli.engine.geo_tracker       import GeoTracker

    if opts.get("blast_radius"):
        risk_report_scorer = opts.get("scorer")
        if risk_report_scorer:
            risk_report_scorer.calculate_compliance_blast()
    if opts.get("economics"):
        AttackerEconomics(chains, findings).display_economics_report()
    if opts.get("dna"):
        ChainDNA(chains).display_dna_report()
    if opts.get("optimize"):
        SmartFix(chains, findings).display_fix_report()
    if opts.get("replay"):
        AttackReplayTimeline(chains, findings).display_all_chains()
    if opts.get("executive"):
        ExecutiveDashboard(chains, findings, risk_report).display_dashboard()
    if opts.get("zero_trust"):
        ZeroTrustScorer(chains, findings).display_zero_trust_report()
    if opts.get("brain"):
        AttackerBrain(chains, findings, project).simulate_all_personas()
    if opts.get("heatmap"):
        AttackHeatmap().display(project_id=project, findings=findings)
    if opts.get("bounty"):
        BugBountyMode(chains, findings, target=opts.get("target", project)).run()
    if opts.get("breach_cost"):
        BreachCostEstimator().display(findings=findings, project_id=project)
    if opts.get("timeline"):
        score = risk_report.get("overall_score", 0) if isinstance(risk_report, dict) else 0
        st = SecurityTimeline()
        st.record(project, score, findings=findings)
        st.display(project)
    if opts.get("twin"):
        DigitalTwin().run_simulation(project, findings=findings)
    if opts.get("simulate"):
        RedBlueSim().run(project, findings=findings)
    if opts.get("gamify"):
        ge = GamificationEngine()
        ge.record_scan(findings)
        ge.display_profile()
    if opts.get("nlp"):
        NLPScanner().interactive(project_id=project)
    if opts.get("evidence"):
        EvidenceGenerator().generate(findings, project_id=project)
    if opts.get("geo"):
        GeoTracker().display_live_map(project)


# ─────────────────────────────────────────────
#  GCP SCAN
# ─────────────────────────────────────────────
@cli.command()
@click.option("--project",      "-p", required=True,    help="GCP Project ID")
@click.option("--watch",        "-w", is_flag=True,     help="Enable watch mode")
@click.option("--interval",     "-i", default=300,      help="Watch interval (seconds)")
@click.option("--ai",                 is_flag=True,     help="Generate AI attack narrative")
@click.option("--predict",            is_flag=True,     help="Predict next attack steps")
@click.option("--darkweb",            is_flag=True,     help="Check dark web leaks")
@click.option("--emails",       "-e", multiple=True,    help="Emails to check on dark web")
@click.option("--persona",
    type=click.Choice(["script_kiddie", "apt", "ransomware"]),
    help="Attacker persona mode")
@click.option("--slack",              is_flag=True,     help="Send Slack alerts")
@click.option("--teams",              is_flag=True,     help="Send Teams alerts")
@click.option("--telegram",           is_flag=True,     help="Send Telegram alerts")
@click.option("--whatsapp",           is_flag=True,     help="Send WhatsApp alerts")
@click.option("--economics",          is_flag=True,     help="Show attacker economics")
@click.option("--dna",                is_flag=True,     help="Generate chain DNA fingerprint")
@click.option("--optimize",           is_flag=True,     help="Show max chain disruption fix")
@click.option("--k8s",                is_flag=True,     help="Include Kubernetes scan")
@click.option("--replay",             is_flag=True,     help="Show attack replay timeline")
@click.option("--supply-chain",       is_flag=True,     help="Scan supply chain")
@click.option("--executive",          is_flag=True,     help="Show executive dashboard")
@click.option("--retest",             is_flag=True,     help="Auto retest after fix")
@click.option("--bounty",             is_flag=True,     help="Bug bounty mode")
@click.option("--target",       "-t", default="target", help="Bug bounty target name")
@click.option("--zero-trust",         is_flag=True,     help="Zero trust assessment")
@click.option("--brain",              is_flag=True,     help="Attacker brain simulator")
@click.option("--threat-intel",       is_flag=True,     help="Live threat intelligence")
@click.option("--heatmap",            is_flag=True,     help="Attack probability heatmap")
@click.option("--benchmark",          is_flag=True,     help="Industry benchmark comparison")
@click.option("--industry",           default="general",help="Industry for benchmark")
@click.option("--blast-radius",       is_flag=True,     help="Compliance blast radius")
@click.option("--breach-cost",        is_flag=True,     help="Financial breach cost estimator")
@click.option("--timeline",           is_flag=True,     help="Security posture timeline")
@click.option("--twin",               is_flag=True,     help="Digital twin simulation")
@click.option("--simulate",           is_flag=True,     help="Red vs Blue simulation")
@click.option("--gamify",             is_flag=True,     help="Gamification XP system")
@click.option("--nlp",                is_flag=True,     help="Natural language scan")
@click.option("--evidence",           is_flag=True,     help="Court-ready evidence report")
@click.option("--geo",                is_flag=True,     help="Geo attack tracker")
@click.option("--chat",               is_flag=True,     help="AI security chat mode")
@click.option("--output",       "-o", default="reports",help="Output directory")
def scan(project, watch, interval, ai, predict, darkweb, emails,
         persona, slack, teams, telegram, whatsapp, economics, dna,
         optimize, k8s, replay, supply_chain, executive, retest,
         bounty, target, zero_trust, brain, threat_intel, heatmap,
         benchmark, industry, blast_radius, breach_cost, timeline,
         twin, simulate, gamify, nlp, evidence, geo, chat, output):
    """💀 Scan GCP project for attack chains"""

    from cli.scanner.gcp_scanner  import GCPScanner
    from cli.engine.chain_builder import ChainBuilder
    from cli.engine.risk_scorer   import RiskScorer
    from cli.engine.benchmarking  import SecurityBenchmarking
    from cli.engine.ai_chat       import AISecurityChat
    from cli.engine.threat_intel  import ThreatIntelFeed
    from cli.scanner.live_watch   import LiveWatcher

    if watch:
        LiveWatcher(project, interval).run_watch()
        return

    console.print(f"\n  💀 Starting SkullMap GCP scan on: {project}\n", style="bold red")

    scanner  = GCPScanner(project)
    findings = scanner.run_full_scan()

    if k8s:
        from cli.scanner.k8s_scanner import K8sScanner
        findings.extend(K8sScanner(project).run_full_scan())

    if supply_chain:
        from cli.engine.supply_chain import SupplyChainDetector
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

    if threat_intel:
        ThreatIntelFeed().display_live_threats(project)
    if benchmark:
        SecurityBenchmarking(chains, findings, risk_report, industry).display_benchmark_report()

    _run_addons(chains, findings, risk_report, project, {
        "blast_radius": blast_radius, "scorer": scorer, "economics": economics,
        "dna": dna, "optimize": optimize, "replay": replay, "executive": executive,
        "zero_trust": zero_trust, "brain": brain, "heatmap": heatmap,
        "bounty": bounty, "target": target, "breach_cost": breach_cost,
        "timeline": timeline, "twin": twin, "simulate": simulate,
        "gamify": gamify, "nlp": nlp, "evidence": evidence, "geo": geo,
    })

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
        predictor = AttackPredictor()
        predictor.predict_next_steps(chains, findings)
        predictor.predict_chain_evolution(chains)

    if slack:
        from cli.alerts.slack_alert import SlackAlerter
        s = SlackAlerter(); s.send_all_chain_alerts(chains); s.send_scan_summary(findings, chains, project)
    if teams:
        from cli.alerts.teams_alert import TeamsAlerter
        t = TeamsAlerter(); t.send_all_chain_alerts(chains); t.send_scan_summary(findings, chains, project)
    if telegram:
        from cli.alerts.telegram_alert import TelegramAlerter
        tg = TelegramAlerter(); tg.send_all_chain_alerts(chains); tg.send_scan_summary(findings, chains, project)
    if whatsapp:
        from cli.alerts.whatsapp_alert import WhatsAppAlerter
        wa = WhatsAppAlerter(); wa.send_all_chain_alerts(chains); wa.send_scan_summary(findings, chains, project)

    if chat:
        AISecurityChat(findings=findings, chains=chains, project_id=project).start_chat()

    if retest:
        from cli.engine.auto_retest import AutoRetest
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
@click.option("--blast-radius",       is_flag=True,        help="Compliance blast radius")
@click.option("--breach-cost",        is_flag=True,        help="Breach cost estimator")
@click.option("--twin",               is_flag=True,        help="Digital twin simulation")
@click.option("--simulate",           is_flag=True,        help="Red vs Blue simulation")
@click.option("--evidence",           is_flag=True,        help="Evidence generator")
@click.option("--slack",              is_flag=True,        help="Slack alerts")
@click.option("--teams",              is_flag=True,        help="Teams alerts")
@click.option("--telegram",           is_flag=True,        help="Telegram alerts")
@click.option("--whatsapp",           is_flag=True,        help="WhatsApp alerts")
@click.option("--chat",               is_flag=True,        help="AI security chat")
@click.option("--output",       "-o", default="reports",   help="Output directory")
def aws_scan(region, profile, ai, predict, economics, dna, optimize,
             replay, executive, bounty, target, zero_trust, brain,
             heatmap, benchmark, industry, blast_radius, breach_cost,
             twin, simulate, evidence, slack, teams, telegram, whatsapp,
             chat, output):
    """🟡 Scan AWS account for attack chains"""

    from cli.scanner.aws_scanner  import AWSScanner
    from cli.engine.chain_builder import ChainBuilder
    from cli.engine.risk_scorer   import RiskScorer
    from cli.engine.benchmarking  import SecurityBenchmarking
    from cli.engine.ai_chat       import AISecurityChat

    project = f"AWS-{region}"
    console.print(f"\n  💀 Starting SkullMap AWS scan — Region: {region}\n", style="bold red")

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

    if benchmark:
        SecurityBenchmarking(chains, findings, risk_report, industry).display_benchmark_report()

    _run_addons(chains, findings, risk_report, project, {
        "blast_radius": blast_radius, "scorer": scorer, "economics": economics,
        "dna": dna, "optimize": optimize, "replay": replay, "executive": executive,
        "zero_trust": zero_trust, "brain": brain, "heatmap": heatmap,
        "bounty": bounty, "target": target, "breach_cost": breach_cost,
        "twin": twin, "simulate": simulate, "evidence": evidence,
    })

    if ai:
        from cli.ai.narrator import AttackNarrator
        AttackNarrator().generate_narrative(chains, findings, project)
    if predict:
        from cli.ai.predictor import AttackPredictor
        AttackPredictor().predict_next_steps(chains, findings)
    if slack:
        from cli.alerts.slack_alert import SlackAlerter
        s = SlackAlerter(); s.send_all_chain_alerts(chains); s.send_scan_summary(findings, chains, project)
    if teams:
        from cli.alerts.teams_alert import TeamsAlerter
        t = TeamsAlerter(); t.send_all_chain_alerts(chains); t.send_scan_summary(findings, chains, project)
    if telegram:
        from cli.alerts.telegram_alert import TelegramAlerter
        tg = TelegramAlerter(); tg.send_all_chain_alerts(chains); tg.send_scan_summary(findings, chains, project)
    if whatsapp:
        from cli.alerts.whatsapp_alert import WhatsAppAlerter
        wa = WhatsAppAlerter(); wa.send_all_chain_alerts(chains); wa.send_scan_summary(findings, chains, project)
    if chat:
        AISecurityChat(findings=findings, chains=chains, project_id=project).start_chat()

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
@click.option("--blast-radius",       is_flag=True,     help="Compliance blast radius")
@click.option("--breach-cost",        is_flag=True,     help="Breach cost estimator")
@click.option("--twin",               is_flag=True,     help="Digital twin simulation")
@click.option("--simulate",           is_flag=True,     help="Red vs Blue simulation")
@click.option("--evidence",           is_flag=True,     help="Evidence generator")
@click.option("--slack",              is_flag=True,     help="Slack alerts")
@click.option("--teams",              is_flag=True,     help="Teams alerts")
@click.option("--telegram",           is_flag=True,     help="Telegram alerts")
@click.option("--whatsapp",           is_flag=True,     help="WhatsApp alerts")
@click.option("--chat",               is_flag=True,     help="AI security chat")
@click.option("--output",       "-o", default="reports",help="Output directory")
def azure_scan(subscription, ai, economics, dna, optimize, replay,
               executive, bounty, target, zero_trust, brain, heatmap,
               benchmark, industry, blast_radius, breach_cost,
               twin, simulate, evidence, slack, teams, telegram,
               whatsapp, chat, output):
    """🔵 Scan Azure subscription for attack chains"""

    from cli.scanner.azure_scanner import AzureScanner
    from cli.engine.chain_builder  import ChainBuilder
    from cli.engine.risk_scorer    import RiskScorer
    from cli.engine.benchmarking   import SecurityBenchmarking
    from cli.engine.ai_chat        import AISecurityChat

    console.print(f"\n  💀 Starting SkullMap Azure scan on: {subscription}\n", style="bold red")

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

    if benchmark:
        SecurityBenchmarking(chains, findings, risk_report, industry).display_benchmark_report()

    _run_addons(chains, findings, risk_report, subscription, {
        "blast_radius": blast_radius, "scorer": scorer, "economics": economics,
        "dna": dna, "optimize": optimize, "replay": replay, "executive": executive,
        "zero_trust": zero_trust, "brain": brain, "heatmap": heatmap,
        "bounty": bounty, "target": target, "breach_cost": breach_cost,
        "twin": twin, "simulate": simulate, "evidence": evidence,
    })

    if ai:
        from cli.ai.narrator import AttackNarrator
        AttackNarrator().generate_narrative(chains, findings, subscription)
    if slack:
        from cli.alerts.slack_alert import SlackAlerter
        s = SlackAlerter(); s.send_all_chain_alerts(chains); s.send_scan_summary(findings, chains, subscription)
    if teams:
        from cli.alerts.teams_alert import TeamsAlerter
        t = TeamsAlerter(); t.send_all_chain_alerts(chains); t.send_scan_summary(findings, chains, subscription)
    if telegram:
        from cli.alerts.telegram_alert import TelegramAlerter
        tg = TelegramAlerter(); tg.send_all_chain_alerts(chains); tg.send_scan_summary(findings, chains, subscription)
    if whatsapp:
        from cli.alerts.whatsapp_alert import WhatsAppAlerter
        wa = WhatsAppAlerter(); wa.send_all_chain_alerts(chains); wa.send_scan_summary(findings, chains, subscription)
    if chat:
        AISecurityChat(findings=findings, chains=chains, project_id=subscription).start_chat()

    _save_report(findings, chains, risk_report, subscription, output)


# ─────────────────────────────────────────────
#  ORACLE SCAN
# ─────────────────────────────────────────────
@cli.command("oracle-scan")
@click.option("--tenancy",  "-t", required=True,         help="Oracle Tenancy ID")
@click.option("--region",   "-r", default="us-ashburn-1",help="Oracle Region")
@click.option("--ai",             is_flag=True,          help="AI attack narrative")
@click.option("--economics",      is_flag=True,          help="Attacker economics")
@click.option("--dna",            is_flag=True,          help="Chain DNA fingerprint")
@click.option("--optimize",       is_flag=True,          help="Max disruption fix")
@click.option("--replay",         is_flag=True,          help="Attack replay timeline")
@click.option("--executive",      is_flag=True,          help="Executive dashboard")
@click.option("--bounty",         is_flag=True,          help="Bug bounty mode")
@click.option("--zero-trust",     is_flag=True,          help="Zero trust assessment")
@click.option("--brain",          is_flag=True,          help="Attacker brain simulator")
@click.option("--heatmap",        is_flag=True,          help="Attack probability heatmap")
@click.option("--blast-radius",   is_flag=True,          help="Compliance blast radius")
@click.option("--breach-cost",    is_flag=True,          help="Breach cost estimator")
@click.option("--evidence",       is_flag=True,          help="Evidence generator")
@click.option("--slack",          is_flag=True,          help="Slack alerts")
@click.option("--teams",          is_flag=True,          help="Teams alerts")
@click.option("--telegram",       is_flag=True,          help="Telegram alerts")
@click.option("--whatsapp",       is_flag=True,          help="WhatsApp alerts")
@click.option("--output",   "-o", default="reports",     help="Output directory")
def oracle_scan(tenancy, region, ai, economics, dna, optimize, replay,
                executive, bounty, zero_trust, brain, heatmap,
                blast_radius, breach_cost, evidence,
                slack, teams, telegram, whatsapp, output):
    """🟠 Scan Oracle Cloud for attack chains"""

    from cli.scanner.oracle_scanner import OracleScanner
    from cli.engine.chain_builder   import ChainBuilder
    from cli.engine.risk_scorer     import RiskScorer

    console.print(f"\n  💀 Starting SkullMap Oracle scan — Tenancy: {tenancy}\n", style="bold red")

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

    _run_addons(chains, findings, risk_report, tenancy, {
        "blast_radius": blast_radius, "scorer": scorer, "economics": economics,
        "dna": dna, "optimize": optimize, "replay": replay, "executive": executive,
        "zero_trust": zero_trust, "brain": brain, "heatmap": heatmap,
        "bounty": bounty, "target": tenancy, "breach_cost": breach_cost,
        "evidence": evidence,
    })

    if ai:
        from cli.ai.narrator import AttackNarrator
        AttackNarrator().generate_narrative(chains, findings, tenancy)
    if slack:
        from cli.alerts.slack_alert import SlackAlerter
        s = SlackAlerter(); s.send_all_chain_alerts(chains); s.send_scan_summary(findings, chains, tenancy)
    if teams:
        from cli.alerts.teams_alert import TeamsAlerter
        t = TeamsAlerter(); t.send_all_chain_alerts(chains); t.send_scan_summary(findings, chains, tenancy)
    if telegram:
        from cli.alerts.telegram_alert import TelegramAlerter
        tg = TelegramAlerter(); tg.send_all_chain_alerts(chains); tg.send_scan_summary(findings, chains, tenancy)
    if whatsapp:
        from cli.alerts.whatsapp_alert import WhatsAppAlerter
        wa = WhatsAppAlerter(); wa.send_all_chain_alerts(chains); wa.send_scan_summary(findings, chains, tenancy)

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
@click.option("--blast-radius",       is_flag=True,        help="Compliance blast radius")
@click.option("--breach-cost",        is_flag=True,        help="Breach cost estimator")
@click.option("--twin",               is_flag=True,        help="Digital twin simulation")
@click.option("--simulate",           is_flag=True,        help="Red vs Blue simulation")
@click.option("--slack",              is_flag=True,        help="Slack alerts")
@click.option("--teams",              is_flag=True,        help="Teams alerts")
@click.option("--telegram",           is_flag=True,        help="Telegram alerts")
@click.option("--whatsapp",           is_flag=True,        help="WhatsApp alerts")
@click.option("--output",       "-o", default="reports",   help="Output directory")
def cross_scan(project, subscription, region, ai, economics, dna,
               optimize, replay, executive, bounty, zero_trust,
               brain, heatmap, blast_radius, breach_cost,
               twin, simulate, slack, teams, telegram, whatsapp, output):
    """🔴 Cross-cloud scan — GCP + AWS + Azure"""

    from cli.scanner.gcp_scanner   import GCPScanner
    from cli.scanner.aws_scanner   import AWSScanner
    from cli.scanner.azure_scanner import AzureScanner
    from cli.engine.chain_builder  import ChainBuilder
    from cli.engine.risk_scorer    import RiskScorer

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

    label = f"{project}+AWS+{subscription}"
    _run_addons(chains, all_findings, risk_report, label, {
        "blast_radius": blast_radius, "scorer": scorer, "economics": economics,
        "dna": dna, "optimize": optimize, "replay": replay, "executive": executive,
        "zero_trust": zero_trust, "brain": brain, "heatmap": heatmap,
        "bounty": bounty, "target": label, "breach_cost": breach_cost,
        "twin": twin, "simulate": simulate,
    })

    if ai:
        from cli.ai.narrator import AttackNarrator
        AttackNarrator().generate_narrative(chains, all_findings, label)
    if slack:
        from cli.alerts.slack_alert import SlackAlerter
        s = SlackAlerter(); s.send_all_chain_alerts(chains); s.send_scan_summary(all_findings, chains, "cross-cloud")
    if teams:
        from cli.alerts.teams_alert import TeamsAlerter
        t = TeamsAlerter(); t.send_all_chain_alerts(chains); t.send_scan_summary(all_findings, chains, "cross-cloud")
    if telegram:
        from cli.alerts.telegram_alert import TelegramAlerter
        tg = TelegramAlerter(); tg.send_all_chain_alerts(chains); tg.send_scan_summary(all_findings, chains, "cross-cloud")
    if whatsapp:
        from cli.alerts.whatsapp_alert import WhatsAppAlerter
        wa = WhatsAppAlerter(); wa.send_all_chain_alerts(chains); wa.send_scan_summary(all_findings, chains, "cross-cloud")

    _save_report(all_findings, chains, risk_report, f"cross_{project}_aws_{subscription}", output)


# ─────────────────────────────────────────────
#  SPECIAL COMMANDS — all fixed to match real engine signatures
# ─────────────────────────────────────────────
@cli.command()
@click.option("--project", "-p", required=True, help="GCP Project ID")
def chat(project):
    """🤖 AI Security Chat — ask anything about your infrastructure"""
    from cli.engine.ai_chat import AISecurityChat
    AISecurityChat(project_id=project).start_chat()


@cli.command()
def train():
    """🎓 Training Mode — learn cloud security topics with AI + quiz"""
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
    """🔄 Auto-retest — verify fixes with before/after comparison"""
    from cli.engine.auto_retest import AutoRetest
    AutoRetest(project, cloud).run_full_retest()


@cli.command()
@click.option("--path", "-p", default=".", help="Project path to scan")
def supply(path):
    """🌐 Supply chain security scan — secrets, packages, IaC

    Note: point --path at the project you want to audit, not at SkullMap's
    own source folder — a security tool's source legitimately contains
    words like "password"/"api_key" inside its own detection-pattern
    definitions, which will otherwise show up as false positives.
    """
    from cli.engine.supply_chain import SupplyChainDetector
    SupplyChainDetector(path).run_full_scan()


@cli.command("pr-review")
@click.option("--repo", "-r", required=True, help="GitHub repo as owner/repo")
@click.option("--pr",   "-n", required=True, type=int, help="PR number")
def pr_review(repo, pr):
    """🔍 GitHub PR security review — auto-blocks dangerous PRs"""
    from cli.engine.github_pr_review import GitHubPRReviewer
    if "/" not in repo:
        console.print("[red]--repo must be in the form owner/repo[/red]")
        return
    owner, repo_name = repo.split("/", 1)
    GitHubPRReviewer().review_pr(owner, repo_name, pr)


@cli.command("dark-web")
@click.option("--domain", "-d", required=True, help="Domain to check")
@click.option("--emails", "-e", multiple=True,  help="Emails to check")
@click.option("--project", "-p", default="your-project", help="Project label")
def dark_web(domain, emails, project):
    """🌑 Dark Web Monitor — check if your assets are exposed"""
    from cli.engine.darkweb_monitor import DarkWebMonitor
    DarkWebMonitor().scan_company(
        domain=domain,
        emails=list(emails) or None,
        project_id=project,
    )


@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
def twin(project):
    """🪞 Digital Twin — simulate attacks on a virtual copy"""
    from cli.engine.digital_twin import DigitalTwin
    DigitalTwin().run_simulation(project, findings=[])


@cli.command()
@click.option("--project", "-p", required=True, help="GCP Project ID")
def simulate(project):
    """⚔️  Red vs Blue Team Simulator"""
    from cli.engine.redblue_sim import RedBlueSim
    RedBlueSim().run(project, findings=[])


@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
def timeline(project):
    """📈 Security Posture Timeline — progress over time"""
    from cli.engine.security_timeline import SecurityTimeline
    SecurityTimeline().display(project)


@cli.command()
def profile():
    """🎮 Show your gamification profile and XP"""
    from cli.engine.gamification import GamificationEngine
    GamificationEngine().display_profile()


@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
def evidence(project):
    """📋 Generate court-ready evidence report"""
    from cli.engine.evidence_generator import EvidenceGenerator
    EvidenceGenerator().generate([], project_id=project)


@cli.command()
@click.option("--project", "-p", required=True, help="Project ID")
def geo(project):
    """🗺️  Geo-Location Attack Tracker"""
    from cli.engine.geo_tracker import GeoTracker
    GeoTracker().display_live_map(project)


@cli.command()
@click.argument("question", nargs=-1, required=True)
@click.option("--project", "-p", default="your-project", help="Project ID")
def ask(question, project):
    """💬 Natural Language Scanner — ask in plain English"""
    from cli.engine.nlp_scan import NLPScanner
    q = " ".join(question)
    NLPScanner().ask(q, project_id=project)


@cli.command("auth-test")
@click.option("--project",      "-p", required=True,        help="GCP Project ID")
@click.option("--region",       "-r", default="us-east-1",  help="AWS Region")
@click.option("--subscription", "-s", default="",            help="Azure Subscription")
@click.option("--tenancy",      "-t", default="",            help="Oracle Tenancy ID")
@click.option("--all-clouds",         is_flag=True,          help="Test AWS/Azure/Oracle too")
def auth_test(project, region, subscription, tenancy, all_clouds):
    """🔓 Unauthenticated Access Tester — find public resources without credentials"""
    from cli.engine.auth_tester import MultiCloudAuthTester
    tester = MultiCloudAuthTester()
    tester.run_gcp(project)
    if all_clouds:
        tester.run_aws(region)
        if subscription:
            tester.run_azure(subscription)
        if tenancy:
            tester.run_oracle(tenancy, region)
    tester.display_summary()


@cli.command()
@click.option("--project",  "-p", required=True, help="GCP Project ID")
@click.option("--interval", "-i", default=300,   help="Scan interval (seconds)")
def watch(project, interval):
    """👁  Watch GCP project continuously"""
    from cli.scanner.live_watch import LiveWatcher
    LiveWatcher(project, interval).run_watch()


@cli.command()
@click.option("--project",  "-p", required=True,   help="GCP Project ID")
@click.option("--live",           is_flag=True,    help="Auto-refresh dashboard continuously")
@click.option("--interval", "-i", default=300,     help="Refresh interval in seconds (with --live)")
def dashboard(project, live, interval):
    """🖥️  Launch the live web dashboard in your browser"""
    from cli.engine.web_dashboard import WebDashboard
    WebDashboard(project).launch(live=live, interval=interval)


@cli.command()
def version():
    """📌 Show SkullMap version"""
    console.print(f"  SkullMap v{__version__} — 50+ features across 6 clouds\n", style="bold red")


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
