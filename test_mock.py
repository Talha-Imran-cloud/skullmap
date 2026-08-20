"""
💀 SkullMap — Mock Test Script
Run: python test_mock.py
Tests: Azure + GCP + Cross-Cloud chains + Economics + DNA + SmartFix
"""

from rich.console import Console
from rich.panel import Panel

console = Console()

# ─────────────────────────────────────────────
#  MOCK FINDINGS — GCP + Azure (fake data)
# ─────────────────────────────────────────────
MOCK_GCP_FINDINGS = [
    {
        "type":            "PUBLIC_BUCKET",
        "severity":        "CRITICAL",
        "resource":        "my-company-backups-2024",
        "detail":          "Bucket 'my-company-backups-2024' is publicly accessible",
        "chain_potential": True,
        "cloud":           "gcp",
    },
    {
        "type":            "OVERPRIVILEGED_IAM",
        "severity":        "CRITICAL",
        "resource":        "Role: roles/owner",
        "detail":          "Dangerous role 'roles/owner' assigned to 'allUsers'",
        "chain_potential": True,
        "cloud":           "gcp",
    },
    {
        "type":            "UNAUTHENTICATED_FUNCTION",
        "severity":        "HIGH",
        "resource":        "process-payments-func",
        "detail":          "Cloud Function 'process-payments-func' allows unauthenticated access",
        "chain_potential": True,
        "cloud":           "gcp",
    },
]

MOCK_AZURE_FINDINGS = [
    {
        "type":            "AZURE_PUBLIC_STORAGE",
        "severity":        "CRITICAL",
        "resource":        "companyprodstorageacct",
        "detail":          "Storage account 'companyprodstorageacct' allows public blob access",
        "chain_potential": True,
        "cloud":           "azure",
    },
    {
        "type":            "AZURE_OVERPRIVILEGED_RBAC",
        "severity":        "CRITICAL",
        "resource":        "Role: Owner",
        "detail":          "Dangerous role 'Owner' assigned at subscription level to principal 'abc-123'",
        "chain_potential": True,
        "cloud":           "azure",
    },
    {
        "type":            "AZURE_UNAUTHENTICATED_FUNCTION",
        "severity":        "HIGH",
        "resource":        "api-gateway-func",
        "detail":          "Function App 'api-gateway-func' has no authentication enabled",
        "chain_potential": True,
        "cloud":           "azure",
    },
    {
        "type":            "AZURE_OPEN_NSG",
        "severity":        "CRITICAL",
        "resource":        "prod-nsg / AllowSSHFromInternet",
        "detail":          "NSG 'prod-nsg' allows inbound port 22 from Internet",
        "chain_potential": True,
        "cloud":           "azure",
    },
    {
        "type":            "AZURE_PUBLIC_KEYVAULT",
        "severity":        "CRITICAL",
        "resource":        "prod-secrets-vault",
        "detail":          "Key Vault 'prod-secrets-vault' is publicly accessible",
        "chain_potential": True,
        "cloud":           "azure",
    },
]

ALL_FINDINGS = MOCK_GCP_FINDINGS + MOCK_AZURE_FINDINGS


def run_mock_test():
    console.print(Panel.fit(
        "[bold red]💀 SkullMap — Mock Test Mode[/bold red]\n"
        "[white]GCP + Azure + Cross-Cloud (No real credentials needed)[/white]\n"
        "[dim]Fake findings → Real chain analysis[/dim]",
        border_style="red"
    ))

    # ── Step 1: Chain Builder ──────────────────
    console.print("\n[bold yellow]━━━ STEP 1: CHAIN BUILDER ━━━[/bold yellow]")
    from cli.engine.chain_builder import ChainBuilder
    builder = ChainBuilder(ALL_FINDINGS)
    chains  = builder.build_chains()
    builder.display_chains()

    # ── Step 2: Risk Scorer ────────────────────
    console.print("\n[bold yellow]━━━ STEP 2: RISK SCORER ━━━[/bold yellow]")
    from cli.engine.risk_scorer import RiskScorer
    scorer      = RiskScorer(chains, ALL_FINDINGS)
    risk_report = scorer.display_risk_report()

    # ── Step 3: Attacker Economics ─────────────
    console.print("\n[bold yellow]━━━ STEP 3: ATTACKER ECONOMICS ━━━[/bold yellow]")
    from cli.engine.economics import AttackerEconomics
    econ = AttackerEconomics(chains, ALL_FINDINGS)
    econ.display_economics_report()

    # ── Step 4: Chain DNA ──────────────────────
    console.print("\n[bold yellow]━━━ STEP 4: CHAIN DNA FINGERPRINT ━━━[/bold yellow]")
    from cli.engine.chain_dna import ChainDNA
    dna = ChainDNA(chains)
    dna.display_dna_report()

    # ── Step 5: Smart Fix ──────────────────────
    console.print("\n[bold yellow]━━━ STEP 5: SMART FIX OPTIMIZER ━━━[/bold yellow]")
    from cli.engine.smart_fix import SmartFix
    fix = SmartFix(chains, ALL_FINDINGS)
    fix.display_fix_report()

    # ── Summary ────────────────────────────────
    console.print(Panel(
        f"[bold green]✓ Mock test complete![/bold green]\n\n"
        f"[white]Total findings:  {len(ALL_FINDINGS)}[/white]\n"
        f"[white]GCP findings:    {len(MOCK_GCP_FINDINGS)}[/white]\n"
        f"[white]Azure findings:  {len(MOCK_AZURE_FINDINGS)}[/white]\n"
        f"[red]Chains found:    {len(chains)}[/red]\n"
        f"[cyan]Risk score:      {risk_report['overall_score']}/100[/cyan]",
        title="[bold green]💀 SkullMap Mock Test Summary[/bold green]",
        border_style="green"
    ))


if __name__ == "__main__":
    run_mock_test()
