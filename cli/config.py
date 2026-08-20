import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # ── GCP ──────────────────────────────────────
    GCP_PROJECT_ID       = os.getenv("GCP_PROJECT_ID", "")
    GCP_CREDENTIALS_FILE = os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "")

    # ── Azure ─────────────────────────────────────
    AZURE_SUBSCRIPTION_ID = os.getenv("AZURE_SUBSCRIPTION_ID", "")
    AZURE_TENANT_ID       = os.getenv("AZURE_TENANT_ID", "")
    AZURE_CLIENT_ID       = os.getenv("AZURE_CLIENT_ID", "")
    AZURE_CLIENT_SECRET   = os.getenv("AZURE_CLIENT_SECRET", "")

    # ── AWS ───────────────────────────────────────
    AWS_ACCESS_KEY_ID     = os.getenv("AWS_ACCESS_KEY_ID", "")
    AWS_SECRET_ACCESS_KEY = os.getenv("AWS_SECRET_ACCESS_KEY", "")
    AWS_SESSION_TOKEN     = os.getenv("AWS_SESSION_TOKEN", "")
    AWS_REGION            = os.getenv("AWS_REGION", "us-east-1")

    # ── Oracle Cloud ──────────────────────────────
    ORACLE_TENANCY_ID  = os.getenv("ORACLE_TENANCY_ID", "")
    ORACLE_USER_ID     = os.getenv("ORACLE_USER_ID", "")
    ORACLE_FINGERPRINT = os.getenv("ORACLE_FINGERPRINT", "")
    ORACLE_KEY_FILE    = os.getenv("ORACLE_KEY_FILE", "")
    ORACLE_REGION      = os.getenv("ORACLE_REGION", "us-ashburn-1")
    ORACLE_CONFIG_FILE = os.getenv("ORACLE_CONFIG_FILE", "")

    # ── AI Keys ───────────────────────────────────
    GEMINI_API_KEY    = os.getenv("GEMINI_API_KEY", "")
    ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")

    # ── Slack ─────────────────────────────────────
    SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "")

    # ── Teams ─────────────────────────────────────
    TEAMS_WEBHOOK_URL = os.getenv("TEAMS_WEBHOOK_URL", "")

    # ── Telegram ──────────────────────────────────
    TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
    TELEGRAM_CHAT_ID   = os.getenv("TELEGRAM_CHAT_ID", "")

    # ── WhatsApp (Twilio) ─────────────────────────
    TWILIO_ACCOUNT_SID   = os.getenv("TWILIO_ACCOUNT_SID", "")
    TWILIO_AUTH_TOKEN    = os.getenv("TWILIO_AUTH_TOKEN", "")
    TWILIO_WHATSAPP_FROM = os.getenv("TWILIO_WHATSAPP_FROM", "")
    TWILIO_WHATSAPP_TO   = os.getenv("TWILIO_WHATSAPP_TO", "")

    # ── GitHub ────────────────────────────────────
    GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
    GITHUB_REPO  = os.getenv("GITHUB_REPO", "")

    # ── Dark Web (HaveIBeenPwned) ─────────────────
    # Get key: https://haveibeenpwned.com/API/Key
    HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")

    # ── Geo Tracker ───────────────────────────────
    # ip-api.com used by default (free, no key needed)
    # Add key for premium higher rate limits
    GEO_API_KEY = os.getenv("GEO_API_KEY", "")

    # ── New Feature Paths ─────────────────────────
    # Security Timeline — local JSON store
    TIMELINE_FILE   = os.getenv("TIMELINE_FILE",  "reports/.skull_timeline.json")
    # Gamification — local XP profile store
    PROFILE_FILE    = os.getenv("PROFILE_FILE",   "reports/.skull_profile.json")
    # Evidence Generator — output folder
    EVIDENCE_DIR    = os.getenv("EVIDENCE_DIR",   "reports/evidence")

    # ── Scan Settings ─────────────────────────────
    WATCH_INTERVAL = int(os.getenv("WATCH_INTERVAL", "300"))
    OUTPUT_DIR     = os.getenv("OUTPUT_DIR", "reports")

config = Config()
