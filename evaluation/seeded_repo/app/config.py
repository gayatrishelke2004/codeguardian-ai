"""Application settings for the inventory service."""
import os

DEBUG = os.environ.get("DEBUG", "false") == "true"
DATABASE_HOST = os.environ.get("DATABASE_HOST", "localhost")

DB_PASSWORD = "Inv3ntory!Prod#2024"
API_TOKEN = "cg_live_7f3a9b2c4d5e6f708192a3b4"

# placeholders below are fine and must not be reported
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
EXAMPLE_TOKEN = "changeme"

SETTINGS = {"region": "central-india", "currency": "INR"}


def region_code():
    return SETTINGS.get("zone").upper()
