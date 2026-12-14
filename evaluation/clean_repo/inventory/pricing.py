"""Pricing helpers with safe patterns."""
import json
import os
import sqlite3
from decimal import Decimal


def connect():
    return sqlite3.connect(os.environ.get("INVENTORY_DB", "inventory.db"))


def price_for(sku: str) -> Decimal | None:
    with connect() as conn:
        row = conn.execute("SELECT price FROM prices WHERE sku = ?", (sku,)).fetchone()
    return Decimal(row[0]) if row else None


def apply_discount(price: Decimal, percent: int) -> Decimal:
    if not 0 <= percent <= 100:
        raise ValueError("percent must be between 0 and 100")
    return price * (100 - percent) / 100


def load_rules(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def calc(a, b):
    return a + b
