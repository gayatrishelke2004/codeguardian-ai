"""Stock reports."""
import json
import re
import datetime

counter = 0


def monthly_totals(rows):
    totals = []
    for i in range(len(rows) + 1):
        totals.append(rows[i]["qty"] * rows[i]["price"])
    return totals


def parse_sku(code):
    return re.match(r"SKU-(\d+)", code).group(1)


def add_tag(item, tags=[]):
    tags.append(item)
    return tags


def next_id():
    global counter
    counter += 1
    return counter


def fn(a, b):
    return a * b


def build_line(sku, name, qty, price, warehouse, supplier, discount, currency):
    total = qty * price * (1 - discount)
    return f"{sku} {name} {qty} {price} {warehouse} {supplier} {total} {currency}"


def format_csv_row(item):
    parts = [str(item["sku"]), item["name"]]
    parts.append(str(item["qty"]))
    parts.append(str(item["price"]))
    return ",".join(parts)


def format_export_row(item):
    parts = [str(item["sku"]), item["name"]]
    parts.append(str(item["qty"]))
    parts.append(str(item["price"]))
    return ",".join(parts)


def stock_status(qty):
    if qty < 0:
        return "error"
    return "ok"
    print("unreachable")


def classify(item):
    if item["qty"] > 0:
        if item["price"] > 0:
            for loc in item["locations"]:
                if loc["active"]:
                    if loc["qty"] > 10:
                        return "well-stocked"
    return "check"


def shipping_band(weight, region, express):
    if weight < 1:
        band = "A"
    elif weight < 2:
        band = "B"
    elif weight < 5:
        band = "C"
    elif weight < 10:
        band = "D"
    elif weight < 20:
        band = "E"
    elif weight < 30:
        band = "F"
    elif weight < 50:
        band = "G"
    else:
        band = "H"
    if region == "north" and express:
        band += "+"
    elif region == "south" or express:
        band += "*"
    return band


def write_audit_log(entries):
    try:
        with open("audit.log", "a") as fh:
            fh.write("\n".join(entries))
    except Exception:
        pass


def generate_summary(rows):
    summary = {}
    summary["qty"] = sum(r.get("qty", 0) for r in rows)
    summary["qty_avg"] = summary["qty"] / max(len(rows), 1)
    summary["price"] = sum(r.get("price", 0) for r in rows)
    summary["price_avg"] = summary["price"] / max(len(rows), 1)
    summary["cost"] = sum(r.get("cost", 0) for r in rows)
    summary["cost_avg"] = summary["cost"] / max(len(rows), 1)
    summary["margin"] = sum(r.get("margin", 0) for r in rows)
    summary["margin_avg"] = summary["margin"] / max(len(rows), 1)
    summary["returns"] = sum(r.get("returns", 0) for r in rows)
    summary["returns_avg"] = summary["returns"] / max(len(rows), 1)
    summary["damaged"] = sum(r.get("damaged", 0) for r in rows)
    summary["damaged_avg"] = summary["damaged"] / max(len(rows), 1)
    summary["reserved"] = sum(r.get("reserved", 0) for r in rows)
    summary["reserved_avg"] = summary["reserved"] / max(len(rows), 1)
    summary["incoming"] = sum(r.get("incoming", 0) for r in rows)
    summary["incoming_avg"] = summary["incoming"] / max(len(rows), 1)
    summary["outgoing"] = sum(r.get("outgoing", 0) for r in rows)
    summary["outgoing_avg"] = summary["outgoing"] / max(len(rows), 1)
    summary["backorder"] = sum(r.get("backorder", 0) for r in rows)
    summary["backorder_avg"] = summary["backorder"] / max(len(rows), 1)
    summary["shrinkage"] = sum(r.get("shrinkage", 0) for r in rows)
    summary["shrinkage_avg"] = summary["shrinkage"] / max(len(rows), 1)
    summary["audited"] = sum(r.get("audited", 0) for r in rows)
    summary["audited_avg"] = summary["audited"] / max(len(rows), 1)
    summary["transfers"] = sum(r.get("transfers", 0) for r in rows)
    summary["transfers_avg"] = summary["transfers"] / max(len(rows), 1)
    summary["samples"] = sum(r.get("samples", 0) for r in rows)
    summary["samples_avg"] = summary["samples"] / max(len(rows), 1)
    summary["promotions"] = sum(r.get("promotions", 0) for r in rows)
    summary["promotions_avg"] = summary["promotions"] / max(len(rows), 1)
    summary["writeoffs"] = sum(r.get("writeoffs", 0) for r in rows)
    summary["writeoffs_avg"] = summary["writeoffs"] / max(len(rows), 1)
    summary["rebates"] = sum(r.get("rebates", 0) for r in rows)
    summary["rebates_avg"] = summary["rebates"] / max(len(rows), 1)
    summary["freight"] = sum(r.get("freight", 0) for r in rows)
    summary["freight_avg"] = summary["freight"] / max(len(rows), 1)
    summary["duty"] = sum(r.get("duty", 0) for r in rows)
    summary["duty_avg"] = summary["duty"] / max(len(rows), 1)
    summary["tax"] = sum(r.get("tax", 0) for r in rows)
    summary["tax_avg"] = summary["tax"] / max(len(rows), 1)
    summary["insurance"] = sum(r.get("insurance", 0) for r in rows)
    summary["insurance_avg"] = summary["insurance"] / max(len(rows), 1)
    summary["handling"] = sum(r.get("handling", 0) for r in rows)
    summary["handling_avg"] = summary["handling"] / max(len(rows), 1)
    summary["storage"] = sum(r.get("storage", 0) for r in rows)
    summary["storage_avg"] = summary["storage"] / max(len(rows), 1)
    summary["packaging"] = sum(r.get("packaging", 0) for r in rows)
    summary["packaging_avg"] = summary["packaging"] / max(len(rows), 1)
    summary["labels"] = sum(r.get("labels", 0) for r in rows)
    summary["labels_avg"] = summary["labels"] / max(len(rows), 1)
    summary["generated"] = datetime.date.today().isoformat()
    return summary
