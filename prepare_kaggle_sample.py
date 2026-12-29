"""Pick and clean 1,000 login events from the Kaggle RBA dataset.

Usage:  python3 prepare_kaggle_sample.py PART.csv     (writes data/kaggle_sample.csv)

Source: "Login Data Set for Risk-Based Authentication" (Wiefling et al., 2022),
https://www.kaggle.com/datasets/dasgroup/rba-dataset, licence CC BY 4.0.
PART.csv is the beginning of rba-dataset.csv (the full file is 9 GB). The committed
sample came from the first 1,262,912 rows; another cut-off gives another sample.

Sampling keeps whole login histories of active users (10-40 logins each) instead of
random rows, because the detection rules compare a user's logins with each other.
"""
import csv
import random
import re
import sys
from collections import Counter, defaultdict
from ipaddress import ip_address
from pathlib import Path

SEED = 42
SAMPLE = 1000
# One ID holds over a third of the rows, so it is treated as a catch-all, not a person.
PLACEHOLDER_USER = "-4324475583306591935"
OUT = Path(__file__).with_name("data") / "kaggle_sample.csv"
FIELDS = ["login_timestamp", "user_id", "ip_address", "country", "os", "device_type", "successful", "is_attack_ip"]


def clean(row):
    """Return the cleaned row, or None if a required value is missing or invalid."""
    try:
        ip_address(row["IP Address"])
    except ValueError:
        return None
    if not re.fullmatch(r"[A-Z]{2}", row["Country"]) or not row["Login Timestamp"]:
        return None
    return (row["Login Timestamp"][:19], row["User ID"], row["IP Address"], row["Country"],
            row["OS Name and Version"] or "Unknown OS", row["Device Type"] or "unknown",
            int(row["Login Successful"] == "True"), int(row["Is Attack IP"] == "True"))


def main(path):
    stats, seen, history = Counter(), set(), defaultdict(list)
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for raw in csv.DictReader(f):
            stats["read"] += 1
            if raw["User ID"] == PLACEHOLDER_USER:
                stats["placeholder user"] += 1
                continue
            row = clean(raw)
            if row is None:
                stats["missing/invalid"] += 1
            elif row in seen:
                stats["duplicate"] += 1
            else:
                seen.add(row)
                history[row[1]].append(row)

    active = sorted(u for u, rows in history.items() if 10 <= len(rows) <= 40)
    random.Random(SEED).shuffle(active)
    picked = []
    for user in active:
        picked += history[user][:SAMPLE - len(picked)]
        if len(picked) == SAMPLE:
            break
    picked.sort()

    OUT.parent.mkdir(exist_ok=True)
    with open(OUT, "w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(FIELDS)
        writer.writerows(picked)
    print(dict(stats), "| active users:", len(active))
    print(f"Wrote {len(picked)} logins of {len({r[1] for r in picked})} users to {OUT.name}")


if __name__ == "__main__":
    main(sys.argv[1])
