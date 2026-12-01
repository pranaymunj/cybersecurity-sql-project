"""Generate synthetic login data for the project and write sample_data.sql.

Usage:  python3 generate_data.py            (writes sample_data.sql next to this file)

Everything is fictional. IP addresses come only from the documentation ranges
192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 (RFC 5737). A fixed random seed
makes the output identical on every run, so tests.sql can check exact results.

Normal activity: weekday logins between 08:30 and 19:00, with occasional typos
(at most 2 failures, then a success). On top of that, a few attack patterns are
planted at fixed times (see PLANTED below) so the detection rules have
something real to find, plus one "slow failures" decoy that should NOT be flagged.
"""
import random
from datetime import datetime, timedelta
from pathlib import Path

SEED = 42
N_USERS = 60
START = datetime(2026, 11, 2)   # Monday
DAYS = 28
OUT = Path(__file__).with_name("sample_data.sql")

NAMES = ["aarav", "diya", "kabir", "isha", "rohan", "meera", "arjun", "sara",
         "vivaan", "anaya", "dev", "tara", "yash", "nisha", "kunal", "riya"]
DEPARTMENTS = ["Engineering", "Finance", "HR", "Sales", "Support", "Operations"]

# Attacker / foreign addresses: (ip_id, address, country)
ATTACK_IPS = [(901, "203.0.113.50", "NL"), (902, "203.0.113.51", "BR"),
              (903, "203.0.113.60", "SG"), (904, "203.0.113.70", "US")]
UNKNOWN_DEVICE = 900

PLANTED = {
    "brute_force_compromised": "user 7: 12 failures 03:10-03:13:40 on 2026-11-12 from 203.0.113.50, then success",
    "brute_force_failed": "user 19: 8 bad passwords + 2 lockouts on 2026-11-18 14:00 from 203.0.113.51, no success",
    "password_spray": "203.0.113.60: one failure against each of 15 users, 2026-11-20 22:00-22:28",
    "impossible_travel": "user 25: success from India 10:00, then from US 10:40 on 2026-11-24",
    "night_logins": "user 12: successes at 01:45 on 2026-11-09 and 02:20 on 2026-11-16",
    "decoy_slow_failures": "user 30: 4 failures 25 min apart on 2026-11-26, then success - should NOT alert",
}
# (user_id, date) pairs whose normal activity is skipped so planted cases stay clean.
QUIET_DAYS = {(7, "2026-11-12"), (19, "2026-11-18"), (25, "2026-11-24"), (30, "2026-11-26")}


def build():
    rng = random.Random(SEED)
    users, devices, ips, events = [], [], [], []

    for uid in range(1, N_USERS + 1):
        role = "analyst" if uid <= 2 else "admin" if uid == 3 else "employee"
        users.append((uid, f"{NAMES[uid % len(NAMES)]}{uid:02d}", rng.choice(DEPARTMENTS), role, "IN", 1))
        devices.append((uid, uid, f"Workstation {uid:02d}", rng.choice(["laptop", "desktop"]), 1))
        devices.append((100 + uid, uid, f"Phone {uid:02d}", "mobile", 1))
        ips.append((uid, f"192.0.2.{uid + 10}", "IN", 1))          # office
        ips.append((100 + uid, f"198.51.100.{uid + 10}", "IN", 0))  # home broadband
    devices.append((UNKNOWN_DEVICE, None, "Unknown device", "unknown", 0))
    ips.extend((i, a, c, 0) for i, a, c in ATTACK_IPS)

    def add(uid, dev, ip, at, ok, reason=None):
        events.append((uid, dev, ip, at, "success" if ok else "failure", None if ok else reason))

    # Normal weekday behaviour.
    for day in range(DAYS):
        date = START + timedelta(days=day)
        if date.weekday() >= 5:
            continue
        for uid in range(1, N_USERS + 1):
            if (uid, date.strftime("%Y-%m-%d")) in QUIET_DAYS:
                continue
            for _ in range(rng.choice([1, 1, 2, 2, 3])):
                at = date + timedelta(minutes=rng.randint(8 * 60 + 30, 19 * 60), seconds=rng.randint(0, 59))
                remote = rng.random() < 0.3
                ip = 100 + uid if remote else uid
                dev = 100 + uid if remote and rng.random() < 0.5 else uid
                if rng.random() < 0.06:  # typo: 1-2 failures, then success
                    for k in range(rng.randint(1, 2)):
                        add(uid, dev, ip, at, False, "bad_password")
                        at += timedelta(seconds=rng.randint(10, 50))
                add(uid, dev, ip, at, True)

    # Planted patterns.
    t = datetime(2026, 11, 12, 3, 10)
    for k in range(12):
        add(7, UNKNOWN_DEVICE, 901, t + timedelta(seconds=20 * k), False, "bad_password")
    add(7, UNKNOWN_DEVICE, 901, datetime(2026, 11, 12, 3, 14, 30), True)

    t = datetime(2026, 11, 18, 14, 0)
    for k in range(10):
        add(19, UNKNOWN_DEVICE, 902, t + timedelta(seconds=25 * k), False, "bad_password" if k < 8 else "locked")

    targets = [u for u in range(1, N_USERS + 1) if u not in (7, 12, 19, 25, 30)][:15]
    for k, uid in enumerate(targets):
        add(uid, UNKNOWN_DEVICE, 903, datetime(2026, 11, 20, 22, 0) + timedelta(minutes=2 * k), False, "bad_password")

    add(25, 25, 25, datetime(2026, 11, 24, 10, 0), True)
    add(25, 125, 904, datetime(2026, 11, 24, 10, 40), True)

    add(12, 112, 112, datetime(2026, 11, 9, 1, 45), True)
    add(12, 112, 112, datetime(2026, 11, 16, 2, 20), True)

    for k in range(4):
        add(30, 30, 30, datetime(2026, 11, 26, 9, 0) + timedelta(minutes=25 * k), False, "bad_password")
    add(30, 30, 30, datetime(2026, 11, 26, 10, 16), True)

    events.sort(key=lambda e: (e[3], e[0]))
    logs = [(i,) + e for i, e in enumerate(events, start=1)]
    return users, devices, ips, logs


def sql_value(v):
    if v is None:
        return "NULL"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, datetime):
        return f"'{v:%Y-%m-%d %H:%M:%S}'"
    return "'" + str(v).replace("'", "''") + "'"


def insert(table, cols, rows, batch=500):
    out = []
    for i in range(0, len(rows), batch):
        values = ",\n".join("(" + ",".join(sql_value(v) for v in r) + ")" for r in rows[i:i + batch])
        out.append(f"INSERT INTO {table} ({', '.join(cols)}) VALUES\n{values};")
    return "\n".join(out)


def main():
    users, devices, ips, logs = build()
    header = ["-- GENERATED by generate_data.py (seed %d). Do not edit by hand; re-run the script." % SEED,
              "-- All people, devices, addresses and events are fictional.",
              "-- Planted patterns:"] + [f"--   {k}: {v}" for k, v in PLANTED.items()]
    body = [
        insert("users", ["user_id", "username", "department", "role", "home_country", "is_active"], users),
        insert("devices", ["device_id", "user_id", "device_name", "device_type", "is_managed"], devices),
        insert("ip_addresses", ["ip_id", "address", "country", "is_internal"], ips),
        insert("login_logs", ["log_id", "user_id", "device_id", "ip_id", "logged_at", "outcome", "failure_reason"], logs),
    ]
    OUT.write_text("\n".join(header) + "\n\n" + "\n\n".join(body) + "\n")
    print(f"Wrote {OUT.name}: {len(users)} users, {len(devices)} devices, {len(ips)} IPs, {len(logs)} login events")


if __name__ == "__main__":
    main()
