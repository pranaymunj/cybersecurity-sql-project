"""Build sample_data.sql from 1,000 Kaggle logins plus simulated attacks.

Usage:  python3 generate_data.py     (reads data/kaggle_sample.csv)

Kaggle rows are loaded unchanged (source = 'kaggle'). Simulated rows are added on top
(source = 'simulated') so the detection rules have known attacks to find, plus one
"slow failures" decoy that must NOT be flagged. Simulated attacker addresses come only
from the documentation range 203.0.113.0/24 (RFC 5737). Output is identical every run.
"""
import csv
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).parent
UNKNOWN_DEVICE = 900
ATTACK_IPS = [(901, "203.0.113.50", "NL"), (902, "203.0.113.51", "BR"),
              (903, "203.0.113.60", "SG"), (904, "203.0.113.70", "US")]


def load_kaggle():
    with open(HERE / "data" / "kaggle_sample.csv", newline="") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r["at"] = datetime.strptime(r["login_timestamp"], "%Y-%m-%d %H:%M:%S")
    return rows


def build():
    rows = load_kaggle()
    user_ids, device_ids, ip_ids = {}, {}, {}
    countries, history = defaultdict(Counter), defaultdict(list)
    devices, ips, events = [], [], []

    for r in rows:
        uid = user_ids.setdefault(r["user_id"], len(user_ids) + 1)
        key = (uid, r["os"], r["device_type"])
        if key not in device_ids:
            device_ids[key] = 1001 + len(device_ids)
            devices.append((device_ids[key], uid, r["os"], r["device_type"]))
        if r["ip_address"] not in ip_ids:
            ip_ids[r["ip_address"]] = 1001 + len(ip_ids)
            ips.append((ip_ids[r["ip_address"]], r["ip_address"], r["country"], int(r["is_attack_ip"])))
        ok = r["successful"] == "1"
        event = (uid, device_ids[key], ip_ids[r["ip_address"]], r["at"], "success" if ok else "failure",
                 None if ok else "not_recorded", "kaggle")
        events.append(event)
        history[uid].append(event)
        countries[uid][r["country"]] += 1

    home = {uid: c.most_common(1)[0][0] for uid, c in countries.items()}
    users = [(uid, f"user_{uid:03d}", home[uid]) for uid in sorted(home)]
    devices.append((UNKNOWN_DEVICE, None, "Unknown device", "unknown"))
    ips += [(i, a, c, 1) for i, a, c in ATTACK_IPS]

    # Simulated attacks target daytime users who are idle around the attack, so the
    # expected result of each planted case is known in advance.
    daytime = [u for u in sorted(history) if home[u] != "US" and len(countries[u]) == 1
               and sum(e[4] == "success" for e in history[u]) >= 10
               and all(e[3].hour >= 6 for e in history[u])]
    used, planted = set(), {}

    def pick(case, *times):
        for u in daytime:
            if u not in used and all(abs(e[3] - t) > timedelta(hours=3) for e in history[u] for t in times):
                used.add(u)
                planted[case] = u
                return u
        raise SystemExit(f"No suitable user for {case}")

    def add(uid, dev, ip, at, reason=None):
        events.append((uid, dev, ip, at, "failure" if reason else "success", reason, "simulated"))

    def usual(uid):
        """Device and IP of the user's last successful Kaggle login."""
        return [e for e in history[uid] if e[4] == "success"][-1][1:3]

    t = datetime(2020, 2, 12, 3, 10)
    u = pick("brute force, then success", t)
    for k in range(12):
        add(u, UNKNOWN_DEVICE, 901, t + timedelta(seconds=20 * k), "bad_password")
    add(u, UNKNOWN_DEVICE, 901, t + timedelta(minutes=4, seconds=30))

    t = datetime(2020, 2, 13, 14, 0)
    u = pick("brute force, locked out", t)
    for k in range(10):
        add(u, UNKNOWN_DEVICE, 902, t + timedelta(seconds=25 * k), "bad_password" if k < 8 else "locked")

    t = datetime(2020, 2, 14, 10, 0)
    u = pick("impossible travel", t)
    dev, ip = usual(u)
    add(u, dev, ip, t)
    add(u, dev, 904, t + timedelta(minutes=40))

    nights = datetime(2020, 2, 9, 1, 45), datetime(2020, 2, 16, 2, 20)
    u = pick("unusual night logins", *nights)
    for t in nights:
        add(u, *usual(u), t)

    t = datetime(2020, 2, 18, 9, 0)
    u = pick("decoy: slow failures, must not alert", t)
    dev, ip = usual(u)
    for k in range(4):
        add(u, dev, ip, t + timedelta(minutes=25 * k), "bad_password")
    add(u, dev, ip, t + timedelta(minutes=76))

    t = datetime(2020, 2, 17, 22, 0)
    targets = [u for u in sorted(history) if u not in used
               and all(abs(e[3] - t) > timedelta(hours=1) for e in history[u])][:15]
    planted["password spray"] = f"{targets[0]}-{targets[-1]} (15 users)"
    for k, u in enumerate(targets):
        add(u, UNKNOWN_DEVICE, 903, t + timedelta(minutes=2 * k), "bad_password")

    events.sort(key=lambda e: (e[3], e[0]))
    return users, devices, ips, [(i,) + e for i, e in enumerate(events, start=1)], planted


def sql_value(v):
    if v is None:
        return "NULL"
    if isinstance(v, int):
        return str(v)
    return "'" + str(v).replace("\\", "\\\\").replace("'", "''") + "'"


def insert(table, cols, rows, batch=500):
    out = []
    for i in range(0, len(rows), batch):
        values = ",\n".join("(" + ",".join(sql_value(v) for v in r) + ")" for r in rows[i:i + batch])
        out.append(f"INSERT INTO {table} ({', '.join(cols)}) VALUES\n{values};")
    return "\n".join(out)


def main():
    users, devices, ips, logs, planted = build()
    header = ["-- GENERATED by generate_data.py. Do not edit by hand; re-run the script.",
              "-- source = 'kaggle': Login Data Set for Risk-Based Authentication, Wiefling et al.,",
              "--   https://www.kaggle.com/datasets/dasgroup/rba-dataset (CC BY 4.0), sampled and cleaned.",
              "-- source = 'simulated': attacks added by this project:"]
    header += [f"--   {case}: user {who}" for case, who in planted.items()]
    body = [insert("users", ["user_id", "username", "home_country"], users),
            insert("devices", ["device_id", "user_id", "device_name", "device_type"], devices),
            insert("ip_addresses", ["ip_id", "address", "country", "is_attack_ip"], ips),
            insert("login_logs", ["log_id", "user_id", "device_id", "ip_id", "logged_at", "outcome",
                                  "failure_reason", "source"], logs)]
    (HERE / "sample_data.sql").write_text("\n".join(header) + "\n\n" + "\n\n".join(body) + "\n")
    print("\n".join(header[4:]))
    print(f"{len(users)} users, {len(devices)} devices, {len(ips)} IPs, {len(logs)} logins",
          dict(Counter(r[-1] for r in logs)))


if __name__ == "__main__":
    main()
