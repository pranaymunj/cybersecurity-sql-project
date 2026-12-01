# Cybersecurity Login and Incident Analysis — Presentation Guide

## What the project does

It stores 2,445 synthetic login events in MySQL. Five SQL detection rules find suspicious patterns: brute force, success after failures, password spraying, impossible travel and unusual login times. A stored procedure turns the hits into alerts and opens incidents for the serious ones.

## Opening the project

1. Open MySQL Workbench and choose **Cybersecurity Project**. The local root account currently has an empty password; if prompted, leave it blank and select OK.
2. This version changes the tables. Load it once in the `cybersecurity_project` schema by opening and running, in order: `schema.sql` (it drops and recreates the six project tables), `sample_data.sql`, `detections.sql`, then run `CALL generate_alerts();`.
3. Open `queries.sql` and press **Run**. Click the numbered result tabs to see each output.
4. Open `tests.sql` and press **Run**. The last result should show 30 passed, 0 failed.

## What to say to your teacher

“My project is Cybersecurity Login and Incident Analysis. Security teams get thousands of login events, so I built a MySQL database and SQL rules that pick out the few events worth investigating. All the data is synthetic.”

“There are six tables: users, devices, IP addresses, login logs, security alerts and incidents. Foreign keys link them, and CHECK constraints enforce rules like ‘a failed login must have a failure reason’ and ‘a closed incident must have a closing time’.”

“I generated the data with a Python script. It has four weeks of normal activity for 60 users, plus attack patterns I planted at known times so I can test the rules.”

“Each rule is a view. Brute force uses a window function, `COUNT(*) OVER` with a 10-minute `RANGE` frame, so it counts failures in a sliding window. Password spray needs distinct users per IP, and MySQL doesn't allow `COUNT(DISTINCT)` as a window function, so that rule uses a self-join. Impossible travel uses `LAG` to compare each login with the previous one.”

“The procedure `generate_alerts()` inserts alerts from every rule in one transaction. It is idempotent, so running it twice doesn't create duplicates. Triggers block future timestamps and set the closing time when an incident is closed.”

“The result: all planted attacks were detected, the decoy wasn't, and there were no false alerts from normal activity. User sara07 triggered three rules: brute force, then a successful login from an unknown device abroad at 3 a.m. That is the account I would investigate first.”

“I wrote 30 automated tests, including boundaries: 4 failures in 10 minutes is not flagged, 5 is. These are rule-based examples, not proof of an attack.”

## Likely questions

**Why a rolling window instead of grouping by hour?** Grouping by clock hour flags 3 failures spread across 50 minutes, and it misses a burst that crosses an hour boundary (10:58–11:03). Query 1b in `queries.sql` compares the two.

**What is a window function?** It calculates over a set of related rows without collapsing them, unlike GROUP BY. Every row keeps its own result, such as “failures by this user in the last 10 minutes”.

**What does idempotent mean?** Running it again gives the same result. Here, a unique key on (rule_name, log_id) plus `ON DUPLICATE KEY` makes repeated runs add nothing.

**Trigger vs CHECK constraint?** CHECK can't call `NOW()`, so the “no future timestamp” rule needs a trigger.

**What is a transaction?** A group of changes that all succeed or all roll back. If any insert in `generate_alerts()` fails, nothing is kept.

**What is normalization?** Storing each fact once. Country is stored on the IP address, not repeated on every login.

**What is an index for?** It helps MySQL find rows by user and time quickly. `EXPLAIN` in `additional_sql.sql` shows it being used. No speed-up was measured.

**Does this detect every attack?** No. These are illustrative rules that can miss attacks and flag harmless activity. The planted attacks are deliberately clear.

**Where did the data come from?** A seeded Python script, so the output is identical on every run. IPs come from ranges reserved for documentation.

## Before presenting

Practise the script in your own words. Run everything once in Workbench beforehand. Push the folder to GitHub and share the link if required.
