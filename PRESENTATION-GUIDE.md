# Cybersecurity Login and Incident Analysis — Presentation Guide

## What the project does

It stores 1,047 login events in MySQL: 1,000 from a public Kaggle research dataset and 47 simulated attack rows. Five SQL detection rules find suspicious patterns: brute force, success after failures, password spraying, impossible travel and unusual login times. A stored procedure turns the hits into alerts and opens incidents for the serious ones.

## Opening the project

1. Open MySQL Workbench and choose **Cybersecurity Project**. The local root account currently has an empty password; if prompted, leave it blank and select OK.
2. Create a schema called `cybersecurity_kaggle` and make it the default (double-click it). Run in order: `schema.sql` (it drops and recreates the six project tables), `sample_data.sql`, `detections.sql`, then `CALL generate_alerts();`.
3. For everything on one screen, run `SELECT * FROM v_security_report ORDER BY finding;`. For each alert, run `SELECT * FROM v_alert_details ORDER BY finding, logged_at;`. `queries.sql` has the detailed outputs.
4. Open `tests.sql` and press **Run**. The last result should show 32 passed, 0 failed.

## What to say to your teacher

“My project is Cybersecurity Login and Incident Analysis. Security teams get thousands of login events, so I built a MySQL database and SQL rules that pick out the few events worth investigating. I used 1,000 logins from a public Kaggle dataset and added labelled attacks to test the rules.”

“There are six tables: users, devices, IP addresses, login logs, security alerts and incidents. Foreign keys link them, and CHECK constraints enforce rules like ‘a failed login must have a failure reason’ and ‘a closed incident must have a closing time’.”

“The Kaggle dataset is based on real login behaviour at a Norwegian sign-on service. I cleaned it in Python: removed a placeholder user and duplicates, and labelled missing device types. Then I added 47 simulated rows, because attacks at known times let me test the rules. A source column keeps the two apart.”

“Each rule is a view. Brute force uses a window function, `COUNT(*) OVER` with a 10-minute `RANGE` frame, so it counts failures in a sliding window. Password spray needs distinct users per IP, and MySQL doesn't allow `COUNT(DISTINCT)` as a window function, so that rule uses a self-join. Impossible travel uses `LAG` to compare each login with the previous one.”

“The procedure `generate_alerts()` inserts alerts from every rule in one transaction. It is idempotent, so running it twice doesn't create duplicates. Triggers block future timestamps and set the closing time when an incident is closed.”

“There are 27 alerts: 8 from my simulated attacks, which were all found, and 19 from the Kaggle data. The Kaggle ones are logins worth reviewing, not proven attacks. High-severity alerts opened 11 incidents. user_001 is the account I would investigate first: 12 failures, then a successful login at 3 a.m. from another country.”

“I wrote 32 automated tests, including boundaries: 4 failures in 10 minutes is not flagged, 5 is. These are rule-based examples, not proof of an attack.”

## Likely questions

**Why a rolling window instead of grouping by hour?** Grouping by clock hour flags 3 failures spread across 50 minutes, and it misses a burst that crosses an hour boundary (10:58–11:03). Query 1b in `queries.sql` compares the two.

**What is a window function?** It calculates over a set of related rows without collapsing them, unlike GROUP BY. Every row keeps its own result, such as “failures by this user in the last 10 minutes”.

**What does idempotent mean?** Running it again gives the same result. Here, a unique key on (rule_name, log_id) plus `ON DUPLICATE KEY` makes repeated runs add nothing.

**Trigger vs CHECK constraint?** CHECK can't call `NOW()`, so the “no future timestamp” rule needs a trigger.

**What is a transaction?** A group of changes that all succeed or all roll back. If any insert in `generate_alerts()` fails, nothing is kept.

**What is normalization?** Storing each fact once. Country is stored on the IP address, not repeated on every login.

**What is an index for?** It helps MySQL find rows by user and time quickly. `EXPLAIN` in `additional_sql.sql` shows it being used. No speed-up was measured.

**Does this detect every attack?** No. These are illustrative rules that can miss attacks and flag harmless activity. The simulated attacks are deliberately clear.

**Where did the data come from?** 1,000 rows are from Kaggle's “Login Data Set for Risk-Based Authentication” (Wiefling et al., CC BY 4.0). It is synthesized from real behaviour, so it has no real people in it. The other 47 rows are simulated by my Python script.

**Is the Power BI dashboard connected live to MySQL?** No. It uses a CSV exported from the `v_powerbi` view. Steps are in `powerbi/README.md`.

## Before presenting

Practise the script in your own words. Run everything once in Workbench beforehand. Push the folder to GitHub and share the link if required.
