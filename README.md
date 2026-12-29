# Cybersecurity Login & Incident Analysis

A MySQL project that stores login activity (a public Kaggle sample plus simulated attacks) and uses rule-based SQL detections to raise security alerts and open incidents. The intended users are students and junior security analysts learning to review login activity.

## Problem definition

**Problem.** Organisations record every login attempt, but analysts cannot read thousands of events by hand. Attacks such as password guessing, password spraying and stolen-credential use are hidden among normal logins.

**Target users.** Security analysts who review login activity, and students learning how SQL supports security monitoring.

**Objectives.**
1. Design a normalised MySQL database for users, devices, IP addresses, login events, alerts and incidents.
2. Detect five suspicious login patterns with SQL rules.
3. Turn detections into alerts and incidents automatically, without duplicates.
4. Show, with automated tests, that the rules find the simulated attacks and ignore the decoy.

**Scope.** In scope: schema, sample data, detection rules, alert/incident workflow, analysis queries, tests and documentation. Out of scope: real-time ingestion, real logs, machine learning and a custom user interface. A Power BI dashboard is planned; its data and build steps are in `powerbi/`.

**Stack:** MySQL 8.0.16+ (tested on 8.4.13), MySQL Workbench, Python 3.9+ (standard library only, for data preparation).

## What it does

- **1,047 login events** for 69 users: 1,000 from a public Kaggle dataset and 47 simulated attack rows.
- **5 detection rules**, each a SQL view:

| Rule | Logic | Severity |
|---|---|---|
| Brute force | 5+ failures for one user in a rolling 10 minutes | medium |
| Success after failures | Success preceded by 3+ failures in the previous 10 minutes | high |
| Password spray | One IP fails against 10+ distinct users in 30 minutes | high |
| Impossible travel | Consecutive successes from different countries < 2 hours apart | high |
| Unusual time | Success 00:00–05:59 for a user whose night logins are < 20% of their total | low |

- **`generate_alerts()` stored procedure** turns rule hits into alerts and opens an incident for each high-severity alert. It runs in one transaction and is idempotent: running it twice adds nothing.
- **Triggers:** reject future-dated log events; keep `incidents.closed_at` in step with the status.
- **32 automated tests** (`tests.sql`): exact detection results, a decoy that must *not* alert, threshold boundaries, every constraint, both triggers, rollback and idempotency.

## Data source and cleaning

- **Source:** [Login Data Set for Risk-Based Authentication](https://www.kaggle.com/datasets/dasgroup/rba-dataset) by Stephan Wiefling, Paul René Jørgensen, Sigurd Thunem and Luigi Lo Iacono, licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). It is a public research dataset synthesized from real login behaviour at a Norwegian single sign-on service, so it contains no real people.
- **Sample:** `prepare_kaggle_sample.py` reads the first part of the 9 GB file (1,262,912 rows) and keeps the whole history of active users until it has 1,000 logins: 69 users, 3 to 19 February 2020.
- **Cleaning:** removed 453,631 rows that share one placeholder user ID, dropped 70 duplicates, validated IPs and country codes, and labelled blank device types as `unknown`.
- **Changes to the data:** users are renamed `user_001` to `user_069`, unused columns are dropped, and the 47 simulated rows are added. Every row keeps a `source` label (`kaggle` or `simulated`).
- **Simulated attacks:** `generate_data.py` adds a brute force that succeeds, one that fails, a password spray over 15 users, an impossible trip, two night logins and a slow-failure decoy.

## Result

One query shows everything on one screen:

```sql
SELECT * FROM v_security_report ORDER BY finding;
```

| Finding | Severity | Alerts | In Kaggle data | Simulated | Incidents |
|---|---|---|---|---|---|
| 1. Repeated failed logins | medium | 6 | 4 | 2 | 0 |
| 2. One IP, many users | high | 1 | 0 | 1 | 1 |
| 3. Unusual login time | low | 10 | 7 | 3 | 0 |
| 4. Success after failures | high | 7 | 6 | 1 | 7 |
| 5. Impossible travel | high | 3 | 2 | 1 | 3 |

Every simulated attack is found and the decoy is ignored. The 19 Kaggle alerts are logins worth reviewing. They are not confirmed attacks, because the sample does not say what really happened. Full output: `sample-output.txt`.

## Setup

Create an empty database (e.g. `cybersecurity_kaggle`), then run the files in this order, in Workbench or the CLI:

```sh
mysql -u YOUR_USERNAME -p cybersecurity_kaggle < schema.sql
mysql -u YOUR_USERNAME -p cybersecurity_kaggle < sample_data.sql
mysql -u YOUR_USERNAME -p cybersecurity_kaggle < detections.sql
mysql -u YOUR_USERNAME -p cybersecurity_kaggle -e "CALL generate_alerts()"
mysql -u YOUR_USERNAME -p cybersecurity_kaggle < queries.sql
mysql -u YOUR_USERNAME -p cybersecurity_kaggle < tests.sql
```

`tests.sql` should end with `passed` 32 and `failed` 0. It rolls back its own changes. `additional_sql.sql` (concept demos) can be run any time after `detections.sql`.

`schema.sql` is re-runnable: it **drops and recreates this project's six tables**, so run it only in the project's database. `sample_data.sql` is committed, so Python is not needed. To regenerate it, run `python3 generate_data.py`; the output is identical every time.

## Screenshots

**These screenshots show the earlier version of the project (2,445 generated events, 30 tests), not the Kaggle data above.** They were taken in **MySQL Workbench** against the local MySQL 8.4.13 database. Red boxes and numbers mark the key parts, and the panel beside each one explains them.

| # | Shows | PDF requirement |
|---|---|---|
| 00 | ![ER diagram](screenshots/00-er-diagram.png) | Database design (ER diagram) |
| 01 | ![Tables](screenshots/01-tables.png) | Database design, sample data |
| 02 | ![Generate alerts](screenshots/02-generate-alerts.png) | Stored procedure, transaction |
| 03 | ![Window function](screenshots/03-window-function.png) | Window functions, timestamp analysis |
| 04 | ![Brute force](screenshots/04-brute-force.png) | Output: repeated failed logins |
| 05 | ![IP patterns](screenshots/05-ip-patterns.png) | Output: IP-based patterns |
| 06 | ![Unusual time](screenshots/06-unusual-time.png) | Output: unusual login times |
| 07 | ![Success after failures](screenshots/07-success-after-failures.png) | Output: successful logins after failures |
| 08 | ![Rule comparison](screenshots/08-rule-comparison.png) | Design reasoning |
| 09 | ![Incidents](screenshots/09-incidents.png) | Output: incident summaries |
| 10 | ![Tests](screenshots/10-tests.png) | Testing: 30/30 passed |

## Demo

`demo/cybersecurity-sql-demo.mp4` is a narrated walkthrough of the same earlier version (synthetic voice). `demo.md` is a longer script for presenting it live.

## Project files

| File | Contents |
|---|---|
| `schema.sql` | Tables, keys, CHECK constraints, indexes |
| `prepare_kaggle_sample.py` → `data/kaggle_sample.csv` | Samples and cleans the Kaggle file |
| `generate_data.py` → `sample_data.sql` | Adds simulated attacks, writes the SQL inserts |
| `powerbi/` | Import-ready CSV and dashboard build steps |
| `detections.sql` | 5 rule views, 3 report views, `generate_alerts()`, `user_timeline()`, 2 triggers |
| `queries.sql` | Required analysis outputs |
| `additional_sql.sql` | ALTER, UPDATE…JOIN, view, subqueries, window functions, EXPLAIN, transactional CRUD |
| `tests.sql` | 32 automated PASS/FAIL tests |
| `sample-output.txt` | Captured output of `queries.sql` |
| `ER-diagram.md` | ER diagram (Mermaid), normalization and index notes |
| `screenshots/` | Annotated MySQL Workbench screenshots, plus the ER diagram |
| `demo/cybersecurity-sql-demo.mp4` | Narrated demo video |
| `manual_checks.md`, `demo.md`, `PRESENTATION-GUIDE.md` | Viva and demo material |

## SQL concepts covered

DDL and ALTER; PK, FK, UNIQUE, NOT NULL, ENUM and CHECK constraints; INSERT, UPDATE and DELETE; multi-table JOINs, self-joins and LEFT JOIN anti-joins; GROUP BY/HAVING and conditional aggregation; scalar, correlated and `NOT EXISTS` subqueries; CTEs; views; window functions (`COUNT`/`SUM OVER` with `RANGE INTERVAL` frames, `LAG`, `RANK`, `DENSE_RANK`, `ROW_NUMBER`); stored procedures with parameters, error handlers and `SIGNAL`; triggers; transactions with rollback; indexes and `EXPLAIN`.

## Resume bullets

- Designed a normalised 6-table MySQL schema for login and incident data with foreign keys, CHECK constraints, indexes and 2 triggers.
- Wrote 5 SQL detection rules (brute force, password spray, impossible travel, success-after-failures, unusual time) using window functions with sliding time frames, CTEs and self-joins.
- Built an idempotent, transactional stored procedure that turns detections into alerts and incidents.
- Cleaned a 1,000-login sample of a public Kaggle dataset in Python and added labelled simulated attacks. 32 automated SQL tests confirm the rules find every simulated attack.

## Rules and limitations

- The rules are illustrative and rule-based. They can miss attacks and flag harmless activity, and they do not prove an attack happened.
- All times are assumed to be in one time zone. Kaggle country labels come from the dataset; simulated ones are made up.
- The simulated attacks are easy to find on purpose. This is not a measured detection rate, and Kaggle alerts have no confirmed answer to compare with.
- No performance numbers were measured. `EXPLAIN` only shows which index MySQL plans to use.
- Kaggle IP addresses are artificial values from the dataset. Simulated attacks use RFC 5737 documentation addresses. Do not import real logs without authorization and a privacy plan.
