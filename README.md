# Cybersecurity Login & Incident Analysis

A MySQL project that stores synthetic login activity and uses rule-based SQL detections to raise security alerts and open incidents. The intended users are students and junior security analysts learning to review login activity.

## Problem definition

**Problem.** Organisations record every login attempt, but analysts cannot read thousands of events by hand. Attacks such as password guessing, password spraying and stolen-credential use are hidden among normal logins.

**Target users.** Security analysts who review login activity, and students learning how SQL supports security monitoring.

**Objectives.**
1. Design a normalised MySQL database for users, devices, IP addresses, login events, alerts and incidents.
2. Detect five suspicious login patterns with SQL rules.
3. Turn detections into alerts and incidents automatically, without duplicates.
4. Show, with automated tests, that the rules find the planted attacks and ignore normal activity.

**Scope.** In scope: schema, synthetic data, detection rules, alert/incident workflow, analysis queries, tests and documentation. Out of scope: real-time ingestion, real logs, machine learning, a dashboard and a user interface.

**Stack:** MySQL 8.0.16+ (tested on 8.4.13), MySQL Workbench, Python 3.9+ (standard library only, for data generation).

## What it does

- **2,445 synthetic login events** for 60 users over 4 weeks, made by `generate_data.py` with a fixed seed. The data has normal working-hours activity with occasional password typos, plus planted attack patterns.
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
- **30 automated tests** (`tests.sql`): exact detection results, a decoy that must *not* alert, threshold boundaries, every constraint, both triggers, rollback and idempotency.

## Result on the sample data

Every planted pattern is detected, the decoy is ignored, and the 2,400+ normal events produce no false alerts: 8 alerts and 3 incidents in total. User `sara07` triggers three rules (brute force → successful login from an unknown device in NL at 03:14). That correlation is the strongest signal in the dataset. Full output: `sample-output.txt`.

## Setup

Create an empty database (e.g. `cyber_project`), then run the files in this order, in Workbench or the CLI:

```sh
mysql -u YOUR_USERNAME -p cyber_project < schema.sql
mysql -u YOUR_USERNAME -p cyber_project < sample_data.sql
mysql -u YOUR_USERNAME -p cyber_project < detections.sql
mysql -u YOUR_USERNAME -p cyber_project -e "CALL generate_alerts()"
mysql -u YOUR_USERNAME -p cyber_project < queries.sql
mysql -u YOUR_USERNAME -p cyber_project < tests.sql
```

`tests.sql` should end with `passed 30, failed 0`. It rolls back its own changes. `additional_sql.sql` (concept demos) can be run any time after `detections.sql`.

`schema.sql` is re-runnable: it **drops and recreates this project's six tables**, so run it only in the project's database. `sample_data.sql` is committed, so Python is not needed. To regenerate it, run `python3 generate_data.py`; the output is identical every time.

## Screenshots

All screenshots are taken in **MySQL Workbench** against the local MySQL 8.4.13 database. Red boxes and numbers mark the key parts, and the panel beside each one explains them.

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

`demo/cybersecurity-sql-demo.mp4` is a narrated walkthrough of the Workbench screenshots above (synthetic voice). `demo.md` is a longer script for presenting it live.

## Project files

| File | Contents |
|---|---|
| `schema.sql` | Tables, keys, CHECK constraints, indexes |
| `generate_data.py` → `sample_data.sql` | Synthetic data generator and its output |
| `detections.sql` | 5 rule views, `generate_alerts()`, `user_timeline()`, 2 triggers |
| `queries.sql` | Required analysis outputs |
| `additional_sql.sql` | ALTER, UPDATE…JOIN, view, subqueries, window functions, EXPLAIN, transactional CRUD |
| `tests.sql` | 30 automated PASS/FAIL tests |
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
- Generated 2,445 synthetic login events in Python with planted attack patterns. 30 automated SQL tests confirm every planted pattern is detected and normal activity raises no alerts.

## Rules and limitations

- The rules are illustrative and rule-based. They can miss attacks and flag harmless activity, and they do not prove an attack happened.
- All times are assumed to be in one time zone. "Country" is a synthetic label on each IP, not real geolocation.
- The planted attacks are easy to find on purpose, so the test results show the rules work on this data. They are not a measured detection rate.
- No performance numbers were measured. `EXPLAIN` only shows which index MySQL plans to use.
- Every person, device and event is fictional. IPs come only from the RFC 5737 documentation ranges. Do not import real logs without authorization and a privacy plan.
