# Demo walkthrough (about 5 minutes)

1. **Problem (30 s).** Analysts can't read thousands of login events by hand. This project stores login logs in MySQL and uses SQL rules to find the few events worth investigating.
2. **Design (1 min).** Show `ER-diagram.md`: users, devices and IPs → login_logs → security_alerts → incidents. Point out a CHECK constraint (a failure must have a reason) and the indexes.
3. **Data (30 s).** `generate_data.py` creates 2,445 synthetic events with planted attacks. Show the planted-pattern comment at the top of `sample_data.sql`.
4. **Detection (1.5 min).** Open `detections.sql` and explain the brute-force view: `COUNT(*) OVER (... RANGE INTERVAL 10 MINUTE PRECEDING)` counts failures in a sliding window. Run `CALL generate_alerts();` and get 8 alerts.
5. **Results (1 min).** Run `queries.sql`. Show query 1b (calendar-hour rule vs rolling window: the old rule flags harmless slow failures), the incident list, and query 5b: `sara07` triggered three rules, which is the strongest signal.
6. **Testing (30 s).** Run `tests.sql` and get 30/30 PASS. Mention the decoy and the boundary tests (4 failures not flagged, 5 flagged).
7. **Limits (15 s).** These are rule-based examples on synthetic data, not proof of an attack.

For submission, take screenshots in MySQL Workbench of the ER diagram, `CALL generate_alerts()`, a few query results and the test summary.
