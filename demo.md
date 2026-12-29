# Demo walkthrough (about 5 minutes)

1. **Problem (30 s).** Analysts can't read thousands of login events by hand. This project stores login logs in MySQL and uses SQL rules to find the few events worth investigating.
2. **Design (1 min).** Show `ER-diagram.md`: users, devices and IPs → login_logs → security_alerts → incidents. Point out a CHECK constraint (a failure must have a reason) and the indexes.
3. **Data (30 s).** 1,000 logins from a public Kaggle dataset, cleaned by `prepare_kaggle_sample.py`, plus 47 simulated attack rows from `generate_data.py`. The `source` column separates them.
4. **Detection (1.5 min).** Open `detections.sql` and explain the brute-force view: `COUNT(*) OVER (... RANGE INTERVAL 10 MINUTE PRECEDING)` counts failures in a sliding window. Run `CALL generate_alerts();` and get 27 alerts: 19 on Kaggle rows, 8 on simulated rows.
5. **Results (1 min).** Run `SELECT * FROM v_security_report ORDER BY finding;` to show all five outputs on one screen. Then show query 1b in `queries.sql` (calendar hour vs rolling window) and `user_001`, the strongest simulated case.
6. **Testing (30 s).** Run `tests.sql` and get 32/32 PASS. Mention the decoy and the boundary tests (4 failures not flagged, 5 flagged).
7. **Limits (15 s).** These are rule-based examples on sample data, not proof of an attack.
