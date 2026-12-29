# Manual database checks

`tests.sql` runs all of these automatically. Run them by hand in MySQL Workbench when you want to *show* an error live during a demo. Run each statement on its own. The first six should fail and change nothing.

```sql
-- Duplicate username: error 1062 (unique key).
INSERT INTO users (user_id, username, home_country) VALUES (999, 'user_001', 'NO');

-- Upper-case username: error 3819 (CHECK, case-sensitive).
INSERT INTO users (user_id, username, home_country) VALUES (999, 'Alice', 'NO');

-- Unknown user: error 1452 (foreign key).
INSERT INTO login_logs VALUES (999999, 9999, 1001, 1001, '2026-11-28 10:00:00', 'success', NULL, 'simulated');

-- Failure with no reason: error 3819 (CHECK).
INSERT INTO login_logs VALUES (999999, 1, 1001, 1001, '2026-11-28 10:00:00', 'failure', NULL, 'simulated');

-- Future timestamp: error 1644 from trigger trg_login_no_future.
INSERT INTO login_logs VALUES (999999, 1, 1001, 1001, NOW() + INTERVAL 1 DAY, 'success', NULL, 'simulated');

-- Unknown user in procedure: error 1644 'Unknown username'.
CALL user_timeline('nobody');

-- Trigger sets closed_at when an incident is closed.
UPDATE incidents SET status = 'closed' WHERE incident_id = 1;
SELECT incident_id, status, closed_at FROM incidents WHERE incident_id = 1;
UPDATE incidents SET status = 'open' WHERE incident_id = 1;   -- clears closed_at again

-- Rollback: expect 0.
START TRANSACTION;
INSERT INTO users (user_id, username, home_country) VALUES (999, 'temp_user', 'NO');
ROLLBACK;
SELECT COUNT(*) AS expected_zero FROM users WHERE user_id = 999;
```

Verified on MySQL 8.4.13: every invalid statement was rejected with the error shown.
