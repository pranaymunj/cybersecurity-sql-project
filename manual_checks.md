# Manual database checks

`tests.sql` runs all of these automatically. Run them by hand in MySQL Workbench when you want to *show* an error live during a demo. Run each statement on its own. The first six should fail and change nothing.

```sql
-- Duplicate username: error 1062 (unique key).
INSERT INTO users (user_id, username, department, home_country) VALUES (999, 'sara07', 'HR', 'IN');

-- Upper-case username: error 3819 (CHECK, case-sensitive).
INSERT INTO users (user_id, username, department, home_country) VALUES (999, 'Alice', 'HR', 'IN');

-- Unknown user: error 1452 (foreign key).
INSERT INTO login_logs VALUES (999999, 9999, 1, 1, '2026-11-28 10:00:00', 'success', NULL);

-- Failure with no reason: error 3819 (CHECK).
INSERT INTO login_logs VALUES (999999, 1, 1, 1, '2026-11-28 10:00:00', 'failure', NULL);

-- Future timestamp: error 1644 from trigger trg_login_no_future.
INSERT INTO login_logs VALUES (999999, 1, 1, 1, NOW() + INTERVAL 1 DAY, 'success', NULL);

-- Unknown user in procedure: error 1644 'Unknown username'.
CALL user_timeline('nobody');

-- Trigger sets closed_at when an incident is closed.
UPDATE incidents SET status = 'closed' WHERE incident_id = 1;
SELECT incident_id, status, closed_at FROM incidents WHERE incident_id = 1;
UPDATE incidents SET status = 'open' WHERE incident_id = 1;   -- clears closed_at again

-- Rollback: expect 0.
START TRANSACTION;
INSERT INTO users (user_id, username, department, home_country) VALUES (999, 'temp_user', 'HR', 'IN');
ROLLBACK;
SELECT COUNT(*) AS expected_zero FROM users WHERE user_id = 999;
```

Verified on MySQL 8.4.13: every invalid statement was rejected with the error shown.
