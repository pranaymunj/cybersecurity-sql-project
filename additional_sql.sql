-- Extra SQL concepts from the brief: ALTER, UPDATE with JOIN, views, subqueries,
-- window functions, EXPLAIN and transactional CRUD.
-- Run once after schema.sql and sample_data.sql (re-run schema.sql to reset).

-- ALTER + UPDATE ... JOIN: store each user's last successful login.
ALTER TABLE users ADD COLUMN last_success_at DATETIME NULL;

UPDATE users u
JOIN (SELECT user_id, MAX(logged_at) AS last_ok
      FROM login_logs WHERE outcome = 'success' GROUP BY user_id) s
  ON s.user_id = u.user_id
SET u.last_success_at = s.last_ok;

-- View: per-user login summary.
CREATE OR REPLACE VIEW login_summary AS
SELECT u.user_id, u.username, u.home_country,
       COUNT(*) AS login_count,
       SUM(l.outcome = 'failure') AS failure_count
FROM users u
JOIN login_logs l ON l.user_id = u.user_id
GROUP BY u.user_id, u.username, u.home_country;

-- Subquery: users whose failures exceed the average per-user failure count.
SELECT username, home_country, failure_count
FROM login_summary
WHERE failure_count > (SELECT AVG(failure_count) FROM login_summary)
ORDER BY failure_count DESC;

-- Correlated subquery: users never seen on a known attacker IP.
SELECT u.username
FROM users u
WHERE NOT EXISTS (SELECT 1 FROM login_logs l JOIN ip_addresses ip ON ip.ip_id = l.ip_id
                  WHERE l.user_id = u.user_id AND ip.is_attack_ip = 1);

-- Window functions: failure rank within each country (DENSE_RANK) and
-- gap since the user's previous event (LAG).
SELECT home_country, username, failure_count,
       DENSE_RANK() OVER (PARTITION BY home_country ORDER BY failure_count DESC) AS country_rank
FROM login_summary
ORDER BY home_country, country_rank
LIMIT 15;

SELECT l.log_id, l.logged_at, l.outcome,
       TIMESTAMPDIFF(SECOND, LAG(l.logged_at) OVER (ORDER BY l.logged_at, l.log_id), l.logged_at) AS seconds_since_prev
FROM login_logs l
WHERE l.user_id = 1 AND DATE(l.logged_at) = '2020-02-12'
ORDER BY l.logged_at;

-- EXPLAIN: shows MySQL choosing idx_user_time for a user/time-range lookup.
-- (Shows the plan only; no performance improvement was measured.)
EXPLAIN SELECT * FROM login_logs
WHERE user_id = 1 AND logged_at BETWEEN '2020-02-12' AND '2020-02-13';

-- Stored procedure with a parameter (defined in detections.sql).
CALL user_timeline('user_001');

-- Transactional CRUD without keeping demonstration data.
START TRANSACTION;
INSERT INTO devices (device_id, user_id, device_name, device_type)
VALUES (999, 1, 'Temporary device', 'desktop');
UPDATE devices SET device_name = 'Temporary device (renamed)' WHERE device_id = 999;
SELECT * FROM devices WHERE device_id = 999;
DELETE FROM devices WHERE device_id = 999;
ROLLBACK;
