-- Detection rules (views), alert generation (stored procedures) and triggers.
-- Run after schema.sql and sample_data.sql. Re-runnable.
-- All rules are illustrative and rule-based: they can miss attacks and flag harmless activity.

-- ---------------------------------------------------------------------------
-- Rule 1: brute force. 5+ failures for one user within a rolling 10 minutes
-- (any IP). One row per burst: the failure that first reaches the threshold.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE VIEW v_brute_force AS
WITH f AS (
  SELECT log_id, user_id, ip_id, logged_at,
         COUNT(*) OVER (PARTITION BY user_id ORDER BY logged_at
                        RANGE BETWEEN INTERVAL 10 MINUTE PRECEDING AND CURRENT ROW) AS failures_10m
  FROM login_logs
  WHERE outcome = 'failure'
), g AS (
  SELECT f.*, LAG(failures_10m) OVER (PARTITION BY user_id ORDER BY logged_at, log_id) AS prev_failures
  FROM f
)
SELECT log_id, user_id, ip_id, logged_at, failures_10m
FROM g
WHERE failures_10m >= 5 AND (prev_failures IS NULL OR prev_failures < 5);

-- ---------------------------------------------------------------------------
-- Rule 2: success after failures. A successful login preceded by 3+ failures
-- for the same user in the previous 10 minutes (possible guessed password).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE VIEW v_success_after_failures AS
WITH x AS (
  SELECT log_id, user_id, ip_id, logged_at, outcome,
         SUM(outcome = 'failure') OVER (PARTITION BY user_id ORDER BY logged_at
                                        RANGE BETWEEN INTERVAL 10 MINUTE PRECEDING AND CURRENT ROW) AS failures_10m
  FROM login_logs
)
SELECT log_id, user_id, ip_id, logged_at, failures_10m
FROM x
WHERE outcome = 'success' AND failures_10m >= 3;

-- ---------------------------------------------------------------------------
-- Rule 3: password spray. One IP fails against 10+ distinct users within
-- 30 minutes. COUNT(DISTINCT) is not allowed as a window function in MySQL,
-- so a self-join counts users; LAG keeps one row per burst.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE VIEW v_password_spray AS
WITH s AS (
  SELECT f.log_id, f.ip_id, f.logged_at, COUNT(DISTINCT p.user_id) AS users_30m
  FROM login_logs f
  JOIN login_logs p
    ON p.ip_id = f.ip_id AND p.outcome = 'failure'
   AND p.logged_at BETWEEN f.logged_at - INTERVAL 30 MINUTE AND f.logged_at
  WHERE f.outcome = 'failure'
  GROUP BY f.log_id, f.ip_id, f.logged_at
), g AS (
  SELECT s.*, LAG(users_30m) OVER (PARTITION BY ip_id ORDER BY logged_at, log_id) AS prev_users
  FROM s
)
SELECT log_id, ip_id, logged_at, users_30m
FROM g
WHERE users_30m >= 10 AND (prev_users IS NULL OR prev_users < 10);

-- ---------------------------------------------------------------------------
-- Rule 4: impossible travel. Two consecutive successful logins by one user
-- from different countries less than 2 hours apart.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE VIEW v_impossible_travel AS
WITH s AS (
  SELECT l.log_id, l.user_id, l.logged_at, ip.country,
         LAG(ip.country)   OVER w AS prev_country,
         LAG(l.logged_at) OVER w AS prev_logged_at
  FROM login_logs l
  JOIN ip_addresses ip ON ip.ip_id = l.ip_id
  WHERE l.outcome = 'success'
  WINDOW w AS (PARTITION BY l.user_id ORDER BY l.logged_at, l.log_id)
)
SELECT log_id, user_id, logged_at, prev_country, country,
       TIMESTAMPDIFF(MINUTE, prev_logged_at, logged_at) AS minutes_apart
FROM s
WHERE country <> prev_country AND TIMESTAMPDIFF(MINUTE, prev_logged_at, logged_at) < 120;

-- ---------------------------------------------------------------------------
-- Rule 5: unusual login time. A success between 00:00 and 05:59 for a user
-- whose night-time logins are under 20% of their successes (a per-user
-- baseline, so habitual night workers are not flagged). Assumes one time zone.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE VIEW v_unusual_time AS
WITH baseline AS (
  SELECT user_id, AVG(HOUR(logged_at) < 6) AS night_share
  FROM login_logs
  WHERE outcome = 'success'
  GROUP BY user_id
)
SELECT l.log_id, l.user_id, l.logged_at, ROUND(b.night_share, 3) AS night_share
FROM login_logs l
JOIN baseline b ON b.user_id = l.user_id
WHERE l.outcome = 'success' AND HOUR(l.logged_at) < 6 AND b.night_share < 0.2;

-- ---------------------------------------------------------------------------
-- Reports. v_alert_details: every alert in one table. v_security_report: all
-- outputs on one screen, one row per rule. Both are empty until
-- generate_alerts() has run.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE VIEW v_alert_details AS
SELECT CASE a.rule_name
         WHEN 'brute_force'            THEN '1. Repeated failed logins'
         WHEN 'password_spray'         THEN '2. One IP, many users'
         WHEN 'unusual_time'           THEN '3. Unusual login time'
         WHEN 'success_after_failures' THEN '4. Success after failures'
         WHEN 'impossible_travel'      THEN '5. Impossible travel'
       END AS finding,
       a.alert_id, a.rule_name, a.severity, u.username, l.logged_at,
       ip.address, ip.country, a.details, l.source,
       i.incident_id, i.status AS incident_status
FROM security_alerts a
JOIN login_logs l    ON l.log_id = a.log_id
JOIN users u         ON u.user_id = l.user_id
JOIN ip_addresses ip ON ip.ip_id = l.ip_id
LEFT JOIN incidents i ON i.alert_id = a.alert_id;

CREATE OR REPLACE VIEW v_security_report AS
SELECT finding, severity,
       COUNT(*) AS alerts,
       SUM(source = 'kaggle') AS in_kaggle_data,
       SUM(source = 'simulated') AS simulated,
       COUNT(incident_id) AS incidents,
       GROUP_CONCAT(DISTINCT IF(rule_name = 'password_spray', address, username)
                    ORDER BY username SEPARATOR ', ') AS who
FROM v_alert_details
GROUP BY finding, severity;

-- One flat table for Power BI: every login, plus its alert if it has one. A login
-- that triggered two rules appears twice, so count logins with distinct log_id.
CREATE OR REPLACE VIEW v_powerbi AS
SELECT l.log_id, l.logged_at, DATE(l.logged_at) AS login_date, HOUR(l.logged_at) AS login_hour,
       u.username, ip.address AS ip_address, ip.country, d.device_type,
       l.outcome, l.source,
       a.alert_id, a.finding, a.severity, a.details, a.incident_id, a.incident_status
FROM login_logs l
JOIN users u         ON u.user_id = l.user_id
JOIN ip_addresses ip ON ip.ip_id = l.ip_id
JOIN devices d       ON d.device_id = l.device_id
LEFT JOIN (SELECT sa.log_id, v.* FROM v_alert_details v
           JOIN security_alerts sa ON sa.alert_id = v.alert_id) a ON a.log_id = l.log_id;

-- ---------------------------------------------------------------------------
-- Stored procedures and triggers
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS generate_alerts;
DROP PROCEDURE IF EXISTS user_timeline;
DROP TRIGGER IF EXISTS trg_login_no_future;
DROP TRIGGER IF EXISTS trg_incident_close;

DELIMITER //

-- Turns every rule hit into an alert and opens an incident for each high-
-- severity alert. Idempotent: the (rule_name, log_id) unique key and the
-- LEFT JOIN mean running it twice adds nothing. All-or-nothing transaction.
CREATE PROCEDURE generate_alerts()
BEGIN
  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;

  START TRANSACTION;

  INSERT INTO security_alerts (log_id, rule_name, severity, details)
  SELECT log_id, 'brute_force', 'medium', CONCAT(failures_10m, ' failures in 10 minutes')
  FROM v_brute_force
  ON DUPLICATE KEY UPDATE alert_id = alert_id;

  INSERT INTO security_alerts (log_id, rule_name, severity, details)
  SELECT log_id, 'success_after_failures', 'high', CONCAT('Success after ', failures_10m, ' failures in 10 minutes')
  FROM v_success_after_failures
  ON DUPLICATE KEY UPDATE alert_id = alert_id;

  INSERT INTO security_alerts (log_id, rule_name, severity, details)
  SELECT log_id, 'password_spray', 'high', CONCAT('Failures against ', users_30m, ' users in 30 minutes')
  FROM v_password_spray
  ON DUPLICATE KEY UPDATE alert_id = alert_id;

  INSERT INTO security_alerts (log_id, rule_name, severity, details)
  SELECT log_id, 'impossible_travel', 'high',
         CONCAT(prev_country, ' -> ', country, ' in ', minutes_apart, ' minutes')
  FROM v_impossible_travel
  ON DUPLICATE KEY UPDATE alert_id = alert_id;

  INSERT INTO security_alerts (log_id, rule_name, severity, details)
  SELECT log_id, 'unusual_time', 'low', CONCAT('Night login; user night share ', night_share)
  FROM v_unusual_time
  ON DUPLICATE KEY UPDATE alert_id = alert_id;

  INSERT INTO incidents (alert_id, status, opened_at, notes)
  SELECT a.alert_id, 'open', NOW(), CONCAT('Auto-opened from ', a.rule_name)
  FROM security_alerts a
  LEFT JOIN incidents i ON i.alert_id = a.alert_id
  WHERE a.severity = 'high' AND i.alert_id IS NULL;

  COMMIT;

  SELECT rule_name, severity, COUNT(*) AS alerts
  FROM security_alerts GROUP BY rule_name, severity ORDER BY rule_name;
END //

-- Chronological activity for one user, with a running failure count.
CREATE PROCEDURE user_timeline(IN p_username VARCHAR(50))
BEGIN
  IF NOT EXISTS (SELECT 1 FROM users WHERE username = p_username) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Unknown username';
  END IF;

  SELECT l.log_id, l.logged_at, l.outcome, l.failure_reason, ip.address, ip.country, d.device_name,
         SUM(l.outcome = 'failure') OVER (ORDER BY l.logged_at, l.log_id) AS running_failures
  FROM login_logs l
  JOIN users u        ON u.user_id = l.user_id
  JOIN ip_addresses ip ON ip.ip_id = l.ip_id
  JOIN devices d      ON d.device_id = l.device_id
  WHERE u.username = p_username
  ORDER BY l.logged_at, l.log_id;
END //

-- Rejects log events stamped in the future (a common sign of clock or import errors).
-- A CHECK constraint cannot do this because CHECK may not call NOW().
CREATE TRIGGER trg_login_no_future
BEFORE INSERT ON login_logs
FOR EACH ROW
BEGIN
  IF NEW.logged_at > NOW() + INTERVAL 5 MINUTE THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'logged_at cannot be in the future';
  END IF;
END //

-- Keeps closed_at consistent with status, so analysts only change the status.
CREATE TRIGGER trg_incident_close
BEFORE UPDATE ON incidents
FOR EACH ROW
BEGIN
  IF NEW.status = 'closed' AND OLD.status <> 'closed' THEN
    SET NEW.closed_at = COALESCE(NEW.closed_at, NOW());
  ELSEIF NEW.status <> 'closed' THEN
    SET NEW.closed_at = NULL;
  END IF;
END //

DELIMITER ;
