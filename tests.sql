-- Automated tests. Every row should say PASS.
-- Run after schema.sql, sample_data.sql, detections.sql and CALL generate_alerts().
-- Tests that change data run inside a transaction that is rolled back at the end,
-- so the database is left exactly as it was.

DROP PROCEDURE IF EXISTS t_expect_error;
DELIMITER //
-- Runs p_sql and records PASS only if it fails with the expected MySQL error number
-- (so a typo in the test SQL itself cannot pass by accident).
CREATE PROCEDURE t_expect_error(IN p_name VARCHAR(100), IN p_errno INT, IN p_sql TEXT)
BEGIN
  DECLARE v_errno INT DEFAULT 0;
  DECLARE v_e INT;
  -- SQLWARNING too: in strict mode a bad ENUM value is error 1265 but with SQLSTATE 01000.
  DECLARE CONTINUE HANDLER FOR SQLEXCEPTION, SQLWARNING
  BEGIN
    GET DIAGNOSTICS CONDITION 1 v_e = MYSQL_ERRNO;
    IF v_errno = 0 THEN SET v_errno = v_e; END IF;
  END;
  SET @t_sql = p_sql;
  PREPARE t_stmt FROM @t_sql;
  EXECUTE t_stmt;
  DEALLOCATE PREPARE t_stmt;
  INSERT INTO test_results (test, result, detail)
  VALUES (p_name, IF(v_errno = p_errno, 'PASS', 'FAIL'), CONCAT('expected ', p_errno, ', got ', v_errno));
END //
DELIMITER ;

DROP TEMPORARY TABLE IF EXISTS test_results;
-- MEMORY engine is not transactional, so results survive the final ROLLBACK.
CREATE TEMPORARY TABLE test_results (
  n INT AUTO_INCREMENT PRIMARY KEY,
  test VARCHAR(100) NOT NULL,
  result CHAR(4) NOT NULL,
  detail VARCHAR(200)
) ENGINE = MEMORY;

-- ---------------------------------------------------------------- detections
-- The simulated attacks are known in advance, so the rules must find exactly these.
INSERT INTO test_results (test, result, detail)
SELECT 'brute force finds both simulated attacks (users 1, 2)', IF(v = '1,2', 'PASS', 'FAIL'), v
FROM (SELECT GROUP_CONCAT(b.user_id ORDER BY b.user_id) AS v
      FROM v_brute_force b JOIN login_logs l ON l.log_id = b.log_id WHERE l.source = 'simulated') x;

INSERT INTO test_results (test, result, detail)
SELECT 'success after failures finds user 1 (12 failures)', IF(v = '1:12', 'PASS', 'FAIL'), v
FROM (SELECT GROUP_CONCAT(s.user_id, ':', s.failures_10m) AS v
      FROM v_success_after_failures s JOIN login_logs l ON l.log_id = s.log_id WHERE l.source = 'simulated') x;

INSERT INTO test_results (test, result, detail)
SELECT 'password spray flags only 203.0.113.60', IF(v = '203.0.113.60', 'PASS', 'FAIL'), v
FROM (SELECT GROUP_CONCAT(ip.address) AS v FROM v_password_spray s JOIN ip_addresses ip ON ip.ip_id = s.ip_id) x;

INSERT INTO test_results (test, result, detail)
SELECT 'impossible travel finds user 3 (NO->US)', IF(v = '3:NO->US', 'PASS', 'FAIL'), v
FROM (SELECT GROUP_CONCAT(t.user_id, ':', t.prev_country, '->', t.country) AS v
      FROM v_impossible_travel t JOIN login_logs l ON l.log_id = t.log_id WHERE l.source = 'simulated') x;

INSERT INTO test_results (test, result, detail)
SELECT 'unusual time finds users 4, 1, 4 in order', IF(v = '4,1,4', 'PASS', 'FAIL'), v
FROM (SELECT GROUP_CONCAT(t.user_id ORDER BY t.logged_at) AS v
      FROM v_unusual_time t JOIN login_logs l ON l.log_id = t.log_id WHERE l.source = 'simulated') x;

INSERT INTO test_results (test, result, detail)
SELECT 'decoy: slow failures (user 5) raise no alert', IF(c = 0, 'PASS', 'FAIL'), CONCAT(c, ' alerts')
FROM (SELECT COUNT(*) AS c FROM security_alerts a JOIN login_logs l ON l.log_id = a.log_id
      WHERE l.user_id = 5 AND l.source = 'simulated') x;

-- Kaggle rows have no expected answer; this only pins the result so a rule change is noticed.
INSERT INTO test_results (test, result, detail)
SELECT 'alert counts unchanged (19 Kaggle, 8 simulated)', IF(v = '19/8', 'PASS', 'FAIL'), v
FROM (SELECT CONCAT(SUM(source = 'kaggle'), '/', SUM(source = 'simulated')) AS v FROM v_alert_details) x;

INSERT INTO test_results (test, result, detail)
SELECT 'one-screen report totals match the alerts table', IF(r = t AND t > 0, 'PASS', 'FAIL'), CONCAT(r, ' vs ', t)
FROM (SELECT (SELECT SUM(alerts) FROM v_security_report) AS r, (SELECT COUNT(*) FROM security_alerts) AS t) x;

INSERT INTO test_results (test, result, detail)
SELECT 'Power BI table keeps every login and alert', IF(v = '1047/27', 'PASS', 'FAIL'), v
FROM (SELECT CONCAT(COUNT(DISTINCT log_id), '/', COUNT(alert_id)) AS v FROM v_powerbi) x;

INSERT INTO test_results (test, result, detail)
SELECT 'incidents opened for high-severity alerts only', IF(bad = 0 AND inc = 11, 'PASS', 'FAIL'),
       CONCAT(inc, ' incidents, ', bad, ' mismatches')
FROM (SELECT SUM((a.severity = 'high') <> (i.incident_id IS NOT NULL)) AS bad, COUNT(i.incident_id) AS inc
      FROM security_alerts a LEFT JOIN incidents i ON i.alert_id = a.alert_id) x;

-- generate_alerts() commits its own transaction, so this runs before ours.
SELECT COUNT(*) INTO @alerts_before FROM security_alerts;
CALL generate_alerts();
INSERT INTO test_results (test, result, detail)
SELECT 'generate_alerts() is idempotent', IF(COUNT(*) = @alerts_before AND (SELECT COUNT(*) FROM incidents) = 11, 'PASS', 'FAIL'),
       CONCAT(@alerts_before, ' -> ', COUNT(*))
FROM security_alerts;

-- ----------------------------------------------------------------- rollback
START TRANSACTION;
INSERT INTO users (user_id, username, home_country) VALUES (999, 'temp_user', 'NO');
ROLLBACK;
INSERT INTO test_results (test, result, detail)
SELECT 'rollback removes uncommitted insert', IF(COUNT(*) = 0, 'PASS', 'FAIL'), CONCAT(COUNT(*), ' rows')
FROM users WHERE user_id = 999;

-- ---------------------------------------- constraints, triggers, edge cases
START TRANSACTION;

CALL t_expect_error('duplicate username rejected', 1062,
  "INSERT INTO users (user_id, username, home_country) VALUES (999, 'user_001', 'NO')");
CALL t_expect_error('NULL username rejected', 1048,
  "INSERT INTO users (user_id, username, home_country) VALUES (999, NULL, 'NO')");
CALL t_expect_error('invalid username format rejected (CHECK)', 3819,
  "INSERT INTO users (user_id, username, home_country) VALUES (999, 'Bad Name!', 'NO')");
CALL t_expect_error('upper-case username rejected (case-sensitive CHECK)', 3819,
  "INSERT INTO users (user_id, username, home_country) VALUES (999, 'Alice', 'NO')");
CALL t_expect_error('lower-case country code rejected (CHECK)', 3819,
  "INSERT INTO ip_addresses VALUES (999, '192.0.2.250', 'no', 0)");
CALL t_expect_error('login for unknown user rejected (FK)', 1452,
  "INSERT INTO login_logs VALUES (999999, 9999, 1001, 1001, '2026-11-28 10:00:00', 'success', NULL, 'simulated')");
CALL t_expect_error('NULL timestamp rejected', 1048,
  "INSERT INTO login_logs VALUES (999999, 1, 1001, 1001, NULL, 'success', NULL, 'simulated')");
CALL t_expect_error('invalid outcome value rejected (ENUM)', 1265,
  "INSERT INTO login_logs VALUES (999999, 1, 1001, 1001, '2026-11-28 10:00:00', 'maybe', NULL, 'simulated')");
CALL t_expect_error('failure without a reason rejected (CHECK)', 3819,
  "INSERT INTO login_logs VALUES (999999, 1, 1001, 1001, '2026-11-28 10:00:00', 'failure', NULL, 'simulated')");
CALL t_expect_error('success with a failure reason rejected (CHECK)', 3819,
  "INSERT INTO login_logs VALUES (999999, 1, 1001, 1001, '2026-11-28 10:00:00', 'success', 'locked', 'simulated')");
CALL t_expect_error('future timestamp rejected (trigger)', 1644,
  "INSERT INTO login_logs VALUES (999999, 1, 1001, 1001, NOW() + INTERVAL 1 DAY, 'success', NULL, 'simulated')");
CALL t_expect_error('duplicate alert for same rule and event rejected', 1062,
  "INSERT INTO security_alerts (log_id, rule_name, severity, details) SELECT log_id, rule_name, severity, 'dup' FROM security_alerts LIMIT 1");
CALL t_expect_error('closed incident without closed_at rejected (CHECK)', 3819,
  "INSERT INTO incidents (alert_id, status, opened_at) SELECT alert_id, 'closed', NOW() FROM security_alerts WHERE severity = 'low' LIMIT 1");
CALL t_expect_error('closed_at before opened_at rejected (CHECK)', 3819,
  "INSERT INTO incidents (alert_id, status, opened_at, closed_at) SELECT alert_id, 'closed', NOW(), NOW() - INTERVAL 1 DAY FROM security_alerts WHERE severity = 'low' LIMIT 1");
CALL t_expect_error('user_timeline rejects unknown username', 1644,
  "CALL user_timeline('nobody')");

-- Trigger keeps closed_at in step with status.
UPDATE incidents SET status = 'closed' WHERE incident_id = (SELECT MIN(incident_id) FROM (SELECT incident_id FROM incidents) t);
INSERT INTO test_results (test, result, detail)
SELECT 'closing an incident sets closed_at (trigger)', IF(closed_at IS NOT NULL, 'PASS', 'FAIL'), CAST(closed_at AS CHAR)
FROM incidents ORDER BY incident_id LIMIT 1;
UPDATE incidents SET status = 'investigating' WHERE incident_id = (SELECT MIN(incident_id) FROM (SELECT incident_id FROM incidents) t);
INSERT INTO test_results (test, result, detail)
SELECT 'reopening an incident clears closed_at (trigger)', IF(closed_at IS NULL, 'PASS', 'FAIL'), CAST(closed_at AS CHAR)
FROM incidents ORDER BY incident_id LIMIT 1;

-- Boundary: 4 failures in 10 minutes must not trigger brute force; the 5th must.
INSERT INTO login_logs VALUES
  (900001, 40, 1001, 1001, '2026-11-28 10:00:00', 'failure', 'bad_password', 'simulated'),
  (900002, 40, 1001, 1001, '2026-11-28 10:02:00', 'failure', 'bad_password', 'simulated'),
  (900003, 40, 1001, 1001, '2026-11-28 10:04:00', 'failure', 'bad_password', 'simulated'),
  (900004, 40, 1001, 1001, '2026-11-28 10:06:00', 'failure', 'bad_password', 'simulated');
INSERT INTO test_results (test, result, detail)
SELECT 'boundary: 4 failures in 10 min not flagged', IF(COUNT(*) = 0, 'PASS', 'FAIL'), CONCAT(COUNT(*), ' rows')
FROM v_brute_force WHERE user_id = 40;
INSERT INTO login_logs VALUES (900005, 40, 1001, 1001, '2026-11-28 10:08:00', 'failure', 'bad_password', 'simulated');
INSERT INTO test_results (test, result, detail)
SELECT 'boundary: 5th failure in 10 min flagged', IF(COUNT(*) = 1, 'PASS', 'FAIL'), CONCAT(COUNT(*), ' rows')
FROM v_brute_force WHERE user_id = 40;
-- Same 5 failures spread over 12 minutes (outside the window) must not be flagged.
UPDATE login_logs SET logged_at = '2026-11-28 10:12:00' WHERE log_id = 900005;
INSERT INTO test_results (test, result, detail)
SELECT 'boundary: failures spread past 10 min not flagged', IF(COUNT(*) = 0, 'PASS', 'FAIL'), CONCAT(COUNT(*), ' rows')
FROM v_brute_force WHERE user_id = 40;

ROLLBACK;

-- ------------------------------------------------------------------ results
SELECT n, test, result, detail FROM test_results ORDER BY n;
SELECT SUM(result = 'PASS') AS passed, SUM(result = 'FAIL') AS failed, COUNT(*) AS total FROM test_results;

DROP PROCEDURE t_expect_error;
DROP TEMPORARY TABLE test_results;
