-- Analysis outputs required by the project brief.
-- Run after schema.sql, sample_data.sql, detections.sql, and CALL generate_alerts().

-- 0. Everything on one screen: one row per finding, then every alert.
SELECT * FROM v_security_report ORDER BY finding;

SELECT finding, username, logged_at, address, country, details, source, incident_status
FROM v_alert_details
ORDER BY finding, logged_at;

-- 0b. Dataset overview.
SELECT source, COUNT(*) AS events, SUM(outcome = 'failure') AS failures,
       COUNT(DISTINCT user_id) AS users, COUNT(DISTINCT ip_id) AS ips,
       MIN(logged_at) AS first_event, MAX(logged_at) AS last_event
FROM login_logs
GROUP BY source;

-- 1. Repeated failed logins (rolling 10-minute brute-force rule).
SELECT u.username, ip.address, ip.country, b.logged_at AS threshold_reached_at, b.failures_10m
FROM v_brute_force b
JOIN users u         ON u.user_id = b.user_id
JOIN ip_addresses ip ON ip.ip_id = b.ip_id
ORDER BY b.logged_at;

-- 1b. Why a rolling window: the simpler calendar-hour rule (3+ failures in one
-- clock hour) also flags slow, spread-out failures, such as the simulated
-- user_005 decoy (25 minutes apart). Compare the two rules:
WITH hour_rule AS (
  SELECT DISTINCT user_id FROM login_logs WHERE outcome = 'failure'
  GROUP BY user_id, DATE_FORMAT(logged_at, '%Y-%m-%d %H') HAVING COUNT(*) >= 3
), rolling_rule AS (SELECT DISTINCT user_id FROM v_brute_force)
SELECT u.username,
       h.user_id IS NOT NULL AS calendar_hour_rule,
       r.user_id IS NOT NULL AS rolling_rule
FROM users u
LEFT JOIN hour_rule h    ON h.user_id = u.user_id
LEFT JOIN rolling_rule r ON r.user_id = u.user_id
WHERE h.user_id IS NOT NULL OR r.user_id IS NOT NULL
ORDER BY u.user_id;

-- 2. IP-based patterns: activity per IP, ranked by failures.
SELECT ip.address, ip.country, ip.is_attack_ip,
       COUNT(*) AS attempts,
       COUNT(DISTINCT l.user_id) AS distinct_users,
       SUM(l.outcome = 'failure') AS failures,
       ROUND(100 * AVG(l.outcome = 'failure'), 1) AS failure_pct,
       RANK() OVER (ORDER BY SUM(l.outcome = 'failure') DESC) AS failure_rank
FROM login_logs l
JOIN ip_addresses ip ON ip.ip_id = l.ip_id
GROUP BY ip.ip_id, ip.address, ip.country, ip.is_attack_ip
HAVING failures > 0
ORDER BY failure_rank, ip.address
LIMIT 10;

-- 2b. Password spray (one IP, many users).
SELECT ip.address, ip.country, s.logged_at AS threshold_reached_at, s.users_30m
FROM v_password_spray s JOIN ip_addresses ip ON ip.ip_id = s.ip_id;

-- 3. Unusual login times: hour-of-day distribution, then flagged logins.
SELECT HOUR(logged_at) AS hour_of_day,
       SUM(outcome = 'success') AS successes,
       SUM(outcome = 'failure') AS failures
FROM login_logs
GROUP BY hour_of_day
ORDER BY hour_of_day;

SELECT u.username, t.logged_at, t.night_share
FROM v_unusual_time t JOIN users u ON u.user_id = t.user_id
ORDER BY t.logged_at;

-- 4. Successful logins after failures.
SELECT u.username, ip.address, ip.country, d.device_name, s.logged_at, s.failures_10m
FROM v_success_after_failures s
JOIN users u         ON u.user_id = s.user_id
JOIN ip_addresses ip ON ip.ip_id = s.ip_id
JOIN login_logs l    ON l.log_id = s.log_id
JOIN devices d       ON d.device_id = l.device_id
ORDER BY s.logged_at;

-- 4b. Impossible travel.
SELECT u.username, t.logged_at, t.prev_country, t.country, t.minutes_apart
FROM v_impossible_travel t JOIN users u ON u.user_id = t.user_id;

-- 5. Incident summaries.
SELECT a.rule_name, a.severity, COUNT(*) AS alerts, COUNT(i.incident_id) AS incidents
FROM security_alerts a
LEFT JOIN incidents i ON i.alert_id = a.alert_id
GROUP BY a.rule_name, a.severity
ORDER BY FIELD(a.severity, 'high', 'medium', 'low'), a.rule_name;

SELECT i.incident_id, i.status, a.rule_name, u.username, l.logged_at AS event_time, a.details
FROM incidents i
JOIN security_alerts a ON a.alert_id = i.alert_id
JOIN login_logs l      ON l.log_id = a.log_id
JOIN users u           ON u.user_id = l.user_id
ORDER BY l.logged_at;

-- 5b. Users with more than one alert type (correlated signals are stronger evidence).
SELECT u.username, COUNT(DISTINCT a.rule_name) AS rule_types,
       GROUP_CONCAT(DISTINCT a.rule_name ORDER BY a.rule_name) AS rules
FROM security_alerts a
JOIN login_logs l ON l.log_id = a.log_id
JOIN users u      ON u.user_id = l.user_id
GROUP BY u.user_id, u.username
HAVING rule_types > 1;
