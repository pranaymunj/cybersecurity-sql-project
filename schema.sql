-- Cybersecurity Login & Incident Analysis: schema (MySQL 8.0.16+ for CHECK constraints).
-- Re-runnable: drops ONLY this project's tables, then recreates them.
SET FOREIGN_KEY_CHECKS = 0;
DROP TABLE IF EXISTS incidents, security_alerts, login_logs, ip_addresses, devices, users;
SET FOREIGN_KEY_CHECKS = 1;

CREATE TABLE users (
  user_id     INT PRIMARY KEY,
  username    VARCHAR(50) NOT NULL UNIQUE,
  department  VARCHAR(50) NOT NULL,
  role        ENUM('employee', 'admin', 'analyst') NOT NULL DEFAULT 'employee',
  home_country CHAR(2) NOT NULL,
  is_active   BOOLEAN NOT NULL DEFAULT TRUE,
  -- 'c' = case-sensitive match; the default collation would otherwise accept 'Alice'.
  CONSTRAINT chk_username_format CHECK (REGEXP_LIKE(username, '^[a-z0-9_.]{3,50}$', 'c')),
  CONSTRAINT chk_home_country CHECK (REGEXP_LIKE(home_country, '^[A-Z]{2}$', 'c'))
);

CREATE TABLE devices (
  device_id   INT PRIMARY KEY,
  user_id     INT NULL,                       -- NULL = unknown / unmanaged device
  device_name VARCHAR(80) NOT NULL,
  device_type ENUM('laptop', 'desktop', 'mobile', 'unknown') NOT NULL,
  is_managed  BOOLEAN NOT NULL DEFAULT TRUE,
  FOREIGN KEY (user_id) REFERENCES users(user_id)
);

CREATE TABLE ip_addresses (
  ip_id       INT PRIMARY KEY,
  address     VARCHAR(45) NOT NULL UNIQUE,
  country     CHAR(2) NOT NULL,
  is_internal BOOLEAN NOT NULL,
  CONSTRAINT chk_country_code CHECK (REGEXP_LIKE(country, '^[A-Z]{2}$', 'c'))
);

CREATE TABLE login_logs (
  log_id      INT PRIMARY KEY,
  user_id     INT NOT NULL,
  device_id   INT NOT NULL,
  ip_id       INT NOT NULL,
  logged_at   DATETIME NOT NULL,
  outcome     ENUM('success', 'failure') NOT NULL,
  failure_reason ENUM('bad_password', 'locked', 'mfa_failed') NULL,
  FOREIGN KEY (user_id)   REFERENCES users(user_id),
  FOREIGN KEY (device_id) REFERENCES devices(device_id),
  FOREIGN KEY (ip_id)     REFERENCES ip_addresses(ip_id),
  -- A failure must have a reason; a success must not.
  CONSTRAINT chk_reason CHECK ((outcome = 'failure') = (failure_reason IS NOT NULL)),
  INDEX idx_user_time (user_id, logged_at),
  INDEX idx_ip_time (ip_id, logged_at),
  INDEX idx_outcome_time (outcome, logged_at)
);

CREATE TABLE security_alerts (
  alert_id    INT AUTO_INCREMENT PRIMARY KEY,
  log_id      INT NOT NULL,                   -- the event that completed the pattern
  rule_name   VARCHAR(50) NOT NULL,
  severity    ENUM('low', 'medium', 'high') NOT NULL,
  details     VARCHAR(255) NOT NULL,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (log_id) REFERENCES login_logs(log_id),
  -- Lets generate_alerts() run repeatedly without creating duplicates.
  UNIQUE KEY uq_rule_log (rule_name, log_id)
);

CREATE TABLE incidents (
  incident_id INT AUTO_INCREMENT PRIMARY KEY,
  alert_id    INT NOT NULL UNIQUE,            -- one incident per alert
  status      ENUM('open', 'investigating', 'closed') NOT NULL DEFAULT 'open',
  assigned_to INT NULL,
  opened_at   DATETIME NOT NULL,
  closed_at   DATETIME NULL,
  notes       VARCHAR(255),
  FOREIGN KEY (alert_id)    REFERENCES security_alerts(alert_id),
  FOREIGN KEY (assigned_to) REFERENCES users(user_id),
  CONSTRAINT chk_closed CHECK ((status = 'closed') = (closed_at IS NOT NULL)),
  CONSTRAINT chk_close_order CHECK (closed_at IS NULL OR closed_at >= opened_at)
);
