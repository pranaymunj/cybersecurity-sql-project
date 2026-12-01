# Entity relationship diagram

```mermaid
erDiagram
    users ||--o{ login_logs : "logs in"
    users |o--o{ devices : owns
    devices ||--o{ login_logs : "used in"
    ip_addresses ||--o{ login_logs : "originates from"
    login_logs ||--o{ security_alerts : triggers
    security_alerts ||--o| incidents : "escalates to"
    users |o--o{ incidents : "assigned to"

    users {
        int user_id PK
        varchar username UK "lower-case, CHECK"
        varchar department
        enum role
        char home_country "CHECK A-Z"
        bool is_active
    }
    devices {
        int device_id PK
        int user_id FK "NULL = unknown device"
        varchar device_name
        enum device_type
        bool is_managed
    }
    ip_addresses {
        int ip_id PK
        varchar address UK
        char country "CHECK A-Z"
        bool is_internal
    }
    login_logs {
        int log_id PK
        int user_id FK
        int device_id FK
        int ip_id FK
        datetime logged_at "trigger: not in future"
        enum outcome
        enum failure_reason "CHECK: only for failures"
    }
    security_alerts {
        int alert_id PK
        int log_id FK
        varchar rule_name "UK with log_id"
        enum severity
        varchar details
        datetime created_at
    }
    incidents {
        int incident_id PK
        int alert_id FK, UK
        enum status
        int assigned_to FK
        datetime opened_at
        datetime closed_at "CHECK + trigger"
        varchar notes
    }
```

Normalization: every table is in 3NF. Each non-key column depends only on its table's key. Country and internal/external status belong to the IP address, not repeated on each login. A username is stored once in `users`, and logins refer to it by `user_id`.

Indexes: `login_logs(user_id, logged_at)`, `(ip_id, logged_at)` and `(outcome, logged_at)` match the detection rules, which partition by user or IP and order by time.
