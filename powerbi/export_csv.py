"""Turn `mysql --batch` output (tab-separated) into CSV for Power BI.

mysql -u root -p cybersecurity_kaggle --batch -e "SELECT * FROM v_powerbi ORDER BY log_id, alert_id" \\
  | python3 powerbi/export_csv.py > powerbi/security_logins.csv
"""
import csv
import sys

writer = csv.writer(sys.stdout, lineterminator="\n")
for line in sys.stdin:
    writer.writerow("" if v == "NULL" else v for v in line.rstrip("\n").split("\t"))
