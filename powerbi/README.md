# Power BI dashboard

Status: the data is ready. The dashboard itself is **planned**: it has not been built or checked in Power BI yet.

`security_logins.csv` holds every login, with its alert beside it if it has one (view `v_powerbi`). It is one table, so no relationships or DAX are needed.

## Load the data

**Power BI Desktop (Windows only, no account needed).**
1. Install Power BI Desktop from the Microsoft Store. If it asks you to sign in, close that window.
2. Open a blank report, then **Home → Get data → Text/CSV**.
3. Pick `security_logins.csv`, check the preview and click **Load**.
4. Save as `Cybersecurity Dashboard.pbix`.

**In a browser (Mac or Windows).** This needs a work or college Microsoft account; Gmail is refused. At app.powerbi.com open **My workspace → New item → Semantic model → CSV → Upload file**, pick the file, then choose **Create a report**. ([Microsoft's steps](https://learn.microsoft.com/en-us/power-bi/connect-data/service-comma-separated-value-files))

## Build one page

One login triggered two rules, so it has two rows. Always count logins with **Count (distinct)** of `log_id`.

| Visual | Fields | Expected |
|---|---|---|
| Card: Logins | `log_id`, Count (distinct) | 1,047 |
| Card: Failed logins | same, visual filter `outcome` = failure | 235 |
| Card: Alerts | `alert_id`, Count | 27 |
| Card: Incidents | `incident_id`, Count | 11 |
| Bar chart: Alerts by finding | Y `finding`, X count of `alert_id`, legend `source`, filter `finding` is not blank | 6, 1, 10, 7, 3 |
| Line chart: Logins per day | X `login_date`, Y distinct `log_id`, legend `outcome` | 3 to 19 Feb 2020 |
| Column chart: Logins by hour | X `login_hour`, Y distinct `log_id`, legend `outcome` | hours 0 to 23 |
| Bar chart: Failed logins by country | Y `country`, X distinct `log_id`, filter `outcome` = failure | NO 93, US 34, PL 30 |
| Table: Alert details | `finding`, `username`, `logged_at`, `ip_address`, `country`, `details`, `incident_status`, filter `finding` is not blank | 27 rows |
| Slicers | `source`, `severity` | |

If a card differs from the expected number, check the aggregation first. The `source` slicer separates Kaggle rows from simulated attacks.

How to add each visual in Power BI Desktop:

1. Click an empty part of the page, then click the visual's icon in **Visualizations**.
2. Drag the fields from **Data** into the visual's boxes.
3. To change how a number is calculated, click the arrow beside the field and pick **Count** or **Count (Distinct)**. A very large number means it is still on **Sum**.
4. To filter one visual, select it, drag the field into **Filters on this visual** and tick the values. For "is not blank", untick **(Blank)**.
5. For the line chart, click the arrow beside `login_date` and choose `login_date` instead of **Date Hierarchy**, so it shows single days.

To present, press **Ctrl+F1** to hide the ribbon, collapse the side panes, and click `simulated` in the `source` slicer to show every chart changing together.

## Refresh the file

```sh
mysql -u root -p cybersecurity_kaggle --batch -e "SELECT * FROM v_powerbi ORDER BY log_id, alert_id" \
  | python3 powerbi/export_csv.py > powerbi/security_logins.csv
```

Login data: Wiefling et al., CC BY 4.0. See the main README.
