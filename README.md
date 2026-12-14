# SentinelLite

**SOC Log Analyzer & Threat Detection Dashboard**

SentinelLite is a Python-based project for parsing Linux SSH authentication logs, identifying suspicious authentication patterns with configurable rule-based checks, viewing findings in a Streamlit dashboard, and exporting analysis reports.

> **Project scope:** SentinelLite is a learning and portfolio project. Its alerts are heuristic indicators that require analyst review; they are not proof of compromise and do not replace an endpoint detection or SIEM platform.

## Features

- **Linux authentication log parsing** — extracts timestamps, hostnames, process information, event types, usernames, and source IP addresses from supported SSH authentication messages.
- **Rule-based SSH detections** — flags repeated failed logins, successful logins following repeated failures, and invalid-username activity.
- **Interactive dashboard** — displays event totals, authentication analytics, source IP activity, security alerts, and event records.
- **Filtering** — filter alert views by severity and authentication events by event type and source IP.
- **SQLite persistence** — stores scan history, parsed events, and alerts in a local SQLite database.
- **CSV exports** — download authentication events and security alerts.
- **HTML incident report** — generate a formatted report containing the event summary, findings, evidence, and analyst notice. The HTML report can be printed or saved as PDF from a browser.
- **Automated tests** — tests are provided for threat detection, database persistence, and report generation.

## Detection rules

The current detection engine uses these default rules:

| Rule | Current condition | Severity |
|---|---|---|
| Possible SSH brute-force activity | At least 5 failed SSH logins from one source IP within a 10-minute window | High |
| Successful login after repeated failures | A successful login follows at least 3 failed logins from the same source IP within the 10-minute window | High |
| Invalid username activity | One or more invalid-username events are observed from a source IP | Medium |

The thresholds are configurable through the `detect_threats()` function. These rules are intentionally simple for demonstration and should be tuned and validated before use in any operational environment. In particular, a shared source IP, NAT, automation, or legitimate user error can produce false positives.

## Project structure

```text
SentinelLite/
├── analyzer/
│   ├── __init__.py
│   ├── parser.py
│   ├── detector.py
│   ├── database.py
│   └── reporter.py
├── data/
│   └── sample_auth.log
├── tests/
│   ├── test_detector.py
│   ├── test_database.py
│   └── test_reporter.py
├── reports/
├── app.py
├── main.py
├── requirements.txt
├── .gitignore
└── README.md
```

The SQLite database (`sentinellite.db`) is created locally when the application runs and should not be committed to the repository.

## Requirements

- Python 3
- `pip`
- Windows, Linux, or macOS

The project uses Python's built-in `sqlite3`, `re`, `ipaddress`, and other standard-library modules. Third-party application dependencies are listed in `requirements.txt`.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/<your-github-username>/SentinelLite.git
cd SentinelLite
```

Replace `<your-github-username>` with your GitHub username.

### 2. Create and activate a virtual environment

**Windows PowerShell:**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Run SentinelLite

### Launch the dashboard

```bash
python -m streamlit run app.py
```

Streamlit prints a local URL in the terminal (usually `http://localhost:8501`). The dashboard uses `data/sample_auth.log` by default. You can also upload a `.log` or `.txt` authentication log through the sidebar.

### Run the command-line analyzer

From the project root:

```bash
python main.py data/sample_auth.log --year 2026
```

The `--year` argument supplies the year for syslog timestamps that do not include one. Use the year appropriate to the log being analyzed.

## Run tests

Run the test suite from the project root:

```bash
python -m unittest discover -s tests -v
```

The repository includes tests for the detection engine, SQLite persistence, and HTML report generation. The output from your local test run is the authoritative test result for your current checkout.

## Sample data and safe testing

`data/sample_auth.log` contains synthetic SSH authentication events for testing. The addresses `203.0.113.10` and `198.51.100.25` are documentation/example IP addresses; they are not intended to identify real hosts.

Only analyze logs that you own or are authorized to handle. Authentication logs may contain usernames, IP addresses, hostnames, and other sensitive operational details. Review and sanitize real logs before sharing them or committing them to a public repository.

## Reports

The dashboard provides downloads for:

- Authentication events (CSV)
- Security alerts (CSV)
- Security incident analysis (HTML)

To create a PDF copy, download the HTML report, open it in a browser, choose **Print**, and select **Save as PDF**. The report's findings are rule-based indicators and should be investigated before being treated as confirmed incidents.

## Current limitations

- The project currently focuses on supported Linux SSH authentication log patterns; it is not a universal log parser.
- Analysis is initiated by uploading a log file or using the bundled sample; this is not continuous real-time monitoring.
- Detection is rule-based and may produce false positives or miss activity that does not match the implemented patterns.
- The dashboard is intended for local demonstration and does not currently provide multi-user authentication or role-based access control.
- The HTML report is generated for analysis and review, not as a certified forensic evidence package.

## Roadmap

Potential future improvements include:

- Broader Linux authentication-log coverage and parser tests
- Additional detection rules and configurable thresholds in the dashboard
- Investigation context and richer alert evidence
- Improved scan-history browsing and report retrieval
- More comprehensive input validation and error handling
- Optional time-series and trend analysis

## License

Choose and add a license before publishing the repository. Do not add a license unless you are comfortable granting the permissions it describes.

## Author

Created as a cybersecurity and Python learning project. Update this section with your preferred name and profile links before publishing.
