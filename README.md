# SentinelLite

**SOC log analyzer and threat detection dashboard for Linux and Windows**

SentinelLite reads exported event logs, groups related login attempts and flags suspicious patterns for review. Use the Streamlit dashboard to filter events and download reports, or run the Python command-line analyzer for a quick summary.

> SentinelLite is a learning and portfolio project. An alert is a lead to investigate. A shared IP address, scheduled task or mistyped password can also trigger a rule.

## Quick start

Clone the repository and open the project folder.

```bash
git clone https://github.com/Dodo001-ctrl/-SentinelLite.git SentinelLite
cd SentinelLite
```

Create and activate a Python virtual environment using the commands for your system.

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux or macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the dependencies and start the dashboard.

```bash
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Open the local URL printed in the terminal, usually [localhost:8501](http://localhost:8501). The dashboard starts with [a synthetic SSH log](data/sample_auth.log). You can try the filters and reports before uploading a file.

### What the sample shows

| Parsed events | Failed logins | Successful logins | Invalid users | Alerts |
|---:|---:|---:|---:|---:|
| 8 | 6 | 1 | 1 | 3 |

The first six login attempts fail from the same IP address. A successful login follows, triggering a second high-severity alert. An invalid username from another IP generates the third alert.

## Supported logs

Upload one file at a time through the sidebar. For text exports, use UTF-8 or UTF-16 with a byte order mark.

| Source | Input | What SentinelLite reads |
|---|---|---|
| Linux syslog | `auth.log`, `secure`, `syslog`, `messages` or equivalent text | Traditional or ISO timestamps, hostname, process, optional PID and message |
| Linux systemd journal | JSON Lines from `journalctl -o json` | Journal timestamps, hostnames, process details and text messages |
| Windows Event Viewer | `.evtx` or `.xml` | Provider, channel, event ID, computer, timestamp and available event data |
| Windows CSV | English Event Viewer or compatible PowerShell `.csv` exports | Event ID, timestamp, provider and available account and network fields |

### Linux

The parser recognizes SSH login attempts, invalid SSH usernames, PAM authentication failures, session opens and closes, sudo commands, kernel messages and systemd service events. Other messages with a supported syslog prefix appear as general system events.

To analyze a binary systemd journal, export it as one JSON object per line.

```bash
journalctl --no-pager -o json > journal.jsonl
python main.py journal.jsonl
```

For traditional syslog entries that omit the year, select the correct year in the sidebar or pass `--year` on the command line.

### Windows

In Event Viewer, open **Windows Logs**, select **Security**, **System** or **Application**, then choose **Save All Events As**. Use EVTX or XML to preserve structured fields. Binary EVTX parsing requires `python-evtx`, included in `requirements.txt`.

SentinelLite assigns these labels to recognized Windows Security Auditing events.

| Event ID | Event |
|---|---|
| 4624 | Successful login |
| 4625 | Failed login |
| 4634, 4647 | Logoff |
| 4672 | Special privileges assigned |
| 4688 | Process created |
| 4720, 4726 | User account created or deleted |
| 4740 | User account locked out |

Other providers and unrecognized IDs appear as general Windows events. A matching event ID from an unrelated provider does not trigger a login alert.

**CSV dates and fields.** The reader accepts English headers such as `Date and Time` and `Event ID`, or `TimeCreated` and `Id`. For login classification, include the source or provider. For dates such as `15/12/2026`, select **CSV uses day/month/year** or pass `--day-first`. Slash-separated dates default to month/day/year.

## Detection rules

The detector groups SSH and Windows login attempts separately by source IP. Events without a valid source IP remain visible in the event table and are excluded from IP-based rules.

| Rule | Default trigger | Severity |
|---|---|---|
| Possible SSH or Windows brute force | At least 5 failed logins from the same IP within 10 minutes | High |
| Successful login after repeated failures | A successful login follows at least 3 failures from the same IP within 10 minutes | High |
| Invalid SSH username activity | At least 1 invalid-username event from an IP, grouped for the scan | Medium |

The login rules group by IP and platform. They can correlate attempts involving different accounts or hosts. Review the usernames, hosts and timestamps before drawing conclusions. PAM failures appear separately to avoid counting the same SSH attempt twice.

To tune the rules, change the `failed_threshold`, `correlation_threshold` and `window_minutes` arguments to [`detect_threats()`](analyzer/detector.py).

## Command-line usage

Run the bundled example from the project root.

```bash
python main.py data/sample_auth.log --year 2026
```

For your own exports, replace the paths below with your filenames.

```bash
python main.py auth.log --year 2026
python main.py Security.evtx
python main.py System.xml
python main.py Security.csv --day-first
```

The CLI prints parsed and skipped record counts, an event summary, individual events and alerts. Timestamps with an explicit offset are converted to UTC. Timestamps without an offset keep their original local time.

## Dashboard and exports

- **Overview** shows event totals, login counts, alert severity, event distribution and the most active source IPs.
- **Filters** narrow alerts by severity and events by type or source IP. Select **No source IP** to inspect local activity.
- **Scan history** stores scan summaries, events and alerts in a local SQLite database.
- **CSV downloads** contain the full event or alert list for the current scan, including rows hidden by dashboard filters.
- **HTML incident reports** summarize the scan, findings and event details. Open a report in a browser and choose **Print → Save as PDF** for a PDF copy.

## Project files

| File | Purpose |
|---|---|
| [app.py](app.py) | Streamlit dashboard, uploads, filters and downloads |
| [main.py](main.py) | Command-line analyzer |
| [analyzer/parser.py](analyzer/parser.py) | Linux and Windows log parsing |
| [analyzer/detector.py](analyzer/detector.py) | Login correlation and alert rules |
| [analyzer/database.py](analyzer/database.py) | SQLite storage and scan history |
| [analyzer/reporter.py](analyzer/reporter.py) | HTML report generation |
| [requirements.txt](requirements.txt) | Streamlit, pandas and python-evtx |
| [tests/](tests/) | Detection, database and report tests |

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Limitations and data handling

- SentinelLite analyzes uploaded files or the sample log. It does not collect live events.
- The dashboard loads each file into memory. For large logs, export a smaller time range first.
- Localized CSV headers, legacy Windows `.evt` files and compressed logs require conversion. CSV exports may omit the source IP or target account.
- The dashboard is designed for local use and has no built-in user authentication or role management.
- Only analyze logs you are authorized to handle. The local `sentinellite.db` database, logs and exported reports can contain usernames, IP addresses and hostnames. Keep them out of public commits unless sanitized.

## Roadmap

- Add parser regression tests for Linux and Windows exports.
- Make detection thresholds adjustable in the dashboard.
- Add event timelines and comparisons across scans.

## Author

[Dodo001-ctrl](https://github.com/Dodo001-ctrl)
