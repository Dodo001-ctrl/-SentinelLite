
from datetime import datetime
from collections import Counter
from html import escape


def safe(value):
    """Safely escape values before inserting them into HTML."""
    if value is None:
        return "—"

    return escape(str(value))


def format_timestamp(value):
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")

    return str(value) if value is not None else "—"


def generate_html_report(
    source_name,
    events,
    alerts,
    generated_at=None
):
    """Generate a downloadable HTML security incident report."""

    generated_at = generated_at or datetime.now().astimezone()

    event_counts = Counter(
        event.get("event_type") for event in events
    )

    high_count = sum(
        alert.get("severity") == "High"
        for alert in alerts
    )

    medium_count = sum(
        alert.get("severity") == "Medium"
        for alert in alerts
    )

    alert_rows = []

    for alert in alerts:
        severity = alert.get("severity", "Unknown")

        severity_class = (
            "high" if severity == "High" else
            "medium" if severity == "Medium" else
            "other"
        )

        alert_rows.append(f"""
        <tr>
            <td>{safe(alert.get('title'))}</td>
            <td><span class="badge {severity_class}">
                {safe(severity)}
            </span></td>
            <td>{safe(alert.get('source_ip'))}</td>
            <td>{safe(alert.get('username'))}</td>
            <td>{safe(format_timestamp(alert.get('timestamp')))}</td>
            <td>{safe(alert.get('evidence_count'))}</td>
            <td>{safe(alert.get('description'))}</td>
        </tr>
        """)

    if not alert_rows:
        alert_rows.append("""
        <tr>
            <td colspan="7">No security alerts detected.</td>
        </tr>
        """)

    event_rows = []

    for event in events:
        event_rows.append(f"""
        <tr>
            <td>{safe(format_timestamp(event.get('timestamp')))}</td>
            <td>{safe(event.get('event_type'))}<br>
                {safe(event.get('platform'))} {safe(event.get('event_id') or '')}<br>
                {safe(event.get('process'))}</td>
            <td>{safe(event.get('username'))}</td>
            <td>{safe(event.get('source_ip'))}</td>
            <td>{safe(event.get('hostname'))}</td>
        </tr>
        """)

    if not event_rows:
        event_rows.append("""
        <tr>
            <td colspan="5">No authentication events found.</td>
        </tr>
        """)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>SentinelLite Security Report</title>

<style>

/* Screen layout */
body {{
    font-family: Arial, sans-serif;
    background: #f1f5f9;
    color: #1e293b;
    margin: 0;
    padding: 30px;
}}

.container {{
    max-width: 1200px;
    margin: auto;
    background: white;
    padding: 35px;
    border-radius: 12px;
}}

header {{
    border-bottom: 3px solid #2563eb;
    padding-bottom: 18px;
    margin-bottom: 25px;
}}

h1 {{
    color: #1d4ed8;
    margin-bottom: 5px;
}}

h2 {{
    margin-top: 30px;
    color: #334155;
}}

.meta {{
    color: #64748b;
    font-size: 14px;
    line-height: 1.8;
}}

.summary {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 15px;
    margin: 25px 0;
}}

.metric {{
    background: #f1f5f9;
    padding: 20px;
    border-radius: 8px;
}}

.metric span {{
    display: block;
    color: #64748b;
    font-size: 13px;
}}

.metric strong {{
    display: block;
    font-size: 27px;
    margin-top: 8px;
}}

/* Tables */
table {{
    width: 100%;
    border-collapse: collapse;
    table-layout: fixed;
    margin-top: 15px;
    font-size: 11px;
}}

th, td {{
    border: 1px solid #e2e8f0;
    padding: 9px;
    text-align: left;
    vertical-align: top;
    overflow-wrap: anywhere;
    word-break: normal;
}}

th {{
    background: #e2e8f0;
}}

/* Column widths for the seven-column findings table */
.alert-table th:nth-child(1),
.alert-table td:nth-child(1) {{ width: 16%; }}

.alert-table th:nth-child(2),
.alert-table td:nth-child(2) {{ width: 8%; }}

.alert-table th:nth-child(3),
.alert-table td:nth-child(3) {{ width: 12%; }}

.alert-table th:nth-child(4),
.alert-table td:nth-child(4) {{ width: 10%; }}

.alert-table th:nth-child(5),
.alert-table td:nth-child(5) {{ width: 14%; }}

.alert-table th:nth-child(6),
.alert-table td:nth-child(6) {{ width: 8%; }}

.alert-table th:nth-child(7),
.alert-table td:nth-child(7) {{ width: 32%; }}

/* Column widths for the five-column event table */
.event-table th:nth-child(1),
.event-table td:nth-child(1) {{ width: 22%; }}

.event-table th:nth-child(2),
.event-table td:nth-child(2) {{ width: 20%; }}

.event-table th:nth-child(3),
.event-table td:nth-child(3) {{ width: 16%; }}

.event-table th:nth-child(4),
.event-table td:nth-child(4) {{ width: 22%; }}

.event-table th:nth-child(5),
.event-table td:nth-child(5) {{ width: 20%; }}

.badge {{
    display: inline-block;
    padding: 5px 9px;
    border-radius: 5px;
    font-weight: bold;
}}

.high {{
    background: #fee2e2;
    color: #b91c1c;
}}

.medium {{
    background: #fef3c7;
    color: #92400e;
}}

.other {{
    background: #e2e8f0;
    color: #334155;
}}

.notice {{
    background: #eff6ff;
    border-left: 4px solid #2563eb;
    padding: 15px;
    margin-top: 30px;
    line-height: 1.6;
}}

footer {{
    margin-top: 35px;
    border-top: 1px solid #e2e8f0;
    padding-top: 15px;
    color: #64748b;
    font-size: 12px;
}}

/* Print layout: A4 landscape gives the findings table more room. */
@page {{
    size: A4 landscape;
    margin: 12mm;
}}

@media print {{
    body {{
        background: white;
        padding: 0;
    }}

    .container {{
        max-width: none;
        width: 100%;
        padding: 10px;
        border-radius: 0;
    }}

    thead {{
        display: table-header-group;
    }}

    tr, .metric {{
        break-inside: avoid;
        page-break-inside: avoid;
    }}

    /* Start the authentication evidence on a fresh printed page. */
    .event-section {{
        break-before: page;
        page-break-before: always;
    }}
}}

@media (max-width: 700px) {{
    body {{
        padding: 10px;
    }}

    .container {{
        padding: 15px;
    }}

    .summary {{
        grid-template-columns: repeat(2, 1fr);
    }}

    table {{
        font-size: 10px;
    }}
}}

</style>
</head>

<body>

<div class="container">

<header>

<h1>🛡️ SentinelLite</h1>

<h3>Security Incident Analysis Report</h3>

<div class="meta">

Source File: {safe(source_name)}<br>

Report Generated: {safe(format_timestamp(generated_at))}<br>

Report Type: System and Authentication Event Analysis

</div>

</header>


<h2>1. Security Overview</h2>

<div class="summary">

<div class="metric">
<span>Total Events</span>
<strong>{len(events)}</strong>
</div>

<div class="metric">
<span>Failed Logins</span>
<strong>{event_counts.get('failed_login', 0)}</strong>
</div>

<div class="metric">
<span>Successful Logins</span>
<strong>{event_counts.get('successful_login', 0)}</strong>
</div>

<div class="metric">
<span>Total Alerts</span>
<strong>{len(alerts)}</strong>
</div>

</div>


<h2>2. Alert Severity Summary</h2>

<p>High Severity Alerts: <strong>{high_count}</strong></p>

<p>Medium Severity Alerts: <strong>{medium_count}</strong></p>


<h2>3. Security Findings</h2>

<table class="alert-table">

<thead>
<tr>
<th>Alert</th>
<th>Severity</th>
<th>Source IP</th>
<th>Username</th>
<th>Timestamp</th>
<th>Evidence</th>
<th>Description</th>
</tr>
</thead>

<tbody>
{''.join(alert_rows)}
</tbody>

</table>


<section class="event-section">

<h2>4. Event Details</h2>

<table class="event-table">

<thead>
<tr>
<th>Timestamp</th>
<th>Event Type</th>
<th>Username</th>
<th>Source IP</th>
<th>Hostname</th>
</tr>
</thead>

<tbody>
{''.join(event_rows)}
</tbody>

</table>


<div class="notice">

<strong>Analyst Notice:</strong>

The security alerts in this report are generated using
rule-based detection methods. They identify potentially
suspicious patterns and should be investigated further
before being classified as confirmed security incidents.

</div>

</section>


<footer>

Generated by SentinelLite – SOC Log Analyzer & Threat Detection Dashboard.

</footer>

</div>

</body>
</html>
"""
