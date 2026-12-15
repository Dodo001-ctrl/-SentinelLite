
import streamlit as st
import pandas as pd

from pathlib import Path
from datetime import datetime
from collections import Counter

from analyzer.parser import parse_log
from analyzer.detector import detect_threats
from analyzer.database import (
    save_analysis,
    get_scan_history
)
from analyzer.reporter import generate_html_report


# -----------------------------
# PAGE CONFIGURATION
# -----------------------------

st.set_page_config(
    page_title="SentinelLite | SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)


# -----------------------------
# CUSTOM STYLING
# -----------------------------

st.markdown("""
<style>
    .main {
        background-color: #0e1117;
    }

    div[data-testid="stMetric"] {
        background-color: #1c2330;
        padding: 16px;
        border-radius: 10px;
        border: 1px solid #303847;
    }

    .subtitle {
        color: #a0aab8;
        font-size: 14px;
    }
</style>
""", unsafe_allow_html=True)


# -----------------------------
# HEADER
# -----------------------------

st.title("🛡️ SentinelLite")

st.markdown(
    '<p class="subtitle">SOC Log Analyzer & Threat Detection Dashboard</p>',
    unsafe_allow_html=True
)

st.divider()


# -----------------------------
# SIDEBAR - LOG INPUT
# -----------------------------

st.sidebar.title("⚙️ Configuration")

uploaded_file = st.sidebar.file_uploader(
    "Upload Linux or Windows events",
    # Linux syslog, messages and secure often have no file extension.
    help="Syslog, journalctl -o json, or Windows Event Viewer EVTX, XML or CSV"
)

log_year = st.sidebar.number_input(
    "Year for syslog entries without a year",
    min_value=2000,
    max_value=2100,
    value=datetime.now().year,
    step=1
)

day_first = False
if uploaded_file is not None:
    raw_content = uploaded_file.getvalue()
    source_name = uploaded_file.name
    if source_name.lower().endswith(".csv"):
        day_first = st.sidebar.checkbox("CSV uses day/month/year")
else:
    sample_path = Path(__file__).parent / "data" / "sample_auth.log"
    if not sample_path.is_file():
        st.error("Sample log file not found.")
        st.stop()
    raw_content = sample_path.read_bytes()
    source_name = sample_path.name

try:
    events, skipped = parse_log(raw_content, source_name, int(log_year), day_first)
except (ValueError, OSError) as exc:
    st.error(f"Unable to read log: {exc}")
    st.stop()

if not events:
    st.warning(f"No supported events found ({skipped} skipped). Check the file format and CSV date order.")
    st.stop()
if skipped:
    st.warning(f"Skipped {skipped} unrecognized or incomplete records.")

# -----------------------------
# RUN THREAT DETECTION
# -----------------------------

alerts = detect_threats(events)
# -----------------------------
# SAVE ANALYSIS TO SQLITE
# -----------------------------

# The original database API hashes a string. Keep binary uploads lossless.
try:
    scan_content = raw_content.decode("utf-8")
except UnicodeDecodeError:
    import base64
    scan_content = "binary:" + base64.b64encode(raw_content).decode("ascii")

scan_id = save_analysis(
    source_name,
    scan_content,
    events,
    alerts
)

event_counts = Counter(
    event["event_type"] for event in events
)

failed_count = event_counts.get("failed_login", 0)
success_count = event_counts.get("successful_login", 0)

high_alerts = sum(
    alert["severity"] == "High" for alert in alerts
)


# -----------------------------
# SECURITY OVERVIEW
# -----------------------------

st.subheader("Security Overview")

st.text(f"Analyzing: {source_name}")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Events", len(events))
col2.metric("Failed Logins", failed_count)
col3.metric("Successful Logins", success_count)
col4.metric("Security Alerts", len(alerts))

st.divider()


# -----------------------------
# LOGIN ACTIVITY CHARTS
# -----------------------------

st.subheader("📊 Event Analytics")

chart1, chart2 = st.columns(2)

with chart1:

    st.markdown("**Event Distribution**")

    event_chart = pd.DataFrame(
        event_counts.most_common(), columns=["Event", "Count"]
    )

    st.bar_chart(
        event_chart.set_index("Event"),
        y="Count"
    )

with chart2:

    st.markdown("**Top Source IP Addresses**")

    ip_counts = Counter(
        event["source_ip"] for event in events if event["source_ip"]
    )

    if ip_counts:

        ip_chart = pd.DataFrame(
            ip_counts.most_common(10),
            columns=["Source IP", "Events"]
        )

        st.bar_chart(
            ip_chart.set_index("Source IP"),
            y="Events"
        )

    else:
        st.info("No IP activity available.")


st.divider()


# -----------------------------
# SECURITY ALERTS
# -----------------------------

st.subheader("🚨 Security Alerts")

high_col, medium_col = st.columns(2)

high_col.metric("High Severity", high_alerts)

medium_col.metric(
    "Medium Severity",
    sum(a["severity"] == "Medium" for a in alerts)
)


severity_filter = st.selectbox(
    "Filter alerts by severity",
    ["All", "High", "Medium"]
)

visible_alerts = [
    alert for alert in alerts
    if severity_filter == "All"
    or alert["severity"] == severity_filter
]

if not visible_alerts:

    st.info("No alerts match this filter.")

else:

    for index, alert in enumerate(visible_alerts, start=1):

        with st.container(border=True):

            st.markdown(
                f"**Alert #{index}: {alert['title']}**"
            )

            if alert["severity"] == "High":
                st.error("HIGH SEVERITY")
            else:
                st.warning("MEDIUM SEVERITY")

            st.write(f"**Source IP:** {alert['source_ip']}")

            st.write(f"**Timestamp:** {alert['timestamp']}")

            st.text(alert["description"])


st.divider()


# -----------------------------
# EVENT LOG TABLE
# -----------------------------

st.subheader("📋 Event Logs")
st.caption("Times with an explicit offset are shown in UTC. Local times stay as recorded.")

event_rows = [
    {
        "Timestamp": event["timestamp"],
        "Platform": event["platform"],
        "Hostname": event["hostname"],
        "Channel": event["channel"],
        "Event ID": event["event_id"],
        "Event": event["event_type"],
        "Username": event["username"],
        "Source IP": event["source_ip"],
        "Process / provider": event["process"],
        "Message": event["message"]
    }
    for event in events
]

event_df = pd.DataFrame(event_rows)
ip_labels = event_df["Source IP"].fillna("No source IP")

filter_col1, filter_col2 = st.columns(2)

with filter_col1:

    available_types = sorted(
        event_df["Event"].dropna().unique().tolist()
    )

    selected_types = st.multiselect(
        "Filter by event type",
        options=available_types,
        default=available_types
    )

with filter_col2:

    available_ips = sorted(
        ip_labels.unique().tolist()
    )

    selected_ips = st.multiselect(
        "Filter by source IP",
        options=available_ips,
        default=available_ips
    )


filtered_df = event_df[
    event_df["Event"].isin(selected_types)
    & ip_labels.isin(selected_ips)
]


st.caption(f"Displaying {len(filtered_df)} of {len(event_df)} events.")

st.dataframe(
    filtered_df,
    width="stretch",
    hide_index=True
)



# -----------------------------
# SCAN HISTORY
# -----------------------------

st.divider()

st.subheader("🗄️ Analysis History")

history = pd.DataFrame(get_scan_history())

if not history.empty:

    st.dataframe(
        history,
        width="stretch",
        hide_index=True
    )

else:

    st.info("No previous analyses found.")

# -----------------------------
# DOWNLOAD REPORTS
# -----------------------------

st.divider()

st.subheader("📁 Export Reports")

download1, download2, download3 = st.columns(3)

with download3:

    html_report = generate_html_report(
        source_name,
        events,
        alerts
    )

    st.download_button(
        "Download Incident Report (HTML)",
        data=html_report,
        file_name="sentinellite_incident_report.html",
        mime="text/html"
    )

def csv_export(frame):
    # Log fields can contain spreadsheet formulas. Export those cells as text.
    safe = frame.copy()
    for column in safe.columns:
        safe[column] = safe[column].map(
            lambda x: "'" + x if isinstance(x, str) and x.lstrip().startswith(("=", "+", "-", "@")) else x
        )
    return safe.to_csv(index=False).encode("utf-8")


with download1:

    st.download_button(
        "Download Event Report (CSV)",
        data=csv_export(event_df),
        file_name="sentinellite_events.csv",
        mime="text/csv"
    )

with download2:

    alert_df = pd.DataFrame(alerts)

    st.download_button(
        "Download Security Alerts (CSV)",
        data=csv_export(alert_df),
        file_name="sentinellite_alerts.csv",
        mime="text/csv"
    )


# -----------------------------
# FOOTER
# -----------------------------

st.divider()

st.caption(
    "SentinelLite | Python-based SOC Log Analysis Project"
)

st.caption(
    f"Skipped records: {skipped}"
)
