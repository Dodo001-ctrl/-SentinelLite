
import streamlit as st
import pandas as pd

from pathlib import Path
from datetime import datetime
from collections import Counter

from analyzer.parser import parse_auth_log_line
from analyzer.detector import detect_threats
from analyzer.database import (
    init_database,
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
    "Upload authentication log",
    type=["log", "txt"]
)

log_year = st.sidebar.number_input(
    "Log year",
    min_value=2000,
    max_value=2100,
    value=datetime.now().year,
    step=1
)

sample_path = Path(__file__).parent / "data" / "sample_auth.log"


# -----------------------------
# LOAD LOG DATA
# -----------------------------

if uploaded_file is not None:

    raw_content = uploaded_file.getvalue().decode(
        "utf-8", errors="replace"
    )

    source_name = uploaded_file.name

else:

    if not sample_path.is_file():
        st.error("Sample log file not found.")
        st.stop()

    raw_content = sample_path.read_text(
        encoding="utf-8", errors="replace"
    )

    source_name = "sample_auth.log"


# -----------------------------
# PARSE LOG EVENTS
# -----------------------------

events = []
ignored_lines = 0

for line in raw_content.splitlines():

    if not line.strip():
        continue

    event = parse_auth_log_line(
        line,
        year=int(log_year)
    )

    if event:
        events.append(event)
    else:
        ignored_lines += 1


# -----------------------------
# RUN THREAT DETECTION
# -----------------------------

alerts = detect_threats(events)
# -----------------------------
# SAVE ANALYSIS TO SQLITE
# -----------------------------

init_database()

scan_id = save_analysis(
    source_name,
    raw_content,
    events,
    alerts
)

event_counts = Counter(
    event["event_type"] for event in events
)

failed_count = event_counts.get("failed_login", 0)
success_count = event_counts.get("successful_login", 0)
invalid_count = event_counts.get("invalid_user", 0)

high_alerts = sum(
    alert["severity"] == "High" for alert in alerts
)


# -----------------------------
# SECURITY OVERVIEW
# -----------------------------

st.subheader("Security Overview")

st.caption(f"Analyzing: {source_name}")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Events", len(events))
col2.metric("Failed Logins", failed_count)
col3.metric("Successful Logins", success_count)
col4.metric("Security Alerts", len(alerts))

st.divider()


# -----------------------------
# LOGIN ACTIVITY CHARTS
# -----------------------------

st.subheader("📊 Authentication Analytics")

chart1, chart2 = st.columns(2)

with chart1:

    st.markdown("**Authentication Event Distribution**")

    event_chart = pd.DataFrame({
        "Event": [
            "Failed Login",
            "Successful Login",
            "Invalid User"
        ],
        "Count": [
            failed_count,
            success_count,
            invalid_count
        ]
    })

    st.bar_chart(
        event_chart.set_index("Event"),
        y="Count"
    )

with chart2:

    st.markdown("**Top Source IP Addresses**")

    ip_counts = Counter(
        event["source_ip"] for event in events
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

            st.write(f"**Description:** {alert['description']}")


st.divider()


# -----------------------------
# EVENT LOG TABLE
# -----------------------------

st.subheader("📋 Authentication Event Logs")

event_rows = [
    {
        "Timestamp": event["timestamp"],
        "Hostname": event["hostname"],
        "Event": event["event_type"],
        "Username": event["username"],
        "Source IP": event["source_ip"],
        "Process": event["process"]
    }
    for event in events
]

event_df = pd.DataFrame(
    event_rows,
    columns=[
        "Timestamp",
        "Hostname",
        "Event",
        "Username",
        "Source IP",
        "Process"
    ]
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
        use_container_width=True,
        hide_index=True
    )

else:

    st.info("No previous analyses found.")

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
        event_df["Source IP"].dropna().unique().tolist()
    )

    selected_ips = st.multiselect(
        "Filter by source IP",
        options=available_ips,
        default=available_ips
    )


filtered_df = event_df[
    event_df["Event"].isin(selected_types)
    & event_df["Source IP"].isin(selected_ips)
]


st.caption(f"Displaying {len(filtered_df)} of {len(event_df)} events.")

st.dataframe(
    filtered_df,
    use_container_width=True,
    hide_index=True
)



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

with download1:

    st.download_button(
        "Download Event Report (CSV)",
        data=event_df.to_csv(index=False).encode("utf-8"),
        file_name="sentinellite_events.csv",
        mime="text/csv"
    )

with download2:

    alert_df = pd.DataFrame(alerts)

    st.download_button(
        "Download Security Alerts (CSV)",
        data=alert_df.to_csv(index=False).encode("utf-8"),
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
    f"Unrecognized non-empty log lines: {ignored_lines}"
)
