
from pathlib import Path
from collections import Counter
import argparse

from analyzer.parser import parse_log
from analyzer.detector import detect_threats


def main():

    cli = argparse.ArgumentParser(
        description="SentinelLite - SOC Log Analyzer"
    )

    cli.add_argument("logfile", type=Path)
    cli.add_argument("--year", type=int, default=None)

    cli.add_argument("--day-first", action="store_true", help="Read CSV dates as day/month/year")
    args = cli.parse_args()

    if not args.logfile.is_file():
        raise SystemExit(f"Log file not found: {args.logfile}")

    try:
        events, ignored = parse_log(
            args.logfile.read_bytes(), args.logfile.name, args.year, args.day_first
        )
    except (ValueError, OSError) as exc:
        raise SystemExit(f"Unable to read log: {exc}") from exc

    if not events:
        raise SystemExit(f"No supported events found ({ignored} skipped). Check the format and date order.")

    print("\n===== SENTINELLITE LOG ANALYSIS =====")

    print(f"\nTotal parsed events: {len(events)}")
    print(f"Skipped records: {ignored}")

    counts = Counter(
        event["event_type"] for event in events
    )

    print("\n===== EVENT SUMMARY =====")

    for event_type, count in counts.items():
        print(f"{event_type}: {count}")

    print("\n===== PARSED EVENTS =====")

    for event in events:
        print(
            f"[{event['event_type']}] "
            f"{event['timestamp']} | "
            f"{event['platform']} | {event['hostname'] or '-'} | "
            f"{event['process'] or '-'} | ID: {event['event_id'] or '-'} | "
            f"User: {event['username'] or '-'} | IP: {event['source_ip'] or '-'}"
        )

    # Run the detection engine
    alerts = detect_threats(events)

    print("\n===== SECURITY ALERTS =====")

    if not alerts:
        print("No suspicious activity detected.")

    else:
        for number, alert in enumerate(alerts, start=1):

            print(f"\nAlert #{number}")
            print(f"Title: {alert['title']}")
            print(f"Severity: {alert['severity']}")
            print(f"Source IP: {alert['source_ip']}")
            print(f"Timestamp: {alert['timestamp']}")
            print(f"Description: {alert['description']}")

if __name__ == "__main__":
    main()
