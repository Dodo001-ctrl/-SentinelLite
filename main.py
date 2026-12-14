
from pathlib import Path
from collections import Counter
import argparse

from analyzer.parser import parse_auth_log_line
from analyzer.detector import detect_threats


def main():

    cli = argparse.ArgumentParser(
        description="SentinelLite - SOC Log Analyzer"
    )

    cli.add_argument("logfile", type=Path)
    cli.add_argument("--year", type=int, default=None)

    args = cli.parse_args()

    if not args.logfile.is_file():
        raise SystemExit(f"Log file not found: {args.logfile}")

    events = []
    ignored = 0

    with args.logfile.open(
        "r", encoding="utf-8", errors="replace"
    ) as file:

        for line in file:

                
                if not line.strip():
                    continue

                event = parse_auth_log_line(line, args.year)

                if event:
                    events.append(event)
                else:
                    ignored += 1
                    print(f"[UNRECOGNIZED] {line.strip()}")

    print("\n===== SENTINELLITE LOG ANALYSIS =====")

    print(f"\nTotal parsed events: {len(events)}")
    print(f"Unrecognized lines: {ignored}")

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
            f"User: {event['username']} | "
            f"IP: {event['source_ip']}"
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
