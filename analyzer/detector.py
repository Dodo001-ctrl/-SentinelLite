
from collections import defaultdict, deque
from datetime import datetime, timedelta


def detect_threats(
    events,
    failed_threshold=5,
    correlation_threshold=3,
    window_minutes=10
):
    """Detect suspicious authentication patterns."""

    if failed_threshold < 1 or correlation_threshold < 1:
        raise ValueError("Detection thresholds must be positive.")

    if window_minutes < 1:
        raise ValueError("Window must be at least one minute.")

    valid_events = [
        event for event in events
        if isinstance(event.get("timestamp"), datetime)
        and event.get("source_ip")
    ]

    valid_events.sort(key=lambda event: event["timestamp"])

    failed_by_ip = defaultdict(deque)
    invalid_by_ip = defaultdict(list)

    alerts = []
    active_brute_alerts = {}

    window = timedelta(minutes=window_minutes)

    for event in valid_events:

        timestamp = event["timestamp"]
        source_ip = event["source_ip"]
        event_type = event["event_type"]

        service = "Windows" if event.get("platform") == "Windows" else "SSH"
        key = (service, source_ip)

        # Rule 1: Repeated failed logins
        if event_type == "failed_login":

            attempts = failed_by_ip[key]

            while (
                attempts
                and attempts[0]["timestamp"] < timestamp - window
            ):
                attempts.popleft()

            attempts.append(event)

            if len(attempts) >= failed_threshold:

                alert = active_brute_alerts.get(key)

                if alert is None:

                    alert = {
                        "title": f"Possible {service} Brute-Force Activity",
                        "severity": "High",
                        "source_ip": source_ip,
                        "timestamp": timestamp,
                        "description": "",
                        "evidence_count": 0
                    }

                    alerts.append(alert)
                    active_brute_alerts[key] = alert

                # Update the alert with the latest attempt count
                alert["evidence_count"] = len(attempts)

                alert["description"] = (
                    f"{len(attempts)} failed {service} logins "
                    f"within {window_minutes} minutes."
                )

            else:
                # Allow a new alert if another burst occurs later
                active_brute_alerts.pop(key, None)

        # Rule 2: Successful login after repeated failures
        elif event_type == "successful_login":

            attempts = failed_by_ip[key]

            while (
                attempts
                and attempts[0]["timestamp"] < timestamp - window
            ):
                attempts.popleft()

            if len(attempts) >= correlation_threshold:

                alerts.append({
                    "title": "Successful Login After Repeated Failures",
                    "severity": "High",
                    "source_ip": source_ip,
                    "timestamp": timestamp,
                    "username": event["username"],
                    "description": (
                        f"User {event['username']} successfully logged in "
                        f"after {len(attempts)} failed attempts "
                        f"from the same IP."
                    ),
                    "evidence_count": len(attempts)
                })

        # Rule 3: Invalid username attempts
        elif event_type == "invalid_user":

            invalid_by_ip[source_ip].append(event)

    # Generate grouped invalid username alerts
    for source_ip, attempts in invalid_by_ip.items():

        usernames = sorted({
            event["username"] for event in attempts
        })

        alerts.append({
            "title": "SSH Invalid Username Activity",
            "severity": "Medium",
            "source_ip": source_ip,
            "timestamp": attempts[-1]["timestamp"],
            "description": (
                f"{len(attempts)} invalid username event(s) detected. "
                f"Usernames: {', '.join(usernames)}"
            ),
            "evidence_count": len(attempts)
        })

    alerts.sort(key=lambda alert: alert["timestamp"])

    return alerts
