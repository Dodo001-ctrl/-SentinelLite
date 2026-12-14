
import unittest
from datetime import datetime, timedelta

from analyzer.detector import detect_threats


BASE_TIME = datetime(2026, 12, 14, 9, 0, 0)


def make_event(event_type, seconds, username="admin",
               source_ip="203.0.113.10"):

    return {
        "timestamp": BASE_TIME + timedelta(seconds=seconds),
        "hostname": "kali",
        "process": "sshd",
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "raw_line": "Test authentication event"
    }


class TestThreatDetection(unittest.TestCase):

    def test_brute_force_detection(self):

        events = [
            make_event("failed_login", i * 60)
            for i in range(6)
        ]

        alerts = detect_threats(events)

        brute_alerts = [
            a for a in alerts
            if a["title"] == "Possible SSH Brute-Force Activity"
        ]

        self.assertEqual(len(brute_alerts), 1)
        self.assertEqual(brute_alerts[0]["severity"], "High")
        self.assertEqual(brute_alerts[0]["evidence_count"], 6)

    def test_no_brute_force_below_threshold(self):

        events = [
            make_event("failed_login", i * 60)
            for i in range(4)
        ]

        alerts = detect_threats(events)

        self.assertEqual(len(alerts), 0)

    def test_failures_outside_window(self):

        events = [
            make_event("failed_login", 0),
            make_event("failed_login", 60),
            make_event("failed_login", 120),
            make_event("failed_login", 780),
            make_event("failed_login", 840)
        ]

        alerts = detect_threats(events)

        self.assertFalse(any(
            a["title"] == "Possible SSH Brute-Force Activity"
            for a in alerts
        ))

    def test_success_after_repeated_failures(self):

        events = [
            make_event("failed_login", 0),
            make_event("failed_login", 30),
            make_event("failed_login", 60),
            make_event(
                "successful_login", 90, username="analyst"
            )
        ]

        alerts = detect_threats(events)

        correlation_alerts = [
            a for a in alerts
            if a["title"] ==
            "Successful Login After Repeated Failures"
        ]

        self.assertEqual(len(correlation_alerts), 1)
        self.assertEqual(correlation_alerts[0]["severity"], "High")

    def test_expired_failures_not_correlated(self):

        events = [
            make_event("failed_login", 0),
            make_event("failed_login", 30),
            make_event("failed_login", 60),
            make_event("successful_login", 721)
        ]

        alerts = detect_threats(events)

        self.assertFalse(any(
            a["title"] ==
            "Successful Login After Repeated Failures"
            for a in alerts
        ))

    def test_invalid_username_detection(self):

        events = [
            make_event(
                "invalid_user", 10, username="guest"
            )
        ]

        alerts = detect_threats(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "Medium")
        self.assertIn("guest", alerts[0]["description"])


if __name__ == "__main__":
    unittest.main()
