
import unittest

from datetime import datetime

from analyzer.reporter import generate_html_report


class TestReportGenerator(unittest.TestCase):

    def setUp(self):

        self.events = [
            {
                "timestamp": datetime(2026, 12, 14, 9, 0),
                "event_type": "failed_login",
                "username": "admin",
                "source_ip": "203.0.113.10",
                "hostname": "kali"
            }
        ]

        self.alerts = [
            {
                "title": "Possible SSH Brute-Force Activity",
                "severity": "High",
                "source_ip": "203.0.113.10",
                "username": "admin",
                "timestamp": datetime(2026, 12, 14, 9, 0),
                "evidence_count": 5,
                "description": "5 failed login attempts."
            }
        ]

    def test_report_contains_project_name(self):

        report = generate_html_report(
            "sample_auth.log",
            self.events,
            self.alerts
        )

        self.assertIn("SentinelLite", report)

    def test_report_contains_event_summary(self):

        report = generate_html_report(
            "sample_auth.log",
            self.events,
            self.alerts
        )

        self.assertIn("<strong>1</strong>", report)
        self.assertIn("Failed Logins", report)

    def test_report_contains_security_alert(self):

        report = generate_html_report(
            "sample_auth.log",
            self.events,
            self.alerts
        )

        self.assertIn("Possible SSH Brute-Force Activity", report)
        self.assertIn("203.0.113.10", report)
        self.assertIn("High", report)

    def test_report_handles_empty_data(self):

        report = generate_html_report(
            "empty.log",
            [],
            []
        )

        self.assertIn("No authentication events found", report)
        self.assertIn("No security alerts detected", report)

    def test_report_escapes_html_input(self):

        report = generate_html_report(
            "<script>alert('test')</script>",
            [],
            []
        )

        self.assertNotIn("<script>", report)
        self.assertIn("&lt;script&gt;", report)


if __name__ == "__main__":
    unittest.main()
