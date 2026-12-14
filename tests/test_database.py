
import unittest
import sqlite3
import tempfile

from pathlib import Path
from datetime import datetime

from analyzer.database import (
    save_analysis,
    get_scan_history
)


class TestSentinelDatabase(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.db_path = Path(self.temp_dir.name) / "test.db"

        self.events = [
            {
                "timestamp": datetime(2026, 12, 14, 9, 0, 0),
                "hostname": "kali",
                "process": "sshd",
                "pid": "1001",
                "event_type": "failed_login",
                "username": "admin",
                "source_ip": "203.0.113.10",
                "raw_line": "Sample failed login"
            }
        ]

        self.alerts = [
            {
                "title": "Possible SSH Brute-Force Activity",
                "severity": "High",
                "source_ip": "203.0.113.10",
                "timestamp": datetime(2026, 12, 14, 9, 0, 0),
                "description": "5 failed login attempts.",
                "evidence_count": 5
            }
        ]

    def tearDown(self):

        self.temp_dir.cleanup()

    def test_save_scan(self):

        scan_id = save_analysis(
            "sample_auth.log",
            "sample log content",
            self.events,
            self.alerts,
            db_path=self.db_path
        )

        self.assertIsNotNone(scan_id)

        history = get_scan_history(self.db_path)

        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["event_count"], 1)
        self.assertEqual(history[0]["alert_count"], 1)

    def test_duplicate_scan(self):

        first_id = save_analysis(
            "sample_auth.log",
            "sample log content",
            self.events,
            self.alerts,
            db_path=self.db_path
        )

        second_id = save_analysis(
            "sample_auth.log",
            "sample log content",
            self.events,
            self.alerts,
            db_path=self.db_path
        )

        self.assertEqual(first_id, second_id)

        history = get_scan_history(self.db_path)

        self.assertEqual(len(history), 1)

    def test_updated_file_creates_new_scan(self):

        save_analysis(
            "sample_auth.log",
            "original content",
            self.events,
            self.alerts,
            db_path=self.db_path
        )

        save_analysis(
            "sample_auth.log",
            "modified content",
            self.events,
            self.alerts,
            db_path=self.db_path
        )

        history = get_scan_history(self.db_path)

        self.assertEqual(len(history), 2)

    def test_database_stores_events_and_alerts(self):

        scan_id = save_analysis(
            "sample_auth.log",
            "sample log content",
            self.events,
            self.alerts,
            db_path=self.db_path
        )

        with sqlite3.connect(self.db_path) as connection:

            event_count = connection.execute(
                "SELECT COUNT(*) FROM events WHERE scan_id = ?",
                (scan_id,)
            ).fetchone()[0]

            alert_count = connection.execute(
                "SELECT COUNT(*) FROM alerts WHERE scan_id = ?",
                (scan_id,)
            ).fetchone()[0]

        self.assertEqual(event_count, 1)
        self.assertEqual(alert_count, 1)


if __name__ == "__main__":
    unittest.main()
