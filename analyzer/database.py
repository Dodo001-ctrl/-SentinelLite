
import sqlite3
import hashlib

from pathlib import Path
from datetime import datetime
from contextlib import closing


# Database will be created in the project root
DB_PATH = Path(__file__).resolve().parent.parent / "sentinellite.db"


def get_connection(db_path=DB_PATH):

    connection = sqlite3.connect(str(db_path))

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def init_database(db_path=DB_PATH):

    connection = get_connection(db_path)

    try:

        connection.executescript("""

            CREATE TABLE IF NOT EXISTS scans (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                source_name TEXT NOT NULL,

                content_hash TEXT NOT NULL,

                scanned_at TEXT NOT NULL,

                event_count INTEGER DEFAULT 0,

                alert_count INTEGER DEFAULT 0,

                UNIQUE(source_name, content_hash)
            );


            CREATE TABLE IF NOT EXISTS events (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                scan_id INTEGER NOT NULL,

                event_index INTEGER NOT NULL,

                timestamp TEXT,

                hostname TEXT,

                process TEXT,

                pid TEXT,

                event_type TEXT,

                username TEXT,

                source_ip TEXT,

                raw_line TEXT,

                UNIQUE(scan_id, event_index),

                FOREIGN KEY(scan_id)
                    REFERENCES scans(id)
                    ON DELETE CASCADE
            );


            CREATE TABLE IF NOT EXISTS alerts (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                scan_id INTEGER NOT NULL,

                alert_index INTEGER NOT NULL,

                title TEXT,

                severity TEXT,

                source_ip TEXT,

                timestamp TEXT,

                username TEXT,

                description TEXT,

                evidence_count INTEGER,

                UNIQUE(scan_id, alert_index),

                FOREIGN KEY(scan_id)
                    REFERENCES scans(id)
                    ON DELETE CASCADE
            );

        """)

        connection.commit()

    finally:
        connection.close()


def format_timestamp(value):

    if isinstance(value, datetime):
        return value.isoformat(sep=" ")

    return str(value) if value is not None else None


def save_analysis(source_name, raw_content, events, alerts,
                  db_path=DB_PATH):

    init_database(db_path)

    content_hash = hashlib.sha256(
        raw_content.encode("utf-8")
    ).hexdigest()

    connection = get_connection(db_path)

    try:

        # Avoid duplicate scans during Streamlit reruns
        connection.execute("""

            INSERT OR IGNORE INTO scans
            (source_name, content_hash, scanned_at)
            VALUES (?, ?, ?)

        """, (
            source_name,
            content_hash,
            datetime.now().astimezone().isoformat(timespec="seconds")
        ))

        scan = connection.execute("""

            SELECT id FROM scans
            WHERE source_name = ? AND content_hash = ?

        """, (source_name, content_hash)).fetchone()

        scan_id = scan["id"]

        # Refresh the results for this exact file version
        connection.execute(
            "DELETE FROM events WHERE scan_id = ?",
            (scan_id,)
        )

        connection.execute(
            "DELETE FROM alerts WHERE scan_id = ?",
            (scan_id,)
        )

        event_rows = [

            (
                scan_id,
                index,
                format_timestamp(event.get("timestamp")),
                event.get("hostname"),
                event.get("process"),
                event.get("pid"),
                event.get("event_type"),
                event.get("username"),
                event.get("source_ip"),
                event.get("raw_line")
            )

            for index, event in enumerate(events, start=1)
        ]

        connection.executemany("""

            INSERT INTO events (
                scan_id,
                event_index,
                timestamp,
                hostname,
                process,
                pid,
                event_type,
                username,
                source_ip,
                raw_line
            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

        """, event_rows)

        alert_rows = [

            (
                scan_id,
                index,
                alert.get("title"),
                alert.get("severity"),
                alert.get("source_ip"),
                format_timestamp(alert.get("timestamp")),
                alert.get("username"),
                alert.get("description"),
                alert.get("evidence_count")
            )

            for index, alert in enumerate(alerts, start=1)
        ]

        connection.executemany("""

            INSERT INTO alerts (
                scan_id,
                alert_index,
                title,
                severity,
                source_ip,
                timestamp,
                username,
                description,
                evidence_count
            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)

        """, alert_rows)

        connection.execute("""

            UPDATE scans

            SET event_count = ?, alert_count = ?

            WHERE id = ?

        """, (len(events), len(alerts), scan_id))

        connection.commit()

        return scan_id

    finally:
        connection.close()


def get_scan_history(db_path=DB_PATH):

    init_database(db_path)

    with closing(get_connection(db_path)) as connection:

        rows = connection.execute("""

            SELECT
                id,
                source_name,
                scanned_at,
                event_count,
                alert_count

            FROM scans

            ORDER BY id DESC

        """).fetchall()

        return [dict(row) for row in rows]
