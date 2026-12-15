
"""Read log files into the shared SentinelLite event format."""
import csv
import io
import json
import re
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address
from pathlib import Path

from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET

PREFIX = re.compile(
    r"^(?:<\d{1,3}>)?(?P<time>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d"
    r"|\d{4}-\d\d-\d\d[T ]\S+)\s+(?P<host>\S+)\s+"
    r"(?P<process>[\w.@/-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
SSH = (
    ("failed_login", re.compile(r"^Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?(\S+) from (\S+)")),
    ("successful_login", re.compile(r"^Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) for (\S+) from (\S+)")),
    ("invalid_user", re.compile(r"^Invalid user (\S+) from (\S+)")),
)
EPOCH = datetime(1970, 1, 1)


def _time(value, year=None, day_first=False):
    """Use naive UTC for offset-aware dates. Leave local wall times unchanged."""
    value = value.strip()
    if re.match(r"^[A-Za-z]{3}\s", value):
        return datetime.strptime(f"{year or datetime.now().year} {value}", "%Y %b %d %H:%M:%S")
    if "/" in value:
        date = "%d/%m/%Y" if day_first else "%m/%d/%Y"
        clock = "%I:%M:%S %p" if value.upper().endswith(("AM", "PM")) else "%H:%M:%S"
        return datetime.strptime(value, f"{date} {clock}")
    # Windows timestamps can carry seven fractional digits.
    value = re.sub(r"(\.\d{6})\d+", r"\1", value.replace("Z", "+00:00"))
    result = datetime.fromisoformat(value)
    if result.tzinfo:
        return result.astimezone(timezone.utc).replace(tzinfo=None)
    return result


def _ip(value):
    try:
        address = ip_address(value)
    except ValueError:
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    return None if address.is_unspecified else str(address)


def _linux(line, year):
    if line.startswith("{"):
        row = json.loads(line)
        message = row.get("MESSAGE")
        if not isinstance(message, str) or not message:
            return None
        timestamp = EPOCH + timedelta(microseconds=int(row["__REALTIME_TIMESTAMP"]))
        host = row.get("_HOSTNAME")
        process = row.get("SYSLOG_IDENTIFIER") or row.get("_COMM") or "journal"
        pid = row.get("_PID") or row.get("SYSLOG_PID")
        if not all(isinstance(field, str) for field in (host, process)):
            return None
    else:
        prefix = PREFIX.match(line)
        if not prefix:
            return None
        timestamp = _time(prefix["time"], year)
        host, process, pid, message = prefix.group("host", "process", "pid", "message")

    kind, user, source = "system_event", None, None
    if process in ("sshd", "sshd-session", "sshd-auth"):
        for label, pattern in SSH:
            match = pattern.match(message)
            if match:
                kind, user, source = label, match[1], _ip(match[2])
                if not source:
                    return None
                break
    if kind == "system_event":
        session = re.search(r"pam_unix\([^)]+:session\): session (opened|closed) for user ([^\s(]+)", message)
        if session:
            kind, user = "session_" + session[1], session[2]
        elif "pam_unix(" in message and "authentication failure" in message:
            fields = dict(re.findall(r"\b(user|rhost)=(\S+)", message))
            # PAM often accompanies an sshd failure for the same attempt.
            kind, user, source = "pam_failure", fields.get("user"), _ip(fields.get("rhost"))
        elif process == "sudo" and "COMMAND=" in message:
            kind, user = "sudo_command", message.partition(":")[0].strip() or None
        elif process == "kernel":
            kind = "kernel_event"
        elif process == "systemd":
            kind = "service_event"

    return dict(timestamp=timestamp, platform="Linux", hostname=host, process=process,
                pid=str(pid) if pid is not None else None, event_type=kind,
                username=user, source_ip=source, raw_line=line, message=message,
                event_id=None, channel=None)


def parse_auth_log_line(line, year=None):
    """Backward-compatible entry point for one Linux SSH authentication line."""
    try:
        event = _linux(line.strip().lstrip("\ufeff"), year)
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
        return None
    if event and event["event_type"] in ("failed_login", "successful_login", "invalid_user"):
        return event
    return None


def _decode(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    if data[:2] in (b"<\0", b"\0<"):
        return data.decode("utf-16-le" if data[0] else "utf-16-be")
    return data.decode("utf-8-sig")


# Windows Event Viewer exports
SECURITY_EVENTS = {
    "4624": "successful_login", "4625": "failed_login",
    "4634": "logoff", "4647": "logoff", "4672": "special_privileges",
    "4688": "process_created", "4720": "account_created",
    "4726": "account_deleted", "4740": "account_locked",
}


def _event(code, timestamp, host, provider, channel, pid, user, ip, message, raw):
    if not code.isdecimal() or not timestamp:
        return None
    security = provider.lower() in {
        "microsoft-windows-security-auditing", "microsoft windows security auditing.",
        "microsoft windows security auditing", "security",
    } or (not provider and channel.lower() == "security")
    kind = SECURITY_EVENTS.get(code) if security else None
    return dict(platform="Windows", event_id=code, timestamp=timestamp,
                hostname=host or None, process=provider or None, channel=channel or None,
                pid=pid, username=None if user in ("", "-") else user,
                source_ip=ip, event_type=kind or "windows_event",
                message=message or f"{provider or channel} Event {code}", raw_line=raw)


def _from_xml(node):
    system = node.find("System")
    if system is None:
        return None
    data = {item.get("Name"): (item.text or "").strip()
            for item in node.findall("EventData/Data")}
    created = system.find("TimeCreated")
    provider = system.find("Provider")
    execution = system.find("Execution")
    details = node.findtext("RenderingInfo/Message") or " | ".join(
        f"{item.get('Name')}={item.text}" if item.get("Name") else item.text
        for item in node.findall("EventData/Data") if item.text
    )
    return _event(
        system.findtext("EventID", "").strip(),
        created.get("SystemTime") if created is not None else None,
        system.findtext("Computer"), provider.get("Name", "") if provider is not None else "",
        system.findtext("Channel", ""), execution.get("ProcessID") if execution is not None else None,
        data.get("TargetUserName") or data.get("SubjectUserName"),
        data.get("IpAddress") or data.get("SourceAddress"), details,
        ET.tostring(node, encoding="unicode"),
    )


def xml_records(text):
    """Accept one Event, an Events document, or adjacent Event fragments."""
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.I) or "\x00" in text:
        raise ValueError("Unsupported XML declaration or encoding.")
    text = re.sub(r"<\?xml\s+[^?]*\?>", "", text)
    parser = ET.XMLPullParser(events=("start", "end"))
    parser.feed("<Records>")
    stack = []
    try:
        text += "</Records>"
        for offset in range(0, len(text), 65536):
            parser.feed(text[offset:offset + 65536])
            for action, node in parser.read_events():
                if action == "start":
                    node.tag = node.tag.split("}")[-1]
                    stack.append(node)
                    if len(stack) > 128:
                        raise ValueError("XML nesting exceeds the supported depth.")
                else:
                    stack.pop()
                    if node.tag == "Event":
                        yield _from_xml(node)
                        stack[-1].remove(node)
        parser.close()
    except ET.ParseError as exc:
        raise ValueError(f"Invalid Windows event XML ({exc}).") from exc


def csv_records(stream):
    """Event Viewer CSV and flat Get-WinEvent exports with English headers."""
    reader = csv.DictReader(stream, strict=True)
    def normalize(key):
        return key.lower().replace(" ", "").strip()

    keys = {normalize(k) for k in reader.fieldnames or []}
    if not (keys & {"eventid", "id"} and keys & {"dateandtime", "timecreated", "timestamp"}):
        raise ValueError("CSV requires Event ID and Date and Time, or Id and TimeCreated.")
    for row in reader:
        fields = {normalize(k): (v or "").strip() for k, v in row.items() if k}
        message = fields.get("message") or fields.get("description") or "\n".join(row.get(None) or [])
        # The first account in rendered Security messages is often the subject.
        target = re.search(r"(?im)^[ \t]*(?:New Logon|Account For Which Logon Failed):[ \t]*\r?$", message)
        account = re.search(r"(?im)^[ \t]*Account Name:[ \t]*([^\r\n]+)", message[target.end():]) if target else None
        address = re.search(r"(?im)^[ \t]*Source Network Address:[ \t]*(\S+)", message)
        yield _event(
            fields.get("eventid") or fields.get("id", ""),
            fields.get("dateandtime") or fields.get("timecreated") or fields.get("timestamp"),
            fields.get("computer") or fields.get("machinename"),
            fields.get("source") or fields.get("providername", ""),
            fields.get("logname") or fields.get("channel", ""), fields.get("processid"),
            fields.get("targetusername") or (account[1].strip() if account else fields.get("username")),
            fields.get("ipaddress") or fields.get("sourceip") or (address[1] if address else None),
            message, json.dumps(row, ensure_ascii=False)
        )


def evtx_records(data):
    if (not isinstance(data, bytes) or len(data) < 4096 + 65536
            or not data.startswith(b"ElfFile\0")):
        raise ValueError("Invalid or truncated EVTX file. Export the log again in Event Viewer.")
    with TemporaryDirectory() as folder:
        path = Path(folder) / "events.evtx"
        path.write_bytes(data)
        try:
            from Evtx.Evtx import Evtx
        except ImportError as exc:
            raise ValueError("Install python-evtx or upload an XML export instead.") from exc
        try:
            with Evtx(str(path)) as log:
                for record in log.records():
                    yield from xml_records(record.xml())
        except Exception as exc:
            # The EVTX library raises several low-level errors for damaged files.
            raise ValueError("Cannot read EVTX. Try a new export or XML.") from exc


def parse_log(data, filename="", year=None, day_first=False):
    """Return (events, skipped_records) for one upload or CLI input."""
    suffix = Path(filename).suffix.lower()
    if suffix == ".evtx" or (isinstance(data, bytes) and data.startswith(b"ElfFile\0")):
        records = evtx_records(data)
    else:
        text = data if isinstance(data, str) else _decode(data)
        text = text.lstrip("\ufeff \t\r\n")
        if suffix == ".xml" or re.match(r"<[?a-zA-Z!]", text):
            records = xml_records(text)
        elif suffix == ".csv" or re.match(r'(?i)"?(level|keywords|date and time|timecreated|event ?id)"?,', text):
            records = csv_records(io.StringIO(text, newline=""))
        else:
            records = (line.strip() for line in io.StringIO(text) if line.strip())

    events, skipped = [], 0
    try:
        for record in records:
            try:
                if isinstance(record, str):
                    event = _linux(record, year)
                else:
                    event = record
                    if event:
                        event["timestamp"] = _time(event["timestamp"], day_first=day_first)
                        event["source_ip"] = _ip(event["source_ip"])
            except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
                event = None
            if event:
                events.append(event)
            else:
                skipped += 1
    except csv.Error as exc:
        raise ValueError(f"Cannot read the CSV file ({exc}).") from exc
    return events, skipped
