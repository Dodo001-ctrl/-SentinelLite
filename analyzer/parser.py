
import re
import ipaddress
from datetime import datetime


# Extract the common Linux syslog fields
PREFIX_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<hostname>\S+)"
    r"\s+(?P<process>[A-Za-z0-9_.@/-]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

# SSH authentication event patterns
FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?"
    r"(?P<username>\S+) from (?P<ip>\S+)"
)

SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for "
    r"(?P<username>\S+) from (?P<ip>\S+)"
)

INVALID_USER_PATTERN = re.compile(
    r"Invalid user (?P<username>\S+) from (?P<ip>\S+)"
)


def parse_auth_log_line(line, year=None):

    line = line.strip()

    if not line:
        return None

    prefix = PREFIX_PATTERN.match(line)

    if not prefix:
        return None

    try:
        log_year = year or datetime.now().year

        timestamp = datetime.strptime(
            f"{log_year} {prefix.group('timestamp')}",
            "%Y %b %d %H:%M:%S"
        )

    except ValueError:
        return None

    message = prefix.group("message")

    event_patterns = [
        ("failed_login", FAILED_PATTERN),
        ("successful_login", SUCCESS_PATTERN),
        ("invalid_user", INVALID_USER_PATTERN)
    ]

    for event_type, pattern in event_patterns:

        match = pattern.search(message)

        if match:
            username = match.group("username")
            source_ip = match.group("ip")

            try:
                ipaddress.ip_address(source_ip)
            except ValueError:
                return None

            return {
                "timestamp": timestamp,
                "hostname": prefix.group("hostname"),
                "process": prefix.group("process"),
                "pid": prefix.group("pid"),
                "event_type": event_type,
                "username": username,
                "source_ip": source_ip,
                "raw_line": line
            }

    return None
