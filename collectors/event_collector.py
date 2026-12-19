import configparser
import logging
import re
import signal
import sys
import time
from datetime import datetime
from pathlib import Path

import psycopg

BASE = Path("/opt/nustech-logserver")
CONFIG = BASE / "config/router.ini"
POLL_INTERVAL = 2
BATCH_SIZE = 1000

LOG_BASE = Path("/var/log/mikrotik")


def discover_sources(conn):
    """Build sources from enabled router records; no router IDs/IPs are hard-coded."""
    rows = conn.execute("""
        SELECT id, host(syslog_source_ip) AS source_ip
        FROM routers
        WHERE enabled = TRUE
          AND deleted_at IS NULL
          AND syslog_source_ip IS NOT NULL
        ORDER BY id
    """).fetchall()
    return {
        LOG_BASE / source_ip / "router.log": {
            "router_id": router_id,
            "source_ip": source_ip,
        }
        for router_id, source_ip in rows
    }

STOP = False
LINE_RE = re.compile(r"^(\S+)\s+(\S+)\s+(.*)$")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("router-events")


def stop_handler(signum, frame):
    global STOP
    STOP = True


def connect_db():
    config = configparser.ConfigParser()
    if not config.read(CONFIG):
        raise RuntimeError("Cannot read router.ini")
    db = config["database"]
    return psycopg.connect(
        host=db["host"],
        port=db.getint("port"),
        dbname=db["dbname"],
        user=db["user"],
        sslmode=db.get("sslmode", "require"),
        passfile=db["passfile"],
        connect_timeout=10,
        autocommit=False,
    )


def parse_event(raw, source_ip):
    line = raw.rstrip("\r\n")
    match = LINE_RE.match(line)
    if not match:
        return None

    timestamp, hostname, content = match.groups()
    try:
        event_time = datetime.fromisoformat(timestamp)
    except ValueError:
        return None

    ignored = (
        "nustech-tcp-fin", "nustech-traffic",
        # Existing routers may continue emitting their legacy tag until updated.
        "stargate-tcp-fin", "stargate-traffic",
        "prerouting", "lcp", "echoreq", "echorep",
        "echo request", "echo reply", "keepalive",
    )
    if any(word in content.lower() for word in ignored):
        return None

    # BM-DR format: username logged in/logged out without topics.
    account = re.match(
        r"^(\S+)\s+logged (in|out),?\s*(.*)$",
        content,
        re.I,
    )
    if account:
        username, action, details = account.groups()
        category = "PPPoE Login" if action.lower() == "in" else "PPPoE Logout"
        return (
            event_time, "pppoe", "info", category,
            f"{username} logged {action.lower()}"
            + (f", {details}" if details else ""),
            source_ip, line,
        )

    # BM-DR session format: <pppoe-username>: authenticated/connected/etc.
    session = re.match(
        r"^<pppoe-([^>]+)>:\s*(.*)$",
        content,
        re.I,
    )
    if session:
        username, detail = session.groups()
        lower_detail = detail.lower()

        if "authenticated" in lower_detail:
            category = "PPPoE Authentication"
            severity = "info"
        elif "disconnected" in lower_detail:
            category = "PPPoE Disconnected"
            severity = "info"
        elif "connected" in lower_detail:
            category = "PPPoE Connected"
            severity = "info"
        elif "terminating" in lower_detail:
            category = "PPPoE Terminating"
            severity = "warning"
            if "could not add queue" in lower_detail:
                severity = "error"
        else:
            return None

        return (
            event_time, "pppoe", severity, category,
            f"{username}: {detail.split(':', 1)[-1].strip()}", source_ip, line,
        )

    # BM-DR format: untagged PPPoE connection-established message.
    if content.lower().startswith("pppoe connection established "):
        return (
            event_time, "pppoe", "info", "PPPoE Connection",
            content, source_ip, line,
        )

    # RouterOS topic-based message.
    topic_match = re.match(
        r"^([a-zA-Z0-9_-]+(?:,[a-zA-Z0-9_-]+)*)\s+(.*)$",
        content,
    )
    if not topic_match:
        return None

    topic, message = topic_match.groups()
    topics = [part.lower() for part in topic.split(",")]
    lower = message.lower()

    if not any(t in topics for t in (
        "pppoe", "ppp", "interface", "system", "account",
        "critical", "error", "warning", "login", "config",
    )):
        return None

    if "critical" in topics or "error" in topics:
        severity = "error"
    elif "warning" in topics:
        severity = "warning"
    else:
        severity = "info"

    facility = topics[0][:50]
    category = topic[:150]

    # Identify PPPoE account and session events.
    if "pppoe" in topics or "ppp" in topics or "account" in topics:
        session = re.search(r"<pppoe-([^>]+)>:", message, re.I)
        username = session.group(1) if session else None

        if "logged in" in lower:
            category = "PPPoE Login"
        elif "logged out" in lower:
            category = "PPPoE Logout"
        elif "authenticated" in lower:
            category = "PPPoE Authentication"
        elif "connected" in lower:
            category = "PPPoE Connected"
        elif "disconnected" in lower:
            category = "PPPoE Disconnected"
        elif "terminating" in lower:
            category = "PPPoE Terminating"
        elif "connection established" in lower:
            category = "PPPoE Connection"

        if username and not lower.startswith("pppoe-"):
            message = f"{username}: {message}"

    return (
        event_time,
        facility,
        severity,
        category,
        message,
        source_ip,
        line,
    )

def discover_files(active_path):
    # Older numbered rotations first, then newer rotations, then active.
    rotated = list(active_path.parent.glob(active_path.name + ".*"))

    def rotation_number(path):
        suffix = path.name[len(active_path.name) + 1:]
        return int(suffix) if suffix.isdigit() else -1

    rotated = [p for p in rotated if rotation_number(p) >= 1]
    rotated.sort(key=rotation_number, reverse=True)

    return rotated + ([active_path] if active_path.exists() else [])


def process_file(conn, path, source, initial_file):
    try:
        with path.open("rb") as handle:
            stat = __import__("os").fstat(handle.fileno())
            device, inode = stat.st_dev, stat.st_ino

            with conn.transaction():
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT offset_bytes
                    FROM router_event_file_state
                    WHERE file_device = %s AND file_inode = %s
                    FOR UPDATE
                    """,
                    (device, inode),
                )
                row = cur.fetchone()

                if row is None:
                    if initial_file:
                        offset = stat.st_size
                        log.info("Initial EOF checkpoint; skipping history: %s", path)
                    else:
                        offset = 0
                        log.info("New/rotated file; reading from start: %s", path)
                else:
                    offset = row[0]
                    if stat.st_size < offset:
                        log.warning("File truncated; resetting offset: %s", path)
                        offset = 0

                handle.seek(offset)
                inserted = 0
                lines = 0

                while lines < BATCH_SIZE:
                    raw_bytes = handle.readline()
                    if not raw_bytes:
                        break

                    # Do not checkpoint a partial final line.
                    if not raw_bytes.endswith(b"\n"):
                        handle.seek(-len(raw_bytes), 1)
                        break

                    new_offset = handle.tell()
                    raw = raw_bytes.decode("utf-8", errors="replace")
                    event = parse_event(raw, source["source_ip"])

                    if event:
                        cur.execute(
                            """
                            INSERT INTO router_events
                                (router_id, event_time, facility, severity,
                                 topic, message, source_ip, raw_message)
                            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                            """,
                            (source["router_id"], *event),
                        )
                        inserted += 1

                    offset = new_offset
                    lines += 1

                cur.execute(
                    """
                    INSERT INTO router_event_file_state
                        (file_device, file_inode, router_id, source_ip,
                         file_path, offset_bytes)
                    VALUES (%s,%s,%s,%s,%s,%s)
                    ON CONFLICT (file_device,file_inode) DO UPDATE SET
                        file_path = EXCLUDED.file_path,
                        offset_bytes = EXCLUDED.offset_bytes,
                        updated_at = now()
                    """,
                    (
                        device, inode, source["router_id"],
                        source["source_ip"], str(path), offset,
                    ),
                )

            if inserted:
                log.info("%s: inserted %d events", path.name, inserted)

            return lines == BATCH_SIZE

    except FileNotFoundError:
        return False



def initialize_sources():
    """Create EOF checkpoints without importing historical events."""
    with connect_db() as conn:
        for active_path, source in discover_sources(conn).items():
            try:
                with active_path.open("rb") as handle:
                    stat = __import__("os").fstat(handle.fileno())

                    with conn.transaction():
                        cur = conn.cursor()
                        cur.execute(
                            """
                            INSERT INTO router_event_file_state
                                (file_device, file_inode, router_id,
                                 source_ip, file_path, offset_bytes)
                            VALUES (%s, %s, %s, %s, %s, %s)
                            ON CONFLICT (file_device, file_inode)
                            DO NOTHING
                            RETURNING offset_bytes
                            """,
                            (
                                stat.st_dev, stat.st_ino,
                                source["router_id"], source["source_ip"],
                                str(active_path), stat.st_size,
                            ),
                        )
                        result = cur.fetchone()

                    if result:
                        log.info(
                            "Initialized %s at EOF: %d bytes",
                            active_path, result[0],
                        )
                    else:
                        log.info(
                            "Checkpoint already exists; unchanged: %s",
                            active_path,
                        )

            except FileNotFoundError:
                log.error("Log file not found: %s", active_path)

    log.info("Initialization completed; no events were imported.")

def main():
    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    log.info("Router event collector starting")

    # First initialization starts each discovered active file at EOF to avoid importing history.
    initialized = set()

    while not STOP:
        try:
            with connect_db() as conn:
                sources = discover_sources(conn)
                for active_path, source in sources.items():
                    if STOP:
                        break

                    files = discover_files(active_path)
                    for path in files:
                        if STOP:
                            break

                        key = str(active_path)
                        initial_file = (
                            path == active_path and key not in initialized
                        )

                        more = process_file(
                            conn, path, source, initial_file
                        )

                        if initial_file:
                            initialized.add(key)

                        if more:
                            break

        except Exception:
            log.exception("Collector cycle failed")

        if not STOP:
            time.sleep(POLL_INTERVAL)

    log.info("Router event collector stopped")


if __name__ == "__main__":
    if "--initialize" in sys.argv:
        initialize_sources()
    else:
        main()
