#!/opt/nustech-logserver/venv/bin/python

import configparser
import ipaddress
import logging
import re
import time
from pathlib import Path

import psycopg

BASE = Path("/opt/nustech-logserver")
CONFIG_FILE = BASE / "config/router.ini"

COLLECTOR_NAME = "mikrotik_traffic"
POLL_INTERVAL = 2
MAX_LINES_PER_BATCH = 2000
LOG_BASE = Path("/var/log/mikrotik")

# Accept the new NUSTECH tags and legacy STARGATE tags already deployed
# on routers. Do not require a router-side logging-rule change during upgrade.
TRAFFIC_MARKERS = ("NUSTECH-TRAFFIC", "NUSTECH-TCP-FIN",
                   "STARGATE-TRAFFIC", "STARGATE-TCP-FIN")
USERNAME_RE = re.compile(r"in:<pppoe-([^>]+)>")
MAC_RE = re.compile(r"src-mac\s+([0-9A-Fa-f:]{17})")
PROTOCOL_RE = re.compile(
    r"\bproto\s+([A-Za-z0-9]+)(?:\s+\([^)]*\))?"
)
TUPLE_RE = re.compile(
    r"(?P<src_ip>\[[0-9A-Fa-f:.]+\]|\d{1,3}(?:\.\d{1,3}){3}):(?P<src_port>\d+)->"
    r"(?P<dst_ip>\[[0-9A-Fa-f:.]+\]|\d{1,3}(?:\.\d{1,3}){3}):(?P<dst_port>\d+)"
)
LENGTH_RE = re.compile(r"\blen\s+(\d+)")


NAT_PUBLIC_IP_RE = re.compile(
    r"\bNAT\s*\([^)]*?->"
    r"(?P<public_ip>\[[0-9A-Fa-f:.]+\]|\d{1,3}(?:\.\d{1,3}){3}):\d+\)"
)


def extract_nat_observation(raw_line):
    line = raw_line.decode("utf-8", errors="replace").strip()

    if not any(marker in line for marker in TRAFFIC_MARKERS):
        return None

    match = NAT_PUBLIC_IP_RE.search(line)
    if not match:
        return None

    try:
        public_ip = str(ipaddress.ip_address(match.group("public_ip").strip("[]")))
        timestamp = line.split(None, 1)[0]
        event_time = __import__("datetime").datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )
        return public_ip, event_time
    except (ValueError, TypeError, IndexError):
        return None


def record_nat_observation(conn, router_id, public_ip, event_time):
    conn.execute(
        """
        INSERT INTO router_nat_addresses (
            router_id, public_ip, first_seen, last_seen, observations
        )
        VALUES (%s, %s::inet, %s, %s, 1)
        ON CONFLICT (router_id, public_ip)
        DO UPDATE SET
            first_seen = LEAST(router_nat_addresses.first_seen, EXCLUDED.first_seen),
            last_seen = GREATEST(router_nat_addresses.last_seen, EXCLUDED.last_seen),
            observations = router_nat_addresses.observations + 1
        """,
        (router_id, public_ip, event_time, event_time),
    )


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("nustech-traffic")


def database_connection():
    config = configparser.ConfigParser()

    if not config.read(CONFIG_FILE):
        raise RuntimeError(f"Configuration not found: {CONFIG_FILE}")

    db = config["database"]

    return psycopg.connect(
        host=db["host"],
        port=db.getint("port"),
        dbname=db["dbname"],
        user=db["user"],
        sslmode=db.get("sslmode", "require"),
        passfile=db["passfile"],
        connect_timeout=10,
    )


def get_routers(conn):
    rows = conn.execute(
        """
        SELECT id, name, syslog_source_ip::text
        FROM routers
        WHERE enabled = TRUE
          AND deleted_at IS NULL
          AND pppoe_enabled = TRUE
          AND syslog_source_ip IS NOT NULL
        ORDER BY id
        """
    ).fetchall()

    routers = []

    for router_id, name, source_ip in rows:
        try:
            ip = ipaddress.ip_interface(source_ip).ip
        except ValueError:
            log.error(
                "Router %s (ID %s) has invalid syslog_source_ip: %s",
                name, router_id, source_ip
            )
            continue

        routers.append({
            "id": router_id,
            "name": name,
            "log_file": LOG_BASE / str(ip) / "router.log",
        })

    return routers


def parse_record(raw_line):
    line = raw_line.decode("utf-8", errors="replace").strip()

    # Ignore unrelated log messages.
    if not any(marker in line for marker in TRAFFIC_MARKERS):
        return None

    try:
        timestamp = line.split(None, 1)[0]
        username_match = USERNAME_RE.search(line)
        protocol_match = PROTOCOL_RE.search(line)
        tuple_match = TUPLE_RE.search(line)
        length_match = LENGTH_RE.search(line)

        if not all((username_match, protocol_match, tuple_match, length_match)):
            return None

        event_time = __import__("datetime").datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        data = tuple_match.groupdict()
        source_ip = str(ipaddress.ip_address(data["src_ip"].strip("[]")))
        destination_ip = str(ipaddress.ip_address(data["dst_ip"].strip("[]")))
        source_port = int(data["src_port"])
        destination_port = int(data["dst_port"])
        packet_length = int(length_match.group(1))

        if not (0 <= source_port <= 65535):
            return None
        if not (0 <= destination_port <= 65535):
            return None
        if packet_length < 0:
            return None

        mac_match = MAC_RE.search(line)

        return {
            "event_time": event_time,
            "username": username_match.group(1),
            "mac": mac_match.group(1) if mac_match else None,
            "source_ip": source_ip,
            "source_port": source_port,
            "destination_ip": destination_ip,
            "destination_port": destination_port,
            "protocol": protocol_match.group(1).upper(),
            "packet_length": packet_length,
        }

    except (ValueError, TypeError, IndexError):
        log.warning("Skipping invalid traffic record")
        return None


def get_session(conn, router_id, record):
    return conn.execute(
        """
        SELECT id, mac_address
        FROM pppoe_sessions
        WHERE router_id = %s
          AND username = %s
          AND (
              assigned_ipv4 = %s::inet
              OR assigned_ipv6 = %s::inet
              OR assigned_ip = %s::inet
          )
          AND started_at <= %s
          AND (ended_at IS NULL OR ended_at >= %s)
        ORDER BY started_at DESC
        LIMIT 1
        """,
        (
            router_id,
            record["username"],
            record["source_ip"],
            record["source_ip"],
            record["source_ip"],
            record["event_time"],
            record["event_time"],
        ),
    ).fetchone()


def insert_traffic(conn, router_id, record):
    session = get_session(conn, router_id, record)

    session_id = session[0] if session else None
    session_mac = session[1] if session else None
    mac_address = record["mac"] or session_mac

    conn.execute(
        """
        INSERT INTO traffic_flows (
            router_id,
            session_id,
            pppoe_username,
            mac_address,
            pppoe_ip,
            source_ip,
            source_port,
            destination_ip,
            destination_port,
            protocol,
            packets,
            bytes,
            started_at
        )
        VALUES (
            %s, %s, %s, %s, %s::inet, %s::inet, %s,
            %s::inet, %s, %s, 1, %s, %s
        )
        """,
        (
            router_id,
            session_id,
            record["username"],
            mac_address,
            record["source_ip"],
            record["source_ip"],
            record["source_port"],
            record["destination_ip"],
            record["destination_port"],
            record["protocol"],
            record["packet_length"],
            record["event_time"],
        ),
    )

    return session_id is not None


def process_router(router):
    router_id = router["id"]
    router_name = router["name"]
    log_file_path = router["log_file"]

    if not log_file_path.is_file():
        log.warning(
            "Router %s (ID %s): log file not found: %s",
            router_name, router_id, log_file_path
        )
        return

    try:
        file_stat = log_file_path.stat()

        with database_connection() as conn:
            with conn.transaction():
                checkpoint = conn.execute(
                    """
                    SELECT device_id, inode, file_offset
                    FROM traffic_log_checkpoints
                    WHERE router_id = %s
                      AND collector_name = %s
                      AND file_path = %s
                    FOR UPDATE
                    """,
                    (router_id, COLLECTOR_NAME, str(log_file_path)),
                ).fetchone()

                # First run: start at EOF to avoid importing old records.
                if checkpoint is None:
                    conn.execute(
                        """
                        INSERT INTO traffic_log_checkpoints (
                            router_id, collector_name, file_path,
                            device_id, inode, file_offset
                        )
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        (
                            router_id,
                            COLLECTOR_NAME,
                            str(log_file_path),
                            file_stat.st_dev,
                            file_stat.st_ino,
                            file_stat.st_size,
                        ),
                    )
                    log.info(
                        "Router %s (ID %s): initial checkpoint at EOF (%s bytes)",
                        router_name, router_id, file_stat.st_size
                    )
                    return

                device_id, inode, offset = checkpoint

                if (
                    device_id != file_stat.st_dev
                    or inode != file_stat.st_ino
                    or file_stat.st_size < offset
                ):
                    log.warning(
                        "Router %s (ID %s): log rotation/truncation detected",
                        router_name, router_id
                    )
                    offset = 0

                inserted = 0
                matched = 0
                new_offset = offset

                with log_file_path.open("rb") as log_file:
                    log_file.seek(offset)

                    for _ in range(MAX_LINES_PER_BATCH):
                        line = log_file.readline()

                        if not line:
                            break

                        if not line.endswith(b"\n"):
                            break

                        new_offset += len(line)

                        nat_observation = extract_nat_observation(line)
                        if nat_observation:
                            public_ip, event_time = nat_observation
                            record_nat_observation(
                                conn, router_id, public_ip, event_time
                            )

                        record = parse_record(line)

                        if record is None:
                            continue

                        session_matched = insert_traffic(
                            conn, router_id, record
                        )
                        inserted += 1

                        if session_matched:
                            matched += 1

                conn.execute(
                    """
                    UPDATE traffic_log_checkpoints
                    SET device_id = %s,
                        inode = %s,
                        file_offset = %s,
                        updated_at = NOW()
                    WHERE router_id = %s
                      AND collector_name = %s
                      AND file_path = %s
                    """,
                    (
                        file_stat.st_dev,
                        file_stat.st_ino,
                        new_offset,
                        router_id,
                        COLLECTOR_NAME,
                        str(log_file_path),
                    ),
                )

                if inserted:
                    log.info(
                        "Router %s (ID %s): inserted %s traffic records; "
                        "%s matched PPPoE sessions",
                        router_name, router_id, inserted, matched
                    )

    except Exception:
        log.exception(
            "Traffic collection failed for router %s (ID %s)",
            router_name, router_id
        )


def process_once():
    with database_connection() as conn:
        routers = get_routers(conn)

    for router in routers:
        process_router(router)


def main():
    log.info("Nustech dynamic traffic collector starting")

    while True:
        try:
            process_once()
        except Exception:
            log.exception("Traffic collection cycle failed")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
