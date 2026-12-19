
#!/opt/nustech-logserver/venv/bin/python

import configparser
import logging
import re
import signal
import sys
import time
from datetime import datetime, timedelta, timezone

import psycopg
import routeros_api
from cryptography.fernet import Fernet


BASE = "/opt/nustech-logserver"
CONFIG = f"{BASE}/config/router.ini"
SECURITY_CONFIG = "/etc/nustech-logserver/security.ini"
POLL_INTERVAL = 60
COLLECTOR_NAME = "pppoe_sessions"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[
        logging.FileHandler(f"{BASE}/logs/pppoe_collector.log"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("pppoe_collector")
running = True


def stop_handler(signum, frame):
    global running
    running = False


signal.signal(signal.SIGTERM, stop_handler)
signal.signal(signal.SIGINT, stop_handler)


def load_config():
    config = configparser.ConfigParser()
    if not config.read(CONFIG):
        raise RuntimeError("Configuration file not found")
    return config


def parse_uptime(value):
    if not value:
        raise ValueError("Router did not provide session uptime")

    units = {
        "w": 604800,
        "d": 86400,
        "h": 3600,
        "m": 60,
        "s": 1,
    }

    matches = re.findall(r"(\d+)([wdhms])", str(value))
    if not matches:
        raise ValueError(f"Unrecognized uptime format: {value}")

    seconds = sum(int(number) * units[unit] for number, unit in matches)
    return timedelta(seconds=seconds)


def connect_router(router_config):
    return routeros_api.RouterOsApiPool(
        host=router_config["host"],
        username=router_config["username"],
        password=router_config["password"],
        port=int(router_config.get("port", 8728)),
        use_ssl=str(router_config.get("use_ssl", "false")).lower()
            in ("true", "yes", "1", "on"),
        plaintext_login=str(
            router_config.get("plaintext_login", "true")
        ).lower() in ("true", "yes", "1", "on"),
    )


def get_router_credentials(conn, router_id, fallback_config):
    """Use dashboard-managed encrypted credentials; fall back to legacy global credentials."""
    row = conn.execute(
        """
        SELECT api_username, encrypted_password
        FROM router_api_credentials
        WHERE router_id = %s
        """,
        (router_id,),
    ).fetchone()

    if not row:
        return dict(fallback_config)

    security = configparser.ConfigParser(interpolation=None)
    if not security.read(SECURITY_CONFIG):
        raise RuntimeError("Security configuration unavailable for router credentials")

    fernet = Fernet(security["security"]["fernet_key"].encode())
    return {
        "username": row[0],
        "password": fernet.decrypt(bytes(row[1])).decode(),
    }


def connect_database(db_config):
    return psycopg.connect(
        host=db_config["host"],
        port=db_config.getint("port"),
        dbname=db_config["dbname"],
        user=db_config["user"],
        sslmode=db_config.get("sslmode", "require"),
        passfile=db_config["passfile"],
        connect_timeout=10,
	autocommit=True,
    )


def get_active_sessions(api):
    resource = api.get_resource("/ppp/active")
    rows = resource.get()

    sessions = []
    for row in rows:
        username = row.get("name")
        session_id = row.get("session-id")
        uptime = row.get("uptime")

        if not username or not session_id:
            log.warning("Skipping session without username or session ID")
            continue

        try:
            started_at = datetime.now(timezone.utc) - parse_uptime(uptime)
        except ValueError as exc:
            log.warning("Skipping %s: %s", username, exc)
            continue

        radius_value = str(row.get("radius", "")).lower()
        auth_source = (
            "radius" if radius_value in ("true", "yes", "1") else "local"
        )

        sessions.append({
            "username": username,
            "mac": row.get("caller-id") or None,
            "ip": row.get("address") or None,
            "session_id": session_id,
            "started_at": started_at,
            "authentication_source": auth_source,
        })

    return sessions


def synchronize(conn, router_id, sessions):
    now = datetime.now(timezone.utc)

    with conn.transaction():
        with conn.cursor() as cur:
            # Ensure every active username exists.
            for session in sessions:
                cur.execute(
                    """
                    INSERT INTO pppoe_users (username, last_seen)
                    VALUES (%s, %s)
                    ON CONFLICT (username)
                    DO UPDATE SET last_seen = EXCLUDED.last_seen
                    """,
                    (session["username"], now),
                )

            # Insert or refresh active sessions.
            for session in sessions:
                address = session.get("ip") or None
                ipv4 = None
                ipv6 = None

                if address:
                    import ipaddress
                    parsed_ip = ipaddress.ip_address(address)
                    if parsed_ip.version == 4:
                        ipv4 = str(parsed_ip)
                    else:
                        ipv6 = str(parsed_ip)

                cur.execute(
                    """
                    INSERT INTO pppoe_sessions (
                        router_id,
                        user_id,
                        username,
                        mac_address,
                        assigned_ip,
                        assigned_ipv4,
                        assigned_ipv6,
                        external_session_id,
                        authentication_source,
                        started_at
                    )
                    SELECT
                        %s, u.id, %s, %s, %s, %s, %s, %s, %s, %s
                    FROM pppoe_users u
                    WHERE u.username = %s
                    ON CONFLICT (router_id, external_session_id)
                    WHERE ended_at IS NULL
                      AND external_session_id IS NOT NULL
                    DO UPDATE SET
                        user_id = EXCLUDED.user_id,
                        username = EXCLUDED.username,
                        mac_address = EXCLUDED.mac_address,
                        assigned_ip = EXCLUDED.assigned_ip,
                        assigned_ipv4 = EXCLUDED.assigned_ipv4,
                        assigned_ipv6 = EXCLUDED.assigned_ipv6,
                        authentication_source =
                            EXCLUDED.authentication_source
                    """,
                    (
                        router_id,
                        session["username"],
                        session["mac"],
                        address,
                        ipv4,
                        ipv6,
                        session["session_id"],
                        session["authentication_source"],
                        session["started_at"],
                        session["username"],
                    ),
                )

            # Close sessions missing from a successful complete poll.
            active_ids = [s["session_id"] for s in sessions]

            if active_ids:
                cur.execute(
                    """
                    UPDATE pppoe_sessions
                    SET ended_at = %s
                    WHERE router_id = %s
                      AND ended_at IS NULL
                      AND external_session_id IS NOT NULL
                      AND NOT (external_session_id = ANY(%s))
                    """,
                    (now, router_id, active_ids),
                )
            else:
                cur.execute(
                    """
                    UPDATE pppoe_sessions
                    SET ended_at = %s
                    WHERE router_id = %s
                      AND ended_at IS NULL
                      AND external_session_id IS NOT NULL
                    """,
                    (now, router_id),
                )

            cur.execute(
                """
                INSERT INTO collection_status (
                    router_id, collector_name, last_success,
                    last_error, status, updated_at
                )
                VALUES (%s, %s, %s, NULL, 'SUCCESS', %s)
                ON CONFLICT (router_id, collector_name)
                DO UPDATE SET
                    last_success = EXCLUDED.last_success,
                    last_error = NULL,
                    status = 'SUCCESS',
                    updated_at = EXCLUDED.updated_at
                """,
                (router_id, COLLECTOR_NAME, now, now),
            )

    return len(sessions)

def record_failure(conn, router_id, error):
    now = datetime.now(timezone.utc)

    try:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO collection_status (
                        router_id, collector_name, last_error,
                        status, updated_at
                    )
                    VALUES (%s, %s, %s, 'ERROR', %s)
                    ON CONFLICT (router_id, collector_name)
                    DO UPDATE SET
                        last_error = EXCLUDED.last_error,
                        status = 'ERROR',
                        updated_at = EXCLUDED.updated_at
                    """,
                    (router_id, COLLECTOR_NAME, str(error)[:2000], now),
                )
    except Exception:
        log.exception("Could not update collection status")


def run():
    config = load_config()
    router_config = dict(config["router"])
    db_config = config["database"]

    log.info("Multi-router PPPoE collector starting")

    while running:
        conn = None

        try:
            conn = connect_database(db_config)

            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, name, host(management_ip), api_port
                    FROM routers
                    WHERE enabled = TRUE
                      AND pppoe_enabled = TRUE
                    ORDER BY id
                    """
                )
                routers = cur.fetchall()

            if not routers:
                log.warning("No enabled PPPoE routers found")

            for router_id, router_name, router_host, router_port in routers:
                pool = None

                try:
                    current_router = dict(router_config)
                    current_router.update(get_router_credentials(conn, router_id, router_config))
                    current_router["host"] = router_host
                    current_router["port"] = str(router_port)

                    log.info(
                        "Polling router %s (%s:%s)",
                        router_name, router_host, router_port
                    )

                    pool = connect_router(current_router)
                    api = pool.get_api()

                    # Reconcile only after a complete successful API read.
                    sessions = get_active_sessions(api)
                    count = synchronize(conn, router_id, sessions)

                    log.info(
                        "SUCCESS: %s synchronized %d active PPPoE sessions",
                        router_name, count
                    )

                except Exception as exc:
                    log.exception("Collection failed for router %s", router_name)
                    record_failure(conn, router_id, exc)

                finally:
                    if pool is not None:
                        try:
                            pool.disconnect()
                        except Exception:
                            log.warning(
                                "Could not disconnect from router %s",
                                router_name
                            )

        except Exception:
            log.exception("PPPoE collection cycle failed")

        finally:
            if conn is not None:
                conn.close()

        for _ in range(POLL_INTERVAL):
            if not running:
                break
            time.sleep(1)

    log.info("PPPoE collector stopped")

if __name__ == "__main__":
    run()
