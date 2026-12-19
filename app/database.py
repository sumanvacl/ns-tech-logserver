import configparser
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

BASE = Path("/opt/nustech-logserver")
CONFIG = BASE / "config/router.ini"


def get_connection():
    config = configparser.ConfigParser()

    if not config.read(CONFIG):
        raise RuntimeError("Database configuration not found")

    db = config["database"]

    conn = psycopg.connect(
        host=db["host"],
        port=db.getint("port"),
        dbname=db["dbname"],
        user=db["user"],
        sslmode=db.get("sslmode", "require"),
        passfile=db["passfile"],
        connect_timeout=10,
        autocommit=True,
        row_factory=dict_row,
    )

    # Protect the database from accidental writes by the web application.
    conn.execute("SET default_transaction_read_only = on")

    return conn
