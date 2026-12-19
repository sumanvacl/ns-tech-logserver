import configparser
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

CONFIG = Path("/etc/nustech-logserver/security.ini")


def get_admin_connection():
    config = configparser.ConfigParser(interpolation=None)

    if not config.read(CONFIG):
        raise RuntimeError("Secure application configuration not found")

    db = config["database"]

    return psycopg.connect(
        host=db["host"],
        port=db.getint("port"),
        dbname=db["dbname"],
        user="nustech_admin",
        password=db["password"],
        sslmode=db.get("sslmode", "require"),
        connect_timeout=10,
        autocommit=True,
        row_factory=dict_row,
    )
