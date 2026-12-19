import configparser
import secrets
from pathlib import Path

from fastapi import HTTPException, Request
from app.admin_database import get_admin_connection
from app.security import verify_password

CONFIG = Path("/etc/nustech-logserver/security.ini")


def get_session_secret():
    config = configparser.ConfigParser(interpolation=None)
    if not config.read(CONFIG):
        raise RuntimeError("Security configuration unavailable")
    return config["security"]["session_secret"]


def authenticate(username, password):
    with get_admin_connection() as conn:
        user = conn.execute("""
            SELECT id, username, password_hash, role
            FROM dashboard_users
            WHERE LOWER(username) = LOWER(%s)
              AND is_active = TRUE
        """, (username.strip(),)).fetchone()

        if not user or not verify_password(password, user["password_hash"]):
            return None

        conn.execute("""
            UPDATE dashboard_users
            SET last_login = NOW(), updated_at = NOW()
            WHERE id = %s
        """, (user["id"],))

        return {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
        }


def require_user(request: Request):
    user = request.session.get("user")

    if not user:
        raise HTTPException(status_code=401, detail="Login required")

    with get_admin_connection() as conn:
        active = conn.execute("""
            SELECT is_active, role
            FROM dashboard_users
            WHERE id = %s
        """, (user["id"],)).fetchone()

    if not active or not active["is_active"]:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Account unavailable")

    user["role"] = active["role"]
    return user


def require_admin(request: Request):
    user = require_user(request)

    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required")

    return user


def valid_csrf(request: Request, token: str):
    expected = request.session.get("csrf_token", "")
    return bool(expected and token and secrets.compare_digest(expected, token))
