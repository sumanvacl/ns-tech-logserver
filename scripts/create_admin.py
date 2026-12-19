import getpass
import re
import sys

from app.admin_database import get_admin_connection
from app.security import hash_password

username = input("Admin username: ").strip()

if not re.fullmatch(r"[A-Za-z0-9_.-]{3,100}", username):
    sys.exit("Invalid username. Use 3-100 letters, numbers, dots, underscores or hyphens.")

password = getpass.getpass("Admin password (minimum 12 characters): ")
confirm = getpass.getpass("Confirm password: ")

if password != confirm:
    sys.exit("Passwords do not match.")

try:
    password_hash = hash_password(password)
except ValueError as exc:
    sys.exit(str(exc))

with get_admin_connection() as conn:
    existing = conn.execute("""
        SELECT COUNT(*) AS total
        FROM dashboard_users
        WHERE role = 'admin'
    """).fetchone()["total"]

    if existing:
        sys.exit("An Admin already exists. Bootstrap is disabled.")

    conn.execute("""
        INSERT INTO dashboard_users
            (username, password_hash, role, is_active)
        VALUES (%s, %s, 'admin', TRUE)
    """, (username, password_hash))

print("First Admin account created successfully.")
