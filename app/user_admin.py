from fastapi import APIRouter, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.admin_database import get_admin_connection
from app.auth import require_admin, valid_csrf
from app.security import hash_password

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


def users_page(request, error=None, result=None, status_code=200):
    with get_admin_connection() as conn:
        users = conn.execute("""
            SELECT id, username, role, is_active, created_at, last_login
            FROM dashboard_users
            ORDER BY id
        """).fetchall()

        routers = conn.execute("""
            SELECT id, name, management_ip::text AS management_ip
            FROM routers
            WHERE deleted_at IS NULL
            ORDER BY name
        """).fetchall()

        assignments = conn.execute("""
            SELECT
                ura.user_id, ura.router_id, ura.access_role,
                r.name AS router_name
            FROM user_router_access ura
            JOIN routers r ON r.id = ura.router_id
            WHERE r.deleted_at IS NULL
            ORDER BY ura.user_id, r.name
        """).fetchall()

    assigned = {}
    assignment_roles = {}
    for item in assignments:
        assigned.setdefault(item["user_id"], []).append(item)
        assignment_roles.setdefault(item["user_id"], {})[item["router_id"]] = item["access_role"]

    return templates.TemplateResponse(
        request=request,
        name="users.html",
        context={
            "user": request.session["user"],
            "csrf_token": request.session["csrf_token"],
            "users": users,
            "routers": routers,
            "assignments": assigned,
            "assignment_roles": assignment_roles,
            "error": error,
            "result": result,
        },
        status_code=status_code,
    )


def check_csrf(request, token):
    if not valid_csrf(request, token):
        raise ValueError("Invalid or expired form token. Reload the page.")


ROUTER_ROLES = {"admin", "operator", "viewer"}


def parse_router_assignments(values, legacy_router_ids=None):
    """Parse repeated router_id:role form fields without losing per-router roles."""
    assignments = {}
    for value in values or []:
        try:
            router_id_text, access_role = value.split(":", 1)
            router_id = int(router_id_text)
        except (AttributeError, TypeError, ValueError):
            raise ValueError("Invalid router assignment.")

        access_role = access_role.strip().lower()
        if router_id < 1:
            raise ValueError("Invalid router assignment.")
        if access_role == "none":
            continue
        if access_role not in ROUTER_ROLES:
            raise ValueError("Invalid router role.")
        if router_id in assignments:
            raise ValueError("A router may only be assigned once per user.")
        assignments[router_id] = access_role

    # Compatibility with the previous checkbox form during a rolling deployment.
    if not values and legacy_router_ids:
        for router_id in legacy_router_ids:
            assignments[int(router_id)] = "viewer"

    return assignments


def validate_assignments(conn, assignments):
    ids = sorted(assignments)
    if not ids:
        return {}

    rows = conn.execute("""
        SELECT id
        FROM routers
        WHERE id = ANY(%s)
          AND deleted_at IS NULL
    """, (ids,)).fetchall()

    valid_ids = {row["id"] for row in rows}
    if valid_ids != set(ids):
        raise ValueError("One or more selected routers are invalid or deleted.")

    return assignments


def ensure_another_active_admin(conn, user_id):
    row = conn.execute("""
        SELECT COUNT(*) AS total
        FROM dashboard_users
        WHERE role = 'admin'
          AND is_active = TRUE
          AND id <> %s
    """, (user_id,)).fetchone()

    if row["total"] < 1:
        raise ValueError(
            "This operation is not allowed because it would leave no active administrator."
        )


@router.get("/admin/users", response_class=HTMLResponse)
def users_page_route(request: Request):
    require_admin(request)
    return users_page(request)


@router.post("/admin/users/create", response_class=HTMLResponse)
def create_user(
    request: Request,
    csrf_token: str = Form(...),
    username: str = Form(...),
    password: str = Form(...),
    role: str = Form("user"),
    router_assignments: list[str] = Form([]),
    router_ids: list[int] = Form([]),
):
    require_admin(request)

    try:
        check_csrf(request, csrf_token)

        username = username.strip()
        if not username or len(username) > 100:
            raise ValueError("Username must contain 1–100 characters.")

        if role not in ("admin", "user"):
            raise ValueError("Invalid user role.")

        password_hash = hash_password(password)

        with get_admin_connection() as conn:
            existing = conn.execute("""
                SELECT id FROM dashboard_users
                WHERE LOWER(username) = LOWER(%s)
            """, (username,)).fetchone()

            if existing:
                raise ValueError("That username already exists.")

            selected = validate_assignments(
                conn,
                parse_router_assignments(router_assignments, router_ids),
            )

            with conn.transaction():
                new_user = conn.execute("""
                    INSERT INTO dashboard_users
                        (username, password_hash, role, is_active)
                    VALUES (%s, %s, %s, TRUE)
                    RETURNING id
                """, (username, password_hash, role)).fetchone()

                for router_id, access_role in selected.items():
                    conn.execute("""
                        INSERT INTO user_router_access
                            (user_id, router_id, access_role)
                        VALUES (%s, %s, %s)
                    """, (new_user["id"], router_id, access_role))

        return RedirectResponse("/admin/users", status_code=303)

    except ValueError as exc:
        return users_page(request, error=str(exc), status_code=400)


@router.post("/admin/users/{user_id}/update", response_class=HTMLResponse)
def update_user(
    user_id: int,
    request: Request,
    csrf_token: str = Form(...),
    username: str = Form(...),
    role: str = Form(...),
    password: str = Form(""),
    router_assignments: list[str] = Form([]),
    router_ids: list[int] = Form([]),
):
    require_admin(request)

    try:
        check_csrf(request, csrf_token)

        username = username.strip()
        if not username or len(username) > 100:
            raise ValueError("Username must contain 1–100 characters.")

        if role not in ("admin", "user"):
            raise ValueError("Invalid user role.")

        with get_admin_connection() as conn:
            current = conn.execute("""
                SELECT id, role, is_active
                FROM dashboard_users
                WHERE id = %s
            """, (user_id,)).fetchone()

            if not current:
                raise ValueError("User not found.")

            duplicate = conn.execute("""
                SELECT id FROM dashboard_users
                WHERE LOWER(username) = LOWER(%s)
                  AND id <> %s
            """, (username, user_id)).fetchone()

            if duplicate:
                raise ValueError("That username already exists.")

            if current["role"] == "admin" and current["is_active"] and role != "admin":
                ensure_another_active_admin(conn, user_id)

            selected = validate_assignments(
                conn,
                parse_router_assignments(router_assignments, router_ids),
            )

            with conn.transaction():
                if password:
                    password_hash = hash_password(password)
                    conn.execute("""
                        UPDATE dashboard_users
                        SET username = %s, role = %s,
                            password_hash = %s, updated_at = NOW()
                        WHERE id = %s
                    """, (username, role, password_hash, user_id))
                else:
                    conn.execute("""
                        UPDATE dashboard_users
                        SET username = %s, role = %s, updated_at = NOW()
                        WHERE id = %s
                    """, (username, role, user_id))

                # Replace only this user's assignments; preserve every other user's access.
                conn.execute("""
                    DELETE FROM user_router_access WHERE user_id = %s
                """, (user_id,))

                for router_id, access_role in selected.items():
                    conn.execute("""
                        INSERT INTO user_router_access
                            (user_id, router_id, access_role)
                        VALUES (%s, %s, %s)
                    """, (user_id, router_id, access_role))

        return RedirectResponse("/admin/users", status_code=303)

    except ValueError as exc:
        return users_page(request, error=str(exc), status_code=400)


@router.post("/admin/users/{user_id}/toggle")
def toggle_user(
    user_id: int,
    request: Request,
    csrf_token: str = Form(...),
):
    require_admin(request)

    try:
        check_csrf(request, csrf_token)

        with get_admin_connection() as conn:
            target = conn.execute("""
                SELECT id, role, is_active
                FROM dashboard_users
                WHERE id = %s
            """, (user_id,)).fetchone()

            if not target:
                raise ValueError("User not found.")

            if target["is_active"] and target["role"] == "admin":
                ensure_another_active_admin(conn, user_id)

            conn.execute("""
                UPDATE dashboard_users
                SET is_active = NOT is_active,
                    updated_at = NOW()
                WHERE id = %s
            """, (user_id,))

        return RedirectResponse("/admin/users", status_code=303)

    except ValueError as exc:
        return users_page(request, error=str(exc), status_code=400)
