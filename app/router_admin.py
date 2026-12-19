import configparser
import ipaddress
from pathlib import Path

from cryptography.fernet import Fernet
from fastapi import APIRouter, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from routeros_api import RouterOsApiPool

from app.admin_database import get_admin_connection
from app.auth import require_admin, valid_csrf

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")

SECURITY_CONFIG = Path("/etc/nustech-logserver/security.ini")


def get_fernet():
    config = configparser.ConfigParser(interpolation=None)
    if not config.read(SECURITY_CONFIG):
        raise RuntimeError("Security configuration unavailable")
    return Fernet(config["security"]["fernet_key"].encode())


def test_router_api(host, username, password, port):
    pool = None
    try:
        pool = RouterOsApiPool(
            host=host, username=username, password=password,
            plaintext_login=True,
            port=int(port), use_ssl=False,
        )
        result = pool.get_api().get_resource("/system/identity").get()
        if not result:
            raise RuntimeError("Router API connected but returned no identity")
        return True, result[0].get("name", "Identity unavailable")
    except Exception as exc:
        return False, str(exc)[:300]
    finally:
        if pool is not None:
            try:
                pool.disconnect()
            except Exception:
                pass


def router_page(request, result=None, error=None, status_code=200):
    with get_admin_connection() as conn:
        routers = conn.execute("""
            SELECT
                r.id, r.name, r.identity,
                r.management_ip::text AS management_ip,
                r.syslog_source_ip::text AS syslog_source_ip,
                r.api_port, r.enabled,
                r.pppoe_enabled, r.static_enabled, r.nat_enabled, r.nat_router_id,
                CASE WHEN r.nat_enabled THEN 'local5' ELSE 'local6' END
                    AS syslog_facility,
                nr.name AS nat_router_name,
                (c.router_id IS NOT NULL) AS credentials_configured,
                c.api_username
            FROM routers r
            LEFT JOIN routers nr ON nr.id = r.nat_router_id
            LEFT JOIN router_api_credentials c ON c.router_id = r.id
            WHERE r.deleted_at IS NULL
            ORDER BY r.id
        """).fetchall()

        nat_routers = conn.execute("""
            SELECT id, name, management_ip::text AS management_ip
            FROM routers
            WHERE deleted_at IS NULL
              AND enabled = TRUE
              AND nat_enabled = TRUE
            ORDER BY id
        """).fetchall()

    return templates.TemplateResponse(
        request=request,
        name="routers.html",
        context={
            "routers": routers,
            "nat_routers": nat_routers,
            "user": request.session["user"],
            "csrf_token": request.session["csrf_token"],
            "result": result,
            "error": error,
        },
        status_code=status_code,
    )


def validate_router(name, host, port):
    name = name.strip()
    if not name or len(name) > 100:
        raise ValueError("Router name must contain 1–100 characters.")
    host = str(ipaddress.ip_address(host.strip()))
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError("API port must be between 1 and 65535.")
    return name, host, port


def validate_syslog_source_ip(value):
    return str(ipaddress.ip_address(value.strip()))


def validate_nat_association(conn, nat_router_id, current_router_id=None):
    if not nat_router_id:
        return None

    row = conn.execute("""
        SELECT id, nat_enabled
        FROM routers
        WHERE id = %s AND deleted_at IS NULL AND enabled = TRUE
    """, (nat_router_id,)).fetchone()

    if not row:
        raise ValueError("Selected NAT router does not exist or is disabled.")

    if not row["nat_enabled"]:
        raise ValueError("Selected router must have NAT enabled first.")

    return row["id"]


@router.get("/admin/routers", response_class=HTMLResponse)
def routers_page(request: Request):
    require_admin(request)
    return router_page(request)


@router.post("/admin/routers/test", response_class=HTMLResponse)
def test_connection(
    request: Request,
    csrf_token: str = Form(...),
    management_ip: str = Form(...),
    api_port: int = Form(...),
    api_username: str = Form(...),
    api_password: str = Form(...),
):
    require_admin(request)
    if not valid_csrf(request, csrf_token):
        return HTMLResponse("Invalid form token.", status_code=403)

    try:
        host = str(ipaddress.ip_address(management_ip.strip()))
        if not 1 <= api_port <= 65535:
            raise ValueError("Invalid API port.")
        if not api_username.strip() or not api_password:
            raise ValueError("API username and password are required.")

        success, detail = test_router_api(
            host, api_username.strip(), api_password, api_port
        )
        if success:
            return router_page(
                request, result=f"Connection successful. Router identity: {detail}"
            )
        return router_page(request, error=f"Connection failed: {detail}")
    except Exception as exc:
        return router_page(request, error=str(exc), status_code=400)


@router.post("/admin/routers/create", response_class=HTMLResponse)
def create_router(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    management_ip: str = Form(...),
    syslog_source_ip: str = Form(...),
    config_type: str = Form(...),
    use_api: bool = Form(False),
    api_port: int = Form(8728),
    api_username: str = Form(""),
    api_password: str = Form(""),
    nat_router_id: str = Form(""),
):
    require_admin(request)
    if not valid_csrf(request, csrf_token):
        return HTMLResponse("Invalid form token.", status_code=403)

    configurations = {
        "ACCESS": (True, False, False),
        "STATIC": (False, True, False),
        "NAT": (False, False, True),
        "ACCESS_NAT": (True, False, True),
        "STATIC_NAT": (False, True, True),
    }

    try:
        name, host, port = validate_router(name, management_ip, api_port)
        source_ip = validate_syslog_source_ip(syslog_source_ip)

        if config_type not in configurations:
            raise ValueError("Select a valid configuration type.")

        if use_api and (not api_username.strip() or not api_password):
            raise ValueError(
                "API username and password are required when Use API is enabled."
            )

        pppoe_enabled, static_enabled, nat_enabled = configurations[config_type]

        with get_admin_connection() as conn:
            selected_nat_id = int(nat_router_id) if nat_router_id.strip() else None
            if selected_nat_id:
                validate_nat_association(conn, selected_nat_id)

            row = conn.execute("""
                INSERT INTO routers
                    (name, management_ip, syslog_source_ip, api_port, enabled,
                     pppoe_enabled, static_enabled, nat_enabled, nat_router_id)
                VALUES (%s, %s, %s, %s, TRUE, %s, %s, %s, %s)
                RETURNING id
            """, (
                name, host, source_ip, port,
                pppoe_enabled, static_enabled, nat_enabled, selected_nat_id,
            )).fetchone()

            if use_api:
                encrypted = get_fernet().encrypt(api_password.encode())
                conn.execute("""
                    INSERT INTO router_api_credentials
                        (router_id, api_username, encrypted_password)
                    VALUES (%s, %s, %s)
                """, (row["id"], api_username.strip(), encrypted))

        return RedirectResponse("/admin/routers", status_code=303)

    except Exception as exc:
        return router_page(request, error=str(exc), status_code=400)


@router.post("/admin/routers/{router_id}/update", response_class=HTMLResponse)
def update_router(
    router_id: int,
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    management_ip: str = Form(...),
    syslog_source_ip: str = Form(...),
    api_port: int = Form(8728),
    api_username: str = Form(""),
    api_password: str = Form(""),
    pppoe_enabled: bool = Form(False),
    static_enabled: bool = Form(False),
    nat_enabled: bool = Form(False),
    nat_router_id: str = Form(""),
):
    require_admin(request)
    if not valid_csrf(request, csrf_token):
        return HTMLResponse("Invalid form token.", status_code=403)

    try:
        name, host, port = validate_router(name, management_ip, api_port)
        source_ip = validate_syslog_source_ip(syslog_source_ip)
        selected_nat_id = int(nat_router_id) if nat_router_id.strip() else None

        with get_admin_connection() as conn:
            current = conn.execute("""
                SELECT id FROM routers
                WHERE id = %s AND deleted_at IS NULL
            """, (router_id,)).fetchone()

            if not current:
                raise ValueError("Router not found or already deleted.")

            # Validate association against the saved NAT capability.
            if selected_nat_id:
                if selected_nat_id == router_id:
                    if not nat_enabled:
                        raise ValueError(
                            "Enable NAT on this router before associating it with itself."
                        )
                else:
                    validate_nat_association(conn, selected_nat_id, router_id)

            # Do not disable NAT while another router depends on this router.
            if not nat_enabled:
                dependency = conn.execute("""
                    SELECT id FROM routers
                    WHERE nat_router_id = %s
                      AND deleted_at IS NULL
                      AND id <> %s
                    LIMIT 1
                """, (router_id, router_id)).fetchone()
                if dependency:
                    raise ValueError(
                        "Another router is associated with this NAT router. "
                        "Change that association before disabling NAT."
                    )

            conn.execute("""
                UPDATE routers
                SET name = %s,
                    management_ip = %s,
                    syslog_source_ip = %s,
                    api_port = %s,
                    pppoe_enabled = %s,
                    static_enabled = %s,
                    nat_enabled = %s,
                    nat_router_id = %s
                WHERE id = %s AND deleted_at IS NULL
            """, (
                name, host, source_ip, port, pppoe_enabled, static_enabled, nat_enabled,
                selected_nat_id, router_id,
            ))

            if api_username.strip() or api_password:
                if not api_username.strip() or not api_password:
                    raise ValueError(
                        "To update API credentials, provide both username and password."
                    )

                encrypted = get_fernet().encrypt(api_password.encode())
                conn.execute("""
                    INSERT INTO router_api_credentials
                        (router_id, api_username, encrypted_password)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (router_id)
                    DO UPDATE SET
                        api_username = EXCLUDED.api_username,
                        encrypted_password = EXCLUDED.encrypted_password,
                        updated_at = NOW()
                """, (router_id, api_username.strip(), encrypted))

        return RedirectResponse("/admin/routers", status_code=303)
    except Exception as exc:
        return router_page(request, error=str(exc), status_code=400)


@router.post("/admin/routers/{router_id}/toggle")
def toggle_router(
    router_id: int,
    request: Request,
    csrf_token: str = Form(...),
):
    require_admin(request)
    if not valid_csrf(request, csrf_token):
        return HTMLResponse("Invalid form token.", status_code=403)

    with get_admin_connection() as conn:
        conn.execute("""
            UPDATE routers
            SET enabled = NOT enabled
            WHERE id = %s AND deleted_at IS NULL
        """, (router_id,))
    return RedirectResponse("/admin/routers", status_code=303)


@router.post("/admin/routers/{router_id}/delete")
def delete_router(
    router_id: int,
    request: Request,
    csrf_token: str = Form(...),
):
    require_admin(request)
    if not valid_csrf(request, csrf_token):
        return HTMLResponse("Invalid form token.", status_code=403)

    with get_admin_connection() as conn:
        dependency = conn.execute("""
            SELECT id FROM routers
            WHERE nat_router_id = %s AND deleted_at IS NULL
            LIMIT 1
        """, (router_id,)).fetchone()

        if dependency:
            return router_page(
                request,
                error="This router is assigned as a NAT router. "
                      "Change the associated router configuration first.",
                status_code=400,
            )

        conn.execute("""
            DELETE FROM router_api_credentials WHERE router_id = %s
        """, (router_id,))
        conn.execute("""
            UPDATE routers
            SET enabled = FALSE, deleted_at = NOW()
            WHERE id = %s AND deleted_at IS NULL
        """, (router_id,))

    return RedirectResponse("/admin/routers", status_code=303)
