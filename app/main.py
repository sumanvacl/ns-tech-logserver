from contextlib import closing
from datetime import datetime, timezone
import shutil
import time

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from app.database import get_connection
from app.auth import (
    authenticate,
    get_session_secret,
    require_user,
    valid_csrf,
)
from app.security import new_csrf_token
from app.router_admin import router as router_admin
from app.user_log_search import router as user_log_search_router
from app.user_admin import router as user_admin_router

app = FastAPI(title="Nustech Logserver", version="1.0.0")
app.include_router(router_admin)
app.include_router(user_log_search_router)
app.include_router(user_admin_router)

app.add_middleware(
    SessionMiddleware,
    secret_key=get_session_secret(),
    session_cookie="nustech_session",
    max_age=28800,
    same_site="lax",
    https_only=False,
)

templates = Jinja2Templates(directory="app/templates")
app.mount("/static", StaticFiles(directory="app/static"), name="static")

def router_access_condition(user, router_id_expression):
    """Return SQL condition and parameters for router-level access."""
    if user["role"] == "admin":
        return "TRUE", []
    return (
        """
        EXISTS (
            SELECT 1
            FROM user_router_access ura
            WHERE ura.user_id = %s
              AND ura.router_id = {router_id}
              AND ura.access_role IN ('admin', 'operator', 'viewer')
        )
        """.format(router_id=router_id_expression),
        [user["id"]],
    )


@app.get("/health")
def health():
    try:
        with closing(get_connection()) as conn:
            conn.execute("SELECT 1")
        return {"status": "healthy", "database": "connected"}
    except Exception:
        return {"status": "error", "database": "unavailable"}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if request.session.get("user"):
        return RedirectResponse("/log", status_code=303)

    token = new_csrf_token()
    request.session["csrf_token"] = token

    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"csrf_token": token, "error": None},
    )


@app.post("/login", response_class=HTMLResponse)
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(...),
):
    if not valid_csrf(request, csrf_token):
        return HTMLResponse("Invalid or expired form token. Reload the login page.", status_code=403)

    user = authenticate(username, password)

    if not user:
        token = new_csrf_token()
        request.session["csrf_token"] = token
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "csrf_token": token,
                "error": "Invalid username or password, or account is inactive.",
            },
            status_code=401,
        )

    request.session.clear()
    request.session["user"] = user
    request.session["csrf_token"] = new_csrf_token()

    return RedirectResponse("/log", status_code=303)


@app.post("/logout")
def logout(request: Request, csrf_token: str = Form(...)):
    if not valid_csrf(request, csrf_token):
        return HTMLResponse("Invalid form token.", status_code=403)

    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@app.get("/api/summary")
def summary(request: Request):
    user = require_user(request)

    router_scope, router_params = router_access_condition(user, "r.id")
    session_scope, session_params = router_access_condition(user, "s.router_id")
    flow_scope, flow_params = router_access_condition(user, "f.router_id")
    event_scope, event_params = router_access_condition(user, "e.router_id")

    with closing(get_connection()) as conn:
        data = conn.execute("""
            SELECT
                (SELECT COUNT(*) FROM routers r
                 WHERE r.enabled = TRUE AND r.deleted_at IS NULL
                   AND {router_scope}) AS routers,
                (SELECT COUNT(*) FROM pppoe_sessions s
                 WHERE s.ended_at IS NULL AND {session_scope}) AS active_sessions,
                (SELECT COUNT(*) FROM pppoe_sessions s
                 WHERE {session_scope}) AS total_sessions,
                (SELECT COUNT(DISTINCT s.user_id)
                 FROM pppoe_sessions s
                 WHERE s.user_id IS NOT NULL AND {session_scope}) AS total_users,
                (SELECT COUNT(*) FROM traffic_flows f
                 WHERE {flow_scope}) AS total_flows,
                (SELECT COUNT(*) FROM router_events e
                 WHERE {event_scope}) AS total_events
        """.format(
            router_scope=router_scope,
            session_scope=session_scope,
            flow_scope=flow_scope,
            event_scope=event_scope,
        ), router_params + session_params + session_params
             + session_params + flow_params + event_params).fetchone()

    return data



@app.get("/api/sessions")
def sessions(request: Request):
    user = require_user(request)
    scope, params = router_access_condition(user, "s.router_id")

    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT
                s.id, s.username, s.mac_address,
                COALESCE(s.assigned_ipv4, s.assigned_ip)::text AS assigned_ipv4,
                s.assigned_ipv6::text AS assigned_ipv6,
                s.authentication_source, s.started_at,
                r.name AS router_name
            FROM pppoe_sessions s
            JOIN routers r ON r.id = s.router_id
            WHERE s.ended_at IS NULL AND {scope}
            ORDER BY s.started_at DESC
            LIMIT 500
        """.format(scope=scope), params).fetchall()

    return rows



@app.get("/api/traffic")
def traffic(request: Request):
    user = require_user(request)
    scope, params = router_access_condition(user, "f.router_id")

    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT
                f.id, f.pppoe_username, f.mac_address,
                host(f.source_ip) AS source_ip,
                f.source_port,
                host(f.destination_ip) AS destination_ip,
                f.destination_port,
                f.started_at, r.name AS router_name
            FROM traffic_flows f
            JOIN routers r ON r.id = f.router_id
            WHERE {scope}
            ORDER BY f.started_at DESC
            LIMIT 500
        """.format(scope=scope), params).fetchall()

    return rows




@app.get("/sessions", response_class=HTMLResponse)
def sessions_page(request: Request):
    user = require_user(request)
    scope, params = router_access_condition(user, "s.router_id")

    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT
                s.id, s.username, s.mac_address,
                COALESCE(s.assigned_ipv4, s.assigned_ip)::text AS assigned_ipv4,
                s.assigned_ipv6::text AS assigned_ipv6,
                s.authentication_source,
                s.external_session_id,
                s.started_at, s.ended_at,
                s.termination_cause,
                EXTRACT(EPOCH FROM
                    (COALESCE(s.ended_at, NOW()) - s.started_at)
                )::bigint AS duration_seconds,
                r.name AS router_name
            FROM pppoe_sessions s
            JOIN routers r ON r.id = s.router_id
            WHERE {scope}
            ORDER BY s.started_at DESC
            LIMIT 1000
        """.format(scope=scope), params).fetchall()

    return templates.TemplateResponse(
        request=request,
        name="sessions.html",
        context={
            "sessions": rows,
            "user": user,
            "csrf_token": request.session["csrf_token"],
        },
    )



@app.get("/events", response_class=HTMLResponse)
def events_page(
    request: Request,
    router_id: int = 0,
    severity: str = "",
    event_type: str = "",
    search: str = "",
):
    user = require_user(request)
    scope, params = router_access_condition(user, "e.router_id")

    conditions = [scope, "r.deleted_at IS NULL"]
    query_params = list(params)

    if router_id:
        conditions.append("e.router_id = %s")
        query_params.append(router_id)

    if severity in ("info", "warning", "error", "critical"):
        conditions.append("LOWER(e.severity) = %s")
        query_params.append(severity)

    if event_type.strip():
        conditions.append("e.topic = %s")
        query_params.append(event_type.strip())

    if search.strip():
        conditions.append(
            """(
                r.name ILIKE %s OR
                e.message ILIKE %s OR
                COALESCE(host(e.source_ip), '') ILIKE %s
            )"""
        )
        term = "%" + search.strip() + "%"
        query_params.extend([term, term, term])

    where_clause = " AND ".join(conditions)

    with closing(get_connection()) as conn:
        routers = conn.execute("""
            SELECT DISTINCT r.id, r.name
            FROM routers r
            WHERE r.deleted_at IS NULL
              AND EXISTS (
                  SELECT 1 FROM router_events e
                  WHERE e.router_id = r.id
                    AND {scope}
              )
            ORDER BY r.name
        """.format(scope=scope), params).fetchall()

        event_types = conn.execute("""
            SELECT DISTINCT e.topic
            FROM router_events e
            JOIN routers r ON r.id = e.router_id
            WHERE {scope}
              AND r.deleted_at IS NULL
              AND e.topic IS NOT NULL
            ORDER BY e.topic
        """.format(scope=scope), params).fetchall()

        events = conn.execute("""
            SELECT
                e.id,
                e.event_time,
                e.received_at,
                r.name AS router_name,
                e.facility,
                e.severity,
                e.topic,
                e.message,
                host(e.source_ip) AS source_ip
            FROM router_events e
            JOIN routers r ON r.id = e.router_id
            WHERE {where_clause}
            ORDER BY e.event_time DESC NULLS LAST,
                     e.received_at DESC
            LIMIT 500
        """.format(where_clause=where_clause), query_params).fetchall()

    return templates.TemplateResponse(
        request=request,
        name="events.html",
        context={
            "events": events,
            "routers": routers,
            "event_types": event_types,
            "selected_router": router_id,
            "selected_severity": severity,
            "selected_type": event_type,
            "search": search,
            "user": user,
            "csrf_token": request.session["csrf_token"],
        },
    )


@app.get("/traffic", response_class=HTMLResponse)
def traffic_page(request: Request):
    user = require_user(request)
    scope, params = router_access_condition(user, "f.router_id")

    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT
                f.id, f.pppoe_username, f.mac_address,
                f.pppoe_ip::text AS pppoe_ip,
                host(f.source_ip) AS source_ip,
                f.source_port,
                host(f.destination_ip) AS destination_ip,
                f.destination_port,
                f.protocol, f.packets, f.bytes,
                f.started_at, f.ended_at,
                r.name AS router_name
            FROM traffic_flows f
            JOIN routers r ON r.id = f.router_id
            WHERE {scope}
            ORDER BY f.started_at DESC
            LIMIT 1000
        """.format(scope=scope), params).fetchall()

    return templates.TemplateResponse(
        request=request,
        name="traffic.html",
        context={
            "traffic_logs": rows,
            "user": user,
            "csrf_token": request.session["csrf_token"],
        },
    )


def _read_cpu_times():
    with open("/proc/stat") as f:
        values = list(map(int, f.readline().split()[1:]))
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    return sum(values), idle


def get_system_metrics():
    cpu1, idle1 = _read_cpu_times()
    time.sleep(0.15)
    cpu2, idle2 = _read_cpu_times()

    total = cpu2 - cpu1
    idle = idle2 - idle1
    cpu_usage = round((1 - idle / total) * 100, 1) if total > 0 else 0

    memory = {}
    with open("/proc/meminfo") as f:
        for line in f:
            key, value = line.split(":", 1)
            memory[key] = int(value.strip().split()[0]) * 1024

    ram_total = memory["MemTotal"]
    ram_used = ram_total - memory.get("MemAvailable", 0)

    root_disk = shutil.disk_usage("/")
    data_disk = shutil.disk_usage("/data")

    return {
        "cpu": cpu_usage,
        "ram_used": round(ram_used / (1024 ** 3), 2),
        "ram_total": round(ram_total / (1024 ** 3), 2),
        "disk_used": round(root_disk.used / (1024 ** 3), 2),
        "disk_total": round(root_disk.total / (1024 ** 3), 2),
        "disk_percent": round(root_disk.used / root_disk.total * 100, 1),
        "disk_available": round(root_disk.free / (1024 ** 3), 2),
        "disk_available_percent": round(root_disk.free / root_disk.total * 100, 1),
        "data_disk_used": round(data_disk.used / (1024 ** 3), 2),
        "data_disk_total": round(data_disk.total / (1024 ** 3), 2),
        "data_disk_percent": round(data_disk.used / data_disk.total * 100, 1),
        "data_disk_available": round(data_disk.free / (1024 ** 3), 2),
    }
@app.get("/collector-status", response_class=HTMLResponse)
def collector_status_page(request: Request):
    user = require_user(request)
    collector_scope, collector_params = router_access_condition(user, "c.router_id")

    with closing(get_connection()) as conn:
        collectors = conn.execute("""
            SELECT
                r.name AS router_name,
                c.collector_name, c.status,
                c.last_success, c.last_error
            FROM collection_status c
            JOIN routers r ON r.id = c.router_id
            WHERE {collector_scope}
            ORDER BY r.name, c.collector_name
        """.format(collector_scope=collector_scope), collector_params).fetchall()

        nat_scope, nat_params = router_access_condition(user, "r.id")

        nat_addresses = conn.execute("""
            SELECT
                r.id AS router_id,
                r.name AS router_name,
                n.public_ip::text AS public_ip,
                n.first_seen,
                n.last_seen,
                n.observations,
                (n.last_seen >= NOW() - INTERVAL '15 minutes') AS active_recently
            FROM router_nat_addresses n
            JOIN routers r ON r.id = n.router_id
            WHERE r.deleted_at IS NULL
              AND {nat_scope}
            ORDER BY r.name, n.last_seen DESC, n.public_ip
        """.format(nat_scope=nat_scope), nat_params).fetchall()

    return templates.TemplateResponse(
        request=request,
        name="collector_status.html",
        context={
            "collectors": collectors,
            "nat_addresses": nat_addresses,
            "user": user,
            "csrf_token": request.session["csrf_token"],
        },
    )


@app.get("/", response_class=HTMLResponse)
@app.get("/log", response_class=HTMLResponse)
def dashboard(request: Request):
    user = require_user(request)

    router_scope, router_params = router_access_condition(user, "r.id")
    session_scope, session_params = router_access_condition(user, "s.router_id")
    flow_scope, flow_params = router_access_condition(user, "f.router_id")
    event_scope, event_params = router_access_condition(user, "e.router_id")

    with closing(get_connection()) as conn:
        stats = conn.execute("""
            SELECT
                (SELECT COUNT(*) FROM routers r
                 WHERE r.enabled = TRUE AND r.deleted_at IS NULL
                   AND {router_scope}) AS routers,
                (SELECT COUNT(*) FROM pppoe_sessions s
                 WHERE s.ended_at IS NULL AND {session_scope}) AS active_sessions,
                (SELECT COUNT(*) FROM pppoe_sessions s
                 WHERE {session_scope}) AS total_sessions,
                (SELECT COUNT(DISTINCT s.user_id)
                 FROM pppoe_sessions s
                 WHERE s.user_id IS NOT NULL AND {session_scope}) AS total_users,
                (SELECT COUNT(*) FROM traffic_flows f
                 WHERE {flow_scope}) AS total_flows,
                (SELECT COUNT(*) FROM router_events e
                 WHERE {event_scope}) AS total_events
        """.format(
            router_scope=router_scope,
            session_scope=session_scope,
            flow_scope=flow_scope,
            event_scope=event_scope,
        ), router_params + session_params + session_params
             + session_params + flow_params + event_params).fetchone()

        today_connected = conn.execute("""
            SELECT COUNT(DISTINCT s.username) AS count_value
            FROM pppoe_sessions s
            WHERE s.started_at >=
                (date_trunc('day', now() AT TIME ZONE 'Asia/Dhaka')
                 AT TIME ZONE 'Asia/Dhaka')
              AND {session_scope}
        """.format(session_scope=session_scope), session_params).fetchone()["count_value"]

        total_customers = conn.execute("""
            SELECT COUNT(*) AS count_value
            FROM pppoe_users u
            WHERE EXISTS (
                SELECT 1
                FROM pppoe_sessions s
                WHERE s.user_id = u.id
                  AND {session_scope}
            )
        """.format(session_scope=session_scope), session_params).fetchone()["count_value"]

        active_sessions = conn.execute("""
            SELECT
                s.username, s.mac_address,
                COALESCE(s.assigned_ipv4, s.assigned_ip)::text AS assigned_ipv4,
                s.assigned_ipv6::text AS assigned_ipv6,
                latest.destination_ip,
                s.started_at, r.name AS router_name
            FROM pppoe_sessions s
            JOIN routers r ON r.id = s.router_id
            LEFT JOIN LATERAL (
                SELECT host(f.destination_ip) AS destination_ip
                FROM traffic_flows f
                WHERE f.router_id = s.router_id
                  AND f.pppoe_username = s.username
                  AND (
                      f.source_ip = s.assigned_ipv4
                      OR f.source_ip = s.assigned_ipv6
                      OR f.source_ip = s.assigned_ip
                  )
                ORDER BY f.started_at DESC
                LIMIT 1
            ) latest ON TRUE
            WHERE s.ended_at IS NULL AND {session_scope}
            ORDER BY s.started_at DESC
            LIMIT 15
        """.format(session_scope=session_scope), session_params).fetchall()

        traffic_logs = conn.execute("""
            SELECT
                f.id, f.pppoe_username, f.mac_address,
                host(f.source_ip) AS source_ip,
                f.source_port,
                host(f.destination_ip) AS destination_ip,
                f.destination_port, f.protocol, f.bytes,
                f.started_at, r.name AS router_name
            FROM traffic_flows f
            JOIN routers r ON r.id = f.router_id
            WHERE {flow_scope}
            ORDER BY f.started_at DESC
            LIMIT 100
        """.format(flow_scope=flow_scope), flow_params).fetchall()

        top_talkers = conn.execute("""
            SELECT
                host(f.source_ip) AS source_ip,
                host(f.destination_ip) AS destination_ip,
                COALESCE(f.pppoe_username, 'N/A') AS pppoe_username,
                r.name AS router_name,
                SUM(COALESCE(f.bytes, 0)) AS total_bytes,
                COUNT(*) AS record_count
            FROM traffic_flows f
            JOIN routers r ON r.id = f.router_id
            WHERE f.started_at >= NOW() - INTERVAL '1 hour'
              AND {flow_scope}
            GROUP BY f.source_ip, f.destination_ip, f.pppoe_username, r.name
            ORDER BY total_bytes DESC
            LIMIT 10
        """.format(flow_scope=flow_scope), flow_params).fetchall()

        ingestion_rows = conn.execute("""
            WITH hours AS (
                SELECT generate_series(
                    date_trunc('hour', NOW()) - INTERVAL '23 hours',
                    date_trunc('hour', NOW()),
                    INTERVAL '1 hour'
                ) AS hour
            )
            SELECT
                h.hour,
                COUNT(f.id)::bigint AS event_count
            FROM hours h
            LEFT JOIN traffic_flows f
                ON f.started_at >= h.hour
               AND f.started_at < h.hour + INTERVAL '1 hour'
               AND f.started_at >= NOW() - INTERVAL '24 hours'
               AND {flow_scope}
            GROUP BY h.hour
            ORDER BY h.hour
        """.format(flow_scope=flow_scope), flow_params).fetchall()

        ingestion_chart = [
            {
                "label": row["hour"].strftime("%H:%M"),
                "count": int(row["event_count"])
            }
            for row in ingestion_rows
        ]

        nat_addresses = conn.execute("""
            SELECT
                r.id AS router_id,
                r.name AS router_name,
                n.public_ip::text AS public_ip,
                n.first_seen,
                n.last_seen,
                n.observations,
                (n.last_seen >= NOW() - INTERVAL '15 minutes') AS active_recently
            FROM router_nat_addresses n
            JOIN routers r ON r.id = n.router_id
            WHERE r.deleted_at IS NULL
              AND {router_scope}
            ORDER BY r.name, n.last_seen DESC, n.public_ip
        """.format(router_scope=router_scope), router_params).fetchall()

        ingestion_total = sum(x["count"] for x in ingestion_chart)
        ingestion_peak = max(
            (x["count"] for x in ingestion_chart), default=0
        )

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "stats": stats,
            "system_metrics": get_system_metrics(),
            "today_connected": today_connected,
            "total_customers": total_customers,
            "sessions": active_sessions,
            "traffic_logs": traffic_logs,
            "top_talkers": top_talkers,
            "nat_addresses": nat_addresses,
            "ingestion_chart": ingestion_chart,
            "ingestion_total": ingestion_total,
            "ingestion_peak": ingestion_peak,
            "now": datetime.now(timezone.utc),
            "user": user,
            "csrf_token": request.session["csrf_token"],
        },
    )

