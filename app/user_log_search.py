import csv
import io
import ipaddress
import re
import socket
from functools import lru_cache
from contextlib import closing
from datetime import datetime, date, time
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, StreamingResponse, Response
from fastapi.templating import Jinja2Templates

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
)

from app.database import get_connection
from app.auth import require_user

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")
BD_TZ = ZoneInfo("Asia/Dhaka")
PAGE_SIZE = 100


@lru_cache(maxsize=4096)
def resolve_destination(ip):
    if not ip:
        return ip or "-"

    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname.rstrip(".") if hostname else ip
    except (OSError, TimeoutError):
        return ip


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
        )
        """.format(router_id=router_id_expression),
        [user["id"]],
    )


COLUMNS = [
    "Timestamp (BD)",
    "PPPoE Username",
    "MAC Address",
    "Subscriber Address",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Router",
]


def build_filters(
    username, ip_address, mac_address,
    from_date, to_date, from_time, to_time, router_id
):
    start = datetime.combine(
        date.fromisoformat(from_date),
        time.fromisoformat(from_time),
        tzinfo=BD_TZ,
    )
    end = datetime.combine(
        date.fromisoformat(to_date),
        time.fromisoformat(to_time),
        tzinfo=BD_TZ,
    )

    if start > end:
        raise ValueError("Start date/time must be before end date/time.")

    conditions = [
        "f.started_at >= %s",
        "f.started_at <= %s",
    ]
    params = [start, end]

    if username.strip():
        conditions.append("f.pppoe_username = %s")
        params.append(username.strip())

    if ip_address.strip():
        conditions.append(
            "(f.source_ip = %s OR f.destination_ip = %s)"
        )
        params.extend([ip_address.strip(), ip_address.strip()])

    if mac_address.strip():
        conditions.append("LOWER(f.mac_address) = %s")
        params.append(mac_address.strip().lower())

    if router_id:
        conditions.append("f.router_id = %s")
        params.append(router_id)

    return " AND ".join(conditions), params, start, end


def fetch_records(where_sql, params, limit=None, offset=0):
    query = f"""
        SELECT
            f.started_at,
            f.pppoe_username,
            f.mac_address,
            host(COALESCE(s.assigned_ipv4, s.assigned_ip)) AS assigned_ipv4,
            host(s.assigned_ipv6) AS assigned_ipv6,
            host(f.source_ip) AS source_ip,
            f.source_port,
            host(f.destination_ip) AS destination_ip,
            f.destination_port,
            f.protocol,
            r.name AS router_name
        FROM traffic_flows f
        JOIN routers r ON r.id = f.router_id
        LEFT JOIN pppoe_sessions s ON s.id = f.session_id
        WHERE {where_sql}
        ORDER BY f.started_at DESC, f.id DESC
    """

    if limit is not None:
        query += " LIMIT %s OFFSET %s"
        params = params + [limit, offset]

    with closing(get_connection()) as conn:
        return conn.execute(query, params).fetchall()


def format_record(row):
    timestamp = row["started_at"]
    if timestamp:
        timestamp = timestamp.astimezone(BD_TZ).strftime("%Y-%m-%d %H:%M:%S")
    else:
        timestamp = ""

    return [
        timestamp,
        row["pppoe_username"] or "",
        row["mac_address"] or "",
        "\n".join(
            value for value in (
                row["assigned_ipv4"] if row["assigned_ipv4"] else "",
                row["assigned_ipv6"] if row["assigned_ipv6"] else "",
            ) if value
        ) or "N/A",
        row["source_ip"] or "",
        row["source_port"] or "",
        row["destination_ip"] or "",
        row["destination_port"] or "",
        row["protocol"] or "",
        row["router_name"] or "",
    ]


def safe_filename(value):
    value = re.sub(r"[^A-Za-z0-9_.-]+", "_", value or "")
    return value.strip("._-")[:60] or "all_subscribers"


def get_export_data(request):
    user = require_user(request)

    username = request.query_params.get("username", "")
    ip_address = request.query_params.get("ip_address", "")
    mac_address = request.query_params.get("mac_address", "")
    today = datetime.now(BD_TZ).date().isoformat()

    from_date = request.query_params.get("from_date", today)
    to_date = request.query_params.get("to_date", today)
    from_time = request.query_params.get("from_time", "00:00:00")
    to_time = request.query_params.get("to_time", "23:59:59")

    try:
        router_id = int(request.query_params.get("router_id", "0") or 0)
        if router_id < 0:
            raise ValueError("Invalid router selection.")

        where_sql, params, start, end = build_filters(
            username, ip_address, mac_address,
            from_date, to_date, from_time, to_time, router_id
        )
        access_sql, access_params = router_access_condition(user, "f.router_id")
        where_sql = f"({where_sql}) AND ({access_sql})"
        params.extend(access_params)

        rows = fetch_records(where_sql, params)

        return {
            "user": user,
            "rows": rows,
            "username": username,
            "ip_address": ip_address,
            "mac_address": mac_address,
            "from_date": from_date,
            "to_date": to_date,
            "from_time": from_time,
            "to_time": to_time,
            "start": start,
            "end": end,
        }

    except (ValueError, TypeError) as exc:
        raise ValueError(str(exc))


@router.get("/user-log-search", response_class=HTMLResponse)
def user_log_search(
    request: Request,
    username: str = "",
    ip_address: str = "",
    mac_address: str = "",
    from_date: str = "",
    to_date: str = "",
    from_time: str = "00:00:00",
    to_time: str = "23:59:59",
    router_id: int = 0,
    page: int = 1,
    search: str = "",
):
    user = require_user(request)
    today = datetime.now(BD_TZ).date().isoformat()

    from_date = from_date or today
    to_date = to_date or today
    page = max(1, page)

    rows = []
    destination_names = {}
    total = 0
    error = None
    searched = search == "1"

    try:
        where_sql, params, start, end = build_filters(
            username, ip_address, mac_address,
            from_date, to_date, from_time, to_time, router_id
        )
        access_sql, access_params = router_access_condition(user, "f.router_id")
        where_sql = f"({where_sql}) AND ({access_sql})"
        params.extend(access_params)

        if searched:
            with closing(get_connection()) as conn:
                total_row = conn.execute(
                    f"SELECT COUNT(*) AS total FROM traffic_flows f WHERE {where_sql}",
                    params,
                ).fetchone()
                total = total_row["total"]

            rows = fetch_records(
                where_sql, params, PAGE_SIZE, (page - 1) * PAGE_SIZE
            )

            destination_names = {
                row["destination_ip"]: resolve_destination(row["destination_ip"])
                for row in rows
            }

            for row in rows:
                if row["started_at"]:
                    row["started_at"] = row["started_at"].astimezone(BD_TZ)

    except (ValueError, TypeError) as exc:
        error = str(exc)

    router_scope, router_params = router_access_condition(user, "r.id")

    with closing(get_connection()) as conn:
        routers = conn.execute("""
            SELECT r.id, r.name
            FROM routers r
            WHERE r.deleted_at IS NULL
              AND {router_scope}
            ORDER BY r.name
        """.format(router_scope=router_scope), router_params).fetchall()

    return templates.TemplateResponse(
        request=request,
        name="user_log_search.html",
        context={
            "user": user,
            "csrf_token": request.session.get("csrf_token", ""),
            "routers": routers,
            "rows": rows,
            "destination_names": destination_names,
            "total": total,
            "page": page,
            "page_size": PAGE_SIZE,
            "pages": max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE),
            "username": username,
            "ip_address": ip_address,
            "mac_address": mac_address,
            "from_date": from_date,
            "to_date": to_date,
            "from_time": from_time,
            "to_time": to_time,
            "router_id": router_id,
            "searched": searched,
            "error": error,
        },
    )


@router.get("/user-log-search/export/csv")
def export_user_logs_csv(request: Request):
    try:
        data = get_export_data(request)
    except ValueError:
        return HTMLResponse(
            "Invalid export filters. Please check your search criteria.",
            status_code=400,
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(COLUMNS)

    for row in data["rows"]:
        values = format_record(row)

        # Reduce spreadsheet formula-injection risk.
        values = [
            "'" + value if isinstance(value, str)
            and value.startswith(("=", "+", "-", "@"))
            else value
            for value in values
        ]
        writer.writerow(values)

    filename = safe_filename(data["username"])
    csv_bytes = ("\ufeff" + output.getvalue()).encode("utf-8")

    return Response(
        content=csv_bytes,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition":
                f'attachment; filename="traffic_{filename}_{data["from_date"]}_{data["to_date"]}.csv"'
        },
    )


@router.get("/user-log-search/export/pdf")
def export_user_logs_pdf(request: Request):
    try:
        data = get_export_data(request)
    except ValueError:
        return HTMLResponse(
            "Invalid export filters. Please check your search criteria.",
            status_code=400,
        )

    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        rightMargin=10 * mm,
        leftMargin=10 * mm,
        topMargin=12 * mm,
        bottomMargin=12 * mm,
        title="Nustech Subscriber Traffic Report",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=16,
        spaceAfter=10,
    )
    small_style = ParagraphStyle(
        "SmallReport",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
    )

    story = [
        Paragraph("NUSTECH - SUBSCRIBER TRAFFIC REPORT", title_style),
        Paragraph(
            f"<b>PPPoE Username:</b> {data['username'] or 'All'}"
            f"&nbsp;&nbsp; <b>IP:</b> {data['ip_address'] or 'All'}"
            f"&nbsp;&nbsp; <b>MAC:</b> {data['mac_address'] or 'All'}",
            small_style,
        ),
        Paragraph(
            f"<b>Period:</b> {data['from_date']} {data['from_time']} "
            f"to {data['to_date']} {data['to_time']} (Bangladesh Time)",
            small_style,
        ),
        Paragraph(
            f"<b>Total records:</b> {len(data['rows'])}"
            f"&nbsp;&nbsp; <b>Generated:</b> "
            f"{datetime.now(BD_TZ).strftime('%Y-%m-%d %H:%M:%S')} (BDT)",
            small_style,
        ),
        Spacer(1, 8),
    ]

    table_data = [COLUMNS]
    table_data.extend(format_record(row) for row in data["rows"])

    table = Table(
        table_data,
        repeatRows=1,
        colWidths=[30*mm, 25*mm, 22*mm, 34*mm, 24*mm, 14*mm, 24*mm, 14*mm, 15*mm, 25*mm],
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172b4d")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("LEADING", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#f1f5f9")]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))

    story.append(table)
    document.build(story)

    filename = safe_filename(data["username"])
    return Response(
        content=buffer.getvalue(),
        media_type="application/pdf",
        headers={
            "Content-Disposition":
                f'attachment; filename="traffic_{filename}_{data["from_date"]}_{data["to_date"]}.pdf"'
        },
    )


STATIC_LOG_BASE = Path("/var/log/mikrotik")
STATIC_PAGE_SIZE = 100


def parse_static_log_line(line, target_ip, router_name):
    """Parse a MikroTik TCP-FIN log line and match either IP endpoint."""
    if "NUSTECH-TCP-FIN" not in line and "STARGATE-TCP-FIN" not in line:
        return None

    timestamp_match = re.match(r"^(\S+)", line)
    if not timestamp_match:
        return None

    try:
        timestamp = datetime.fromisoformat(timestamp_match.group(1))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=BD_TZ)
        timestamp = timestamp.astimezone(BD_TZ)
    except ValueError:
        return None

    endpoints = re.findall(
        r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3}):(\d+)",
        line
    )
    valid_endpoints = []

    for address, port in endpoints:
        try:
            ipaddress.ip_address(address)
            valid_endpoints.append((address, port))
        except ValueError:
            continue

    if not any(address == target_ip for address, _ in valid_endpoints):
        return None

    # The first two endpoints are the packet source and destination.
    if len(valid_endpoints) < 2:
        return None

    source_ip, source_port = valid_endpoints[0]
    destination_ip, destination_port = valid_endpoints[1]

    if source_ip != target_ip and destination_ip != target_ip:
        return None

    mac = re.search(r"\bsrc-mac\s+([0-9A-Fa-f:]{17})", line)
    protocol = re.search(r"\bproto\s+([A-Za-z0-9_-]+)", line)
    state = re.search(r"\bconnection-state=([A-Za-z_-]+)", line)
    if not state:
        state = re.search(r"\bconnection-state:\s*([A-Za-z_-]+)", line)
    in_interface = re.search(r"\bin:([^\s,]+)", line)
    out_interface = re.search(r"\bout:([^\s,]+)", line)

    return {
        "timestamp": timestamp,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "protocol": protocol.group(1) if protocol else "-",
        "mac_address": mac.group(1) if mac else "-",
        "connection_state": state.group(1) if state else "-",
        "in_interface": in_interface.group(1) if in_interface else "-",
        "out_interface": out_interface.group(1) if out_interface else "-",
        "router_name": router_name,
    }


@router.get("/user-log-search/static", response_class=HTMLResponse)
def static_ip_log_search(
    request: Request,
    static_ip: str = "",
    router_id: int = 0,
    from_date: str = "",
    to_date: str = "",
    from_time: str = "00:00:00",
    to_time: str = "23:59:59",
    page: int = 1,
    search: str = "",
):
    user = require_user(request)
    today = datetime.now(BD_TZ).date().isoformat()
    from_date = from_date or today
    to_date = to_date or today
    page = max(1, page)

    error = None
    rows = []
    destination_names = {}
    total = 0
    searched = search == "1"

    router_scope, router_params = router_access_condition(user, "r.id")

    with closing(get_connection()) as conn:
        routers = conn.execute("""
            SELECT r.id, r.name, host(r.syslog_source_ip) AS syslog_ip
            FROM routers r
            WHERE r.deleted_at IS NULL
              AND r.enabled = TRUE
              AND r.static_enabled = TRUE
              AND r.syslog_source_ip IS NOT NULL
              AND {router_scope}
            ORDER BY r.name
        """.format(router_scope=router_scope), router_params).fetchall()

    try:
        selected_ip = str(ipaddress.ip_address(static_ip.strip())) if static_ip.strip() else ""

        start = datetime.combine(
            date.fromisoformat(from_date),
            time.fromisoformat(from_time),
            tzinfo=BD_TZ,
        )
        end = datetime.combine(
            date.fromisoformat(to_date),
            time.fromisoformat(to_time),
            tzinfo=BD_TZ,
        )

        if start > end:
            raise ValueError("Start date/time must be before end date/time.")

        if searched and not selected_ip:
            raise ValueError("Enter a valid static IP address.")

        if searched:
            allowed = {
                int(r["id"]): r for r in routers
            }

            if router_id and router_id not in allowed:
                raise ValueError("You do not have access to this static monitoring router.")

            selected_routers = (
                [allowed[router_id]] if router_id else list(allowed.values())
            )

            matches = []
            for router in selected_routers:
                log_path = STATIC_LOG_BASE / router["syslog_ip"] / "router.log"

                if not log_path.is_file():
                    continue

                with log_path.open("r", encoding="utf-8", errors="replace") as log_file:
                    for line in log_file:
                        record = parse_static_log_line(
                            line, selected_ip, router["name"]
                        )
                        if record and start <= record["timestamp"] <= end:
                            matches.append(record)

            matches.sort(key=lambda item: item["timestamp"], reverse=True)
            total = len(matches)
            offset = (page - 1) * STATIC_PAGE_SIZE
            rows = matches[offset:offset + STATIC_PAGE_SIZE]
            destination_names = {
                row["destination_ip"]: resolve_destination(row["destination_ip"])
                for row in rows
            }

    except (ValueError, TypeError, OSError) as exc:
        error = str(exc)

    return templates.TemplateResponse(
        request=request,
        name="user_log_search.html",
        context={
            "user": user,
            "csrf_token": request.session.get("csrf_token", ""),
            "routers": routers,
            "rows": [],
            "total": 0,
            "page": 1,
            "page_size": PAGE_SIZE,
            "pages": 1,
            "username": "",
            "ip_address": "",
            "mac_address": "",
            "from_date": today,
            "to_date": today,
            "from_time": "00:00:00",
            "to_time": "23:59:59",
            "router_id": 0,
            "searched": False,
            "error": None,
            "static_mode": True,
            "static_ip": static_ip,
            "static_router_id": router_id,
            "static_from_date": from_date,
            "static_to_date": to_date,
            "static_from_time": from_time,
            "static_to_time": to_time,
            "static_rows": rows,
            "destination_names": destination_names,
            "static_total": total,
            "static_page": page,
            "static_page_size": STATIC_PAGE_SIZE,
            "static_pages": max(1, (total + STATIC_PAGE_SIZE - 1) // STATIC_PAGE_SIZE),
            "static_searched": searched,
            "static_error": error,
        },
    )
