# Nustech Logserver

<p align="center">
  <strong>One operational view of PPPoE subscribers, router events, traffic flows and NAT observations.</strong>
  <br>
  A self-hosted MikroTik RouterOS logging and visibility platform built with FastAPI and PostgreSQL.
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white">
  <img alt="PostgreSQL" src="https://img.shields.io/badge/Database-PostgreSQL-4169E1?logo=postgresql&logoColor=white">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Linux-lightgrey?logo=linux&logoColor=white">
  <img alt="RouterOS" src="https://img.shields.io/badge/Router-MikroTik%20RouterOS%20v7-orange">
</p>

<p align="center">
  <a href="#what-it-does">Features</a> ·
  <a href="#how-the-pieces-work-together">Architecture</a> ·
  <a href="#installation-overview">Installation</a> ·
  <a href="#router-and-nat-design">Router &amp; NAT design</a> ·
  <a href="#security-first">Security</a>
</p>

---

## The problem it solves

When a subscriber reports a connectivity issue, the useful evidence is often scattered across router sessions, firewall logs, traffic records and event messages. Nustech Logserver brings those records into one searchable place and links them back to the router and, where possible, the PPPoE subscriber.

It is designed for ISP and network operations teams that need to answer practical questions:

- Which PPPoE account was connected at a particular time?
- Which MAC address and subscriber IP were associated with that session?
- Which source and destination addresses, ports and protocols appeared in traffic logs?
- Which router generated an event, and when did it happen?
- Which public NAT addresses has a router been observed using?
- Which routers and collectors are currently reporting successfully?

Nustech Logserver is a self-hosted operations tool. It does not replace RouterOS, RADIUS, a firewall, or a dedicated NetFlow/IPFIX platform.

## What it does

| Area | What you get |
|---|---|
| **PPPoE sessions** | Periodic RouterOS API polling, active-session visibility, subscriber username, MAC address, assigned IPv4/IPv6 address, authentication source and session history. |
| **Traffic records** | Parses tagged MikroTik syslog traffic messages and stores source/destination IPs, ports, protocol, subscriber context, timestamps and available packet/byte values. |
| **Subscriber log search** | Search traffic records using subscriber username, IP address, MAC address, time range and router; export matching results as CSV or PDF. |
| **Router events** | Centralized event history with router identity, event time, facility, severity, topic, source IP and message. |
| **NAT observations** | Optional public-address observations extracted from supported tagged NAT log messages. |
| **Router management** | Register routers, enable or disable collection, configure router roles and optionally associate a separate NAT router. |
| **User access** | Administrator and standard-user roles, with router-level access assignments for standard users. |
| **Collector visibility** | Per-router collector status, last successful collection and last reported error. |

### A useful distinction

The application collects two different kinds of information:

1. **RouterOS API polling** discovers current PPPoE active sessions and reconciles them with session history.
2. **Syslog processing** records traffic and router events as the routers send messages to the log server.

For the best subscriber correlation, configure both sources. Traffic records can still be ingested from syslog, but subscriber identity depends on the information present in the log message and the session data available for correlation.

## How the pieces work together

```mermaid
flowchart LR
    R["MikroTik RouterOS v7"]
    API["RouterOS API"]
    SYS["Syslog messages"]
    RX["Host syslog service"]
    LOG["/var/log/mikrotik/<source-ip>/router.log"]
    P["PPPoE collector"]
    T["Traffic / NAT collector"]
    E["Router event collector"]
    DB[("PostgreSQL")]
    WEB["FastAPI dashboard"]
    OPS["Network operations team"]

    R --> API --> P
    R --> SYS --> RX --> LOG
    LOG --> T
    LOG --> E
    P --> DB
    T --> DB
    E --> DB
    DB <--> WEB
    WEB --> OPS
```

The host's syslog service receives and writes router messages. The traffic and event collectors read the resulting per-router log files. The collectors and web application use PostgreSQL for operational records and history.

### Collector responsibilities

| Component | Input | Responsibility |
|---|---|---|
| `pppoe_collector.py` | RouterOS API + database | Polls enabled PPPoE routers every 60 seconds and reconciles active sessions. |
| `traffic_collector.py` | Per-router syslog files + database | Reads traffic messages, correlates subscriber information where available and records NAT public-IP observations. |
| `event_collector.py` | Per-router syslog files + database | Discovers enabled routers from the database and stores router event messages. |

The traffic and event collectors maintain file-processing checkpoints so they can resume from previously processed log positions instead of relying on a full-file re-read after every cycle.

## Router and NAT design

Router roles are deliberately separated from subscriber identity.

- **Distribution / access router:** the authoritative source for PPPoE subscriber sessions and subscriber-related traffic.
- **NAT router:** an optional source of NAT translation observations. It is not treated as a second PPPoE subscriber device.
- **Single-router topology:** one router can provide both the subscriber and NAT functions.
- **Separate-router topology:** a distribution router can be associated with a different NAT router.

```mermaid
flowchart TB
    subgraph A["Option A — one physical router"]
      R1["MikroTik router"]
      R1 --> S1["PPPoE sessions"]
      R1 --> N1["NAT observations"]
    end

    subgraph B["Option B — separate roles"]
      D["Distribution router"] --> S2["PPPoE sessions + subscriber traffic"]
      N["NAT / edge router"] --> N2["NAT observations"]
      D -. "optional NAT association" .-> N
    end
```

The NAT association is optional. Configure it only when the deployment actually uses a separate NAT device and the relevant NAT log messages are available to the collector.

## Data captured

Depending on the RouterOS message and available session context, the application can store:

| Record | Fields |
|---|---|
| PPPoE session | Router, username, MAC address, assigned IPv4/IPv6 address, authentication source, external session ID, start/end time and termination cause. |
| Traffic flow | Router, PPPoE username, MAC address, subscriber IP, source/destination IP and port, protocol, packet/byte values and timestamps. |
| Router event | Router, event/receive time, facility, severity, topic, source IP, message and raw message. |
| NAT observation | Router, observed public IP, first seen, last seen and observation count. |
| Collector status | Router, collector name, status, last success and last error. |

Not every RouterOS log line contains every field. Missing subscriber or traffic attributes are not fabricated; they remain unavailable when the source message does not provide them.

## Technology

| Layer | Technology |
|---|---|
| Application/API | Python, FastAPI, Uvicorn |
| Database | PostgreSQL |
| Database driver | Psycopg 3 |
| Router integration | RouterOS API via `routeros-api` |
| Web rendering | Jinja2 |
| Credential encryption | Fernet via Python Cryptography |
| Report generation | ReportLab (PDF) and Python CSV support |
| Operating environment | Linux |

## Repository layout

```text
nustech-logserver/
├── app/
│   ├── main.py                 # FastAPI application and dashboard routes
│   ├── auth.py                 # Login, session and access checks
│   ├── security.py             # Password hashing and security helpers
│   ├── database.py             # Application database connection
│   ├── admin_database.py       # Restricted administration connection
│   ├── router_admin.py         # Router and NAT association management
│   ├── user_admin.py           # Dashboard user administration
│   ├── user_log_search.py      # Subscriber traffic search and exports
│   ├── templates/              # Jinja2 HTML templates
│   └── static/                 # CSS and static assets
├── collectors/
│   ├── pppoe_collector.py      # PPPoE API polling
│   ├── traffic_collector.py    # Traffic and NAT log processing
│   └── event_collector.py      # Router event processing
├── config/
│   ├── schema.sql              # Initial / additive database schema
│   ├── router.ini.example      # Private runtime config template
│   ├── security.ini.example    # Private security config template
│   └── grants.sql              # Database grants
├── migrations/                 # Existing-installation SQL migrations
├── scripts/
│   └── create_admin.py         # First administrator bootstrap
├── requirements.txt
└── README.md
```

## Installation overview

This section explains the deployment sequence. It is not a substitute for checking the configuration and service files on the target host. The repository does not include production credentials, database backups, or host-specific systemd unit files.

### 1. Prepare the host

Install and configure:

- A supported Linux server.
- Python 3.12 or a compatible supported Python release.
- PostgreSQL.
- A syslog receiver capable of writing router messages to the per-source file layout described below.
- Network access from the log server to the routers' management/API addresses.
- Network access from the routers to the log server's syslog listener.

Create the application directory at:

```text
/opt/nustech-logserver
```

### 2. Create the database

Create the application database and the two database roles used by the application:

- `nustech_log` — normal application and collector database access.
- `nustech_admin` — restricted administrative operations such as user and router credential management.

Apply the schema and grants as a PostgreSQL administrator:

```bash
sudo -u postgres psql -d nustech_logs -f /opt/nustech-logserver/config/schema.sql
sudo -u postgres psql -d nustech_logs -f /opt/nustech-logserver/config/grants.sql
```

Create the database and roles, and set their passwords before running these commands. Review the SQL and grants for your deployment before applying them.

### 3. Create the Python environment

From the project directory:

```bash
cd /opt/nustech-logserver
python3 -m venv venv
./venv/bin/pip install --upgrade pip
./venv/bin/pip install -r requirements.txt
```

### 4. Configure private runtime settings

The application expects private configuration outside the public repository:

| File | Purpose |
|---|---|
| `/opt/nustech-logserver/config/router.ini` | Database connection and legacy/global RouterOS API fallback settings. |
| `/etc/nustech-logserver/security.ini` | Administrative database credentials, session secret and Fernet encryption key. |
| `/etc/nustech-logserver/pgpass` | PostgreSQL password for the application database connection. |

Start from the example files:

```bash
sudo install -d -m 750 /etc/nustech-logserver
cp config/router.ini.example config/router.ini
sudo cp config/security.ini.example /etc/nustech-logserver/security.ini
```

Edit the copied files with your own values. Do not commit them. Restrict file ownership and permissions so only the required service account and administrators can read them.

**Important:** keep the existing Fernet key when upgrading an installation that already has encrypted router API credentials. Replacing that key without a planned credential re-encryption process makes existing encrypted credentials unreadable.

### 5. Configure syslog file delivery

The collectors expect router log files at:

```text
/var/log/mikrotik/<router-source-ip>/router.log
```

For example:

```text
/var/log/mikrotik/192.0.2.10/router.log
```

Configure the host syslog service to:

1. Receive messages from the routers on the chosen syslog transport and port.
2. Separate messages by the router's configured source IP.
3. Write each router's messages to the expected `router.log` path.
4. Grant the collector service account read access to those files and directories.

The syslog daemon configuration is host-specific and is not generated automatically by this application. Confirm the actual source IP seen by the syslog server matches the router's `syslog_source_ip` value in Router Management.

### 6. Create the first administrator

After the private configuration and database are ready:

```bash
cd /opt/nustech-logserver
./venv/bin/python scripts/create_admin.py
```

The script prompts for an administrator username and password. It refuses to bootstrap another administrator if an administrator already exists.

### 7. Add routers and start collectors

Sign in to the dashboard and add each router with its management IP, syslog source IP and required collection roles. Add RouterOS API credentials where PPPoE polling is required.

Before enabling collection, verify:

- The API is reachable from the log server.
- The API account has only the permissions required for collection.
- The syslog source IP matches the actual message source.
- The host syslog service is writing to the expected file path.
- The collector service account can read the log files.
- The database schema and grants are in place.

Create service definitions for the web application and each collector using the actual paths, service account and startup requirements of the host. Service units are intentionally not presented here as universal because they depend on the deployment.

## RouterOS logging compatibility

The traffic parser recognizes both the current Nustech tags and legacy Stargate tags:

- `NUSTECH-TRAFFIC`
- `NUSTECH-TCP-FIN`
- `STARGATE-TRAFFIC`
- `STARGATE-TCP-FIN`

This allows an existing deployment to retain its current router logging tags while the application is rebranded. Router-side logging and firewall/mangle rules must still be configured to emit the fields the parser needs.

## Security first

A log server can contain sensitive subscriber identifiers, IP addresses, MAC addresses, traffic metadata and router events. Treat it as production infrastructure.

- **Keep secrets out of Git:** never commit `router.ini`, `security.ini`, `pgpass`, API passwords, database dumps, private keys, certificates or real customer logs.
- **Use encrypted transport:** protect dashboard access with HTTPS. Use RouterOS API-SSL on a trusted management network and validate certificates where supported.
- **Restrict network exposure:** allow syslog only from known router addresses; restrict API access to the log server; do not expose PostgreSQL publicly.
- **Protect the host:** run services with dedicated, least-privilege accounts and restrict access to application logs and configuration files.
- **Protect credentials:** use strong unique passwords, preserve the Fernet key for existing encrypted credentials and rotate any secret that may have been exposed.
- **Back up carefully:** encrypt database backups, restrict access and test restoration procedures.
- **Limit user visibility:** assign standard users only the routers they are authorized to inspect.

The application includes password hashing, CSRF checks, session-based authentication and router-level access checks. These controls do not replace HTTPS, operating-system permissions, firewall rules or secure credential management.

## Upgrading an existing Stargate Logserver installation

An upgrade must preserve the existing database records and the encryption key used for stored router credentials.

The repository includes migration scripts for the database rename and schema upgrade. **Do not run them blindly on a production host.**

Before upgrading:

1. Take and verify a restricted, encrypted database backup.
2. Identify the actual application path, database/role names, service names and service account.
3. Stop the web application and collectors before database maintenance.
4. Review the migration SQL against the live database.
5. Preserve the current Fernet key and securely update private configuration.
6. Apply the migration only after the backup and rollback plan are confirmed.
7. Verify login, router access, historical sessions, traffic search, events and NAT associations before restarting collectors.

See the SQL files under `migrations/` and the example configuration files for the repository-side migration references. Host-specific deployment steps must be adapted to the actual server.

## Validation

Run a Python syntax check from the repository root:

```bash
python3 -m compileall -q app collectors scripts
```

Then validate the application and its dependencies in the target environment:

- Database connectivity and schema compatibility.
- Administrator login and standard-user router restrictions.
- Router API connectivity and PPPoE session polling.
- Syslog reception and file permissions.
- Traffic parsing and subscriber correlation.
- Router event collection.
- CSV/PDF exports and optional NAT observations.
- Collector restart and checkpoint recovery.

A successful syntax check does not prove that the database, RouterOS API, syslog pipeline or production service configuration is correct.

## Troubleshooting guide

| Symptom | First things to check |
|---|---|
| No router events appear | Confirm syslog reception, source IP mapping, file path and event collector read permissions. |
| Traffic search is empty | Confirm traffic logging tags are enabled, messages reach the expected file, and the traffic collector is running. |
| Traffic appears without a subscriber | Check that the log line contains the expected PPPoE interface/user context and that session data is available for correlation. |
| PPPoE sessions are stale or missing | Check RouterOS API reachability, API account permissions, credentials, API port/SSL settings and collector status. |
| Router is not associated with incoming logs | Compare the source IP in the syslog file path with the router's configured `syslog_source_ip`. |
| Existing API credentials stop decrypting after an upgrade | Verify that the original Fernet key is still configured; do not generate a replacement key as a troubleshooting shortcut. |
| Collector cannot read a router log | Check directory traversal permissions, file ownership, log rotation behavior and the collector service account. |

## Project principles

- **Subscriber identity comes from the distribution/access side.** A NAT router is not a second subscriber source.
- **Collection is modular.** PPPoE polling and syslog processing have separate responsibilities.
- **History matters.** Upgrade procedures prioritize retaining existing session, traffic and event records.
- **Router discovery is data-driven.** The event collector discovers enabled router sources from PostgreSQL rather than requiring router IPs to be hard-coded in its source.
- **Compatibility is intentional.** Legacy Stargate traffic tags remain supported.

## Contributing and responsible use

Issues and pull requests are welcome. When reporting a problem, include the relevant application version/commit, Python and PostgreSQL versions, collector name and a sanitized error message.

Do not attach production database dumps, subscriber records, router backups, credentials, private keys or unredacted traffic logs to public issues.

---

<p align="center">
  <strong>Nustech Logserver</strong><br>
  Built to make network operations evidence easier to find, correlate and act on.
</p>
