# Nustech Logserver

Nustech Logserver is a Python/FastAPI and PostgreSQL application for centralized MikroTik RouterOS logging, PPPoE session visibility, subscriber traffic search, router events, and optional NAT-address observations.

## Included components

- **Web dashboard**: authenticated dashboard, PPPoE sessions, traffic monitoring, subscriber log search, router events, collector status, router management, and user management.
- **PPPoE collector**: polls enabled PPPoE routers and reconciles active sessions every 60 seconds.
- **Traffic collector**: tails MikroTik syslog files, correlates traffic records with PPPoE sessions, and records NAT public-address observations.
- **Event collector**: tails router event logs and discovers source routers from enabled router records in PostgreSQL.
- **Router Management**: supports separate distribution and NAT router roles. NAT association is optional; a NAT router is not treated as a separate PPPoE subscriber source.
- **Access control**: admin and standard-user roles, with router-level access assignments.

## Important security note

Never commit `config/router.ini`, `/etc/nustech-logserver/security.ini`, a PostgreSQL password file, private keys, router credentials, production logs, database dumps, or customer traffic/session data. The example configuration files contain placeholders only. The `.gitignore` file excludes the common secret and runtime artifacts.

The archive used to prepare this repository contained live credentials and a production database dump. Rotate the exposed PostgreSQL and RouterOS API passwords before production use. Keep a secure offline backup of the existing database.

## Project layout

```text
app/                  FastAPI routes, authentication, database access, templates
collectors/           PPPoE, traffic/NAT, and router-event collectors
config/schema.sql     Idempotent initial schema and additive compatibility columns
config/router.ini.example
config/security.ini.example
config/grants.sql
migrations/            Existing database rename and upgrade instructions
scripts/create_admin.py
requirements.txt
```

## Runtime paths

The application expects to be installed at `/opt/nustech-logserver`.

Private runtime configuration is stored outside the repository:

- `/opt/nustech-logserver/config/router.ini`
- `/etc/nustech-logserver/security.ini`
- `/etc/nustech-logserver/pgpass`

The syslog collectors read `/var/log/mikrotik/<router-source-ip>/router.log`.

## Existing installation: safe rebrand and database rename

Do not run a blind text replacement against the production database. Existing session, traffic, event, and user records do not need their contents rewritten to change the product name. Rename PostgreSQL objects and update application configuration while retaining the same database contents.

1. **Back up first.** Save a restricted, encrypted/off-host copy of the database. Example:

   ```bash
   sudo -u postgres pg_dump -Fc stargate_logs > /root/stargate_logs_pre_nustech.dump
   chmod 600 /root/stargate_logs_pre_nustech.dump
   ```

2. **Stop the current web application and all collectors.** Use the actual service names configured on the server. Do not continue while any process is writing to the database.

3. **Move the application directory** (adjust only if the current path differs):

   ```bash
   sudo mv /opt/stargate-logserver /opt/nustech-logserver
   ```

4. **Rename PostgreSQL database and roles.** Run as a PostgreSQL administrator, connected to the maintenance database. The migration terminates remaining connections to the old database and conditionally renames the existing objects:

   ```bash
   sudo -u postgres psql -d postgres -f /opt/nustech-logserver/migrations/001_rename_postgres_objects.sql
   ```

   The expected names are `stargate_logs` → `nustech_logs`, `stargate_log` → `nustech_log`, and `stargate_admin` → `nustech_admin`. If your live installation uses different role names, inspect `pg_roles` first and adjust the migration; do not create duplicate roles blindly.

5. **Rotate the PostgreSQL passwords.** Use `sudo -u postgres psql -d postgres`, then `\password nustech_log` and `\password nustech_admin`. Update the private passfile and `security.ini` with the new values. A PostgreSQL passfile line has this format:

   ```text
   127.0.0.1:5432:nustech_logs:nustech_log:REPLACE_WITH_NEW_PASSWORD
   ```

   Protect it with `chmod 600 /etc/nustech-logserver/pgpass`.

6. **Create private configuration files.** Copy the examples and set actual values:

   ```bash
   sudo install -d -m 750 /etc/nustech-logserver
   cp /opt/nustech-logserver/config/router.ini.example /opt/nustech-logserver/config/router.ini
   sudo cp /opt/nustech-logserver/config/security.ini.example /etc/nustech-logserver/security.ini
   sudo chmod 640 /etc/nustech-logserver/security.ini
   ```

   Set the `[database]` values in `router.ini` to the new database, role, and passfile. Set the `[database]` password in `security.ini` for `nustech_admin`.

   **Preserve the existing Fernet key.** Copy the current production `fernet_key` value from the old private `security.ini` into the new file. Router API passwords stored in `router_api_credentials` are encrypted with that key; generating a replacement key makes those existing credentials undecryptable. You may generate a new session secret if desired; this logs out existing browser sessions but does not affect encrypted router credentials.

7. **Apply the additive schema migration** only after verifying the backup and new database name:

   ```bash
   sudo -u postgres psql -d nustech_logs -f /opt/nustech-logserver/migrations/002_schema_upgrade.sql
   ```

   This runs the idempotent schema file. It creates missing application tables and adds the IPv4/IPv6, NAT, router configuration, access-control, and collector checkpoint structures expected by this source tree. Review the SQL against your live schema before applying it to a production database.

8. **Update grants** if needed:

   ```bash
   sudo -u postgres psql -d nustech_logs -f /opt/nustech-logserver/config/grants.sql
   ```

9. **Rebuild the Python environment** (do not copy the old virtual environment):

   ```bash
   cd /opt/nustech-logserver
   python3 -m venv venv
   ./venv/bin/pip install --upgrade pip
   ./venv/bin/pip install -r requirements.txt
   ```

10. **Update service definitions.** Replace old application paths and interpreter paths with `/opt/nustech-logserver` and `/opt/nustech-logserver/venv/bin/python`. Ensure the web service and collectors can read their configuration, database passfile, and MikroTik log files. Do not make the private configuration files world-readable.

11. **Verify before enabling collectors.** First run the schema check and application health endpoint, then verify login, router list, user access, PPPoE session data, historical traffic search, event history, and NAT association. Start collectors only after those checks pass.

## Fresh installation (new database)

1. Create PostgreSQL login roles `nustech_log` and `nustech_admin` with strong, unique passwords, and create database `nustech_logs`.
2. Apply `config/schema.sql` as a database administrator.
3. Apply `config/grants.sql`.
4. Create the private runtime configuration files as described above. Generate a new Fernet key and session secret for a genuinely new installation.
5. Create a Python virtual environment and install `requirements.txt`.
6. Run the initial administrator bootstrap once:

   ```bash
   cd /opt/nustech-logserver
   ./venv/bin/python scripts/create_admin.py
   ```

7. Configure MikroTik syslog delivery to the server and add routers through Router Management. The event and traffic collectors discover enabled routers with a `syslog_source_ip` value in the database.

## MikroTik log-tag compatibility

The traffic parser accepts both `NUSTECH-TRAFFIC` / `NUSTECH-TCP-FIN` and the previously deployed `STARGATE-TRAFFIC` / `STARGATE-TCP-FIN` tags. This is intentional compatibility: existing router logging rules do not need to be changed during the application rebrand. New RouterOS rules may use the Nustech tag names. Existing historical event text is not rewritten.

## Database responsibilities

- `nustech_log` is used by the web app and collectors. The web application's normal read connection sets the PostgreSQL session to read-only; collectors use the same login for their required inserts and updates.
- `nustech_admin` is used for authenticated dashboard administration, user management, and router credential management.
- Router API passwords are encrypted in `router_api_credentials` using the Fernet key stored in `/etc/nustech-logserver/security.ini`.

## Known items to validate on the production host

The uploaded source did not include the live service unit files, the private `security.ini`, or the live PostgreSQL grants. A production database dump was present in the archive but was deliberately excluded from this repository and was not restored or inspected. Therefore this repository does not claim those host-specific settings have been migrated. In particular:

- Verify the actual systemd service names, service account, log-file permissions, and startup order.
- Verify the existing role names and grants before running the rename and grants scripts.
- Verify `router_api_credentials.encrypted_password` is a `BYTEA` column (the application stores Fernet token bytes).
- Confirm RouterOS API transport settings. The previous configuration used non-SSL API access; use API-SSL with certificate validation and restricted source addresses where supported before exposing API access beyond a trusted management network.
- Keep the original Fernet key to decrypt router credentials already stored in PostgreSQL.

## Validation

Run Python syntax checks from the project root:

```bash
python3 -m compileall -q app collectors scripts
```

Then perform the live integration checks listed in the existing-installation procedure. Syntax checks do not verify database compatibility, RouterOS connectivity, syslog permissions, or service startup.


## Host backup and migration

For a repeatable host-level backup and a fresh-server package baseline, see
[`docs/RESTORE.md`](docs/RESTORE.md).

- `scripts/backup_host.sh` creates a root-only archive containing the application
  tree, PostgreSQL cluster dump, private runtime configuration, relevant systemd
  units, rsyslog/PostgreSQL configuration, and host package/network inventories.
- `scripts/install_dependencies.sh` installs the base Ubuntu packages needed
  before restoring the application and database.

Run the backup on the source server:

```bash
sudo bash scripts/backup_host.sh
```

The resulting archive is written under
`/root/nustech-logserver-backups/`. It contains production credentials,
encryption keys and database contents. **Never upload the archive or its checksum
contents to this public source repository.** Store it encrypted and restrict
access. The script records network/firewall settings for review but does not
automatically apply them on the destination host.
