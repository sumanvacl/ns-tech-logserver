#!/usr/bin/env bash
# Create a private, host-level Nustech Logserver migration backup.
# Run as root. NEVER commit the resulting archive to GitHub.
set -Eeuo pipefail
umask 077

APP_DIR="${APP_DIR:-/opt/nustech-logserver}"
BACKUP_DIR="${BACKUP_DIR:-/root/nustech-logserver-backups}"
STAMP="$(date +%Y%m%d-%H%M%S)"
ARCHIVE="${BACKUP_DIR}/nustech-logserver-host-${STAMP}.tar.gz"

if [[ $EUID -ne 0 ]]; then
  echo "Run this script as root: sudo $0" >&2
  exit 1
fi
if [[ ! -d "$APP_DIR" ]]; then
  echo "Application directory not found: $APP_DIR" >&2
  exit 1
fi
install -d -m 0700 "$BACKUP_DIR"
WORK="$(mktemp -d "${BACKUP_DIR}/.work-${STAMP}.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

mkdir -p "$WORK"/{application,postgresql,system,systemd,rsyslog,network,scheduled-tasks,private-config}

echo "[1/8] Recording OS and package inventory"
cp /etc/os-release "$WORK/system/os-release"
uname -a > "$WORK/system/uname.txt"
dpkg-query -W -f='${binary:Package}\t${Version}\n' > "$WORK/system/packages.tsv"
apt-mark showmanual > "$WORK/system/apt-manual-packages.txt"
python3 --version > "$WORK/system/python-version.txt" 2>&1 || true
if [[ -x "$APP_DIR/venv/bin/python" ]]; then
  "$APP_DIR/venv/bin/python" --version > "$WORK/system/app-python-version.txt" 2>&1
  "$APP_DIR/venv/bin/pip" freeze > "$WORK/system/python-requirements-lock.txt"
fi
pg_config --version > "$WORK/system/postgresql-client-version.txt" 2>&1 || true

echo "[2/8] Archiving application source (including private runtime config)"
tar -czf "$WORK/application/application.tar.gz" \
  --exclude="$(basename "$APP_DIR")/venv" --exclude="$(basename "$APP_DIR")/.git" \
  --exclude="$(basename "$APP_DIR")/__pycache__" --exclude="*.pyc" \
  --exclude="$(basename "$APP_DIR")/logs" -C "$(dirname "$APP_DIR")" "$(basename "$APP_DIR")"

echo "[3/8] Backing up PostgreSQL databases and roles"
if ! command -v pg_dumpall >/dev/null; then
  echo "pg_dumpall not found; install PostgreSQL client tools first." >&2
  exit 1
fi
runuser -u postgres -- pg_dumpall --clean --if-exists > "$WORK/postgresql/cluster.sql"
chmod 0600 "$WORK/postgresql/cluster.sql"
runuser -u postgres -- psql -Atc "SELECT version();" > "$WORK/postgresql/server-version.txt"
runuser -u postgres -- psql -Atc "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname;" > "$WORK/postgresql/databases.txt"

echo "[4/8] Saving service definitions and status"
systemctl list-unit-files --type=service > "$WORK/systemd/unit-files.txt"
systemctl list-units --type=service --all > "$WORK/systemd/unit-status.txt"
while IFS= read -r unit; do
  [[ -n "$unit" ]] || continue
  systemctl cat "$unit" > "$WORK/systemd/$unit.txt" 2>&1 || true
done < <(systemctl list-unit-files --type=service --no-legend | awk '$1 ~ /(nustech|logserver|stargate|pppoe|traffic|event)/ {print $1}')

# Preserve custom unit files and drop-ins relevant to this application.
for d in /etc/systemd/system /usr/lib/systemd/system; do
  [[ -d "$d" ]] || continue
  find "$d" -maxdepth 3 -type f \
    \( -iname '*nustech*' -o -iname '*logserver*' -o -iname '*stargate*' \
       -o -iname '*pppoe*collector*' -o -iname '*traffic*collector*' -o -iname '*event*collector*' \) \
    -exec cp --parents -a {} "$WORK/systemd/" \; 2>/dev/null || true
done

echo "[5/8] Saving rsyslog and PostgreSQL configuration"
[[ ! -f /etc/rsyslog.conf ]] || cp -a /etc/rsyslog.conf "$WORK/rsyslog/"
[[ ! -d /etc/rsyslog.d ]] || cp -a /etc/rsyslog.d "$WORK/rsyslog/"
[[ ! -d /etc/postgresql ]] || cp -a /etc/postgresql "$WORK/postgresql/"
[[ ! -d /etc/nustech-logserver ]] || cp -a /etc/nustech-logserver "$WORK/private-config/"

echo "[6/8] Saving network, firewall and scheduled-task inventory"
for f in /etc/hostname /etc/hosts /etc/netplan; do
  [[ ! -e "$f" ]] || cp -a --parents "$f" "$WORK/network/"
done
iptables-save > "$WORK/network/iptables.v4" 2>/dev/null || true
ip6tables-save > "$WORK/network/iptables.v6" 2>/dev/null || true
ufw status verbose > "$WORK/network/ufw-status.txt" 2>&1 || true
ss -tulpn > "$WORK/network/listening-ports.txt"
ip -brief address > "$WORK/network/ip-addresses.txt"
ip route > "$WORK/network/routes.txt"
[[ ! -f /etc/crontab ]] || cp -a /etc/crontab "$WORK/scheduled-tasks/"
[[ ! -d /etc/cron.d ]] || cp -a /etc/cron.d "$WORK/scheduled-tasks/"
systemctl list-timers --all > "$WORK/scheduled-tasks/timers.txt"

echo "[7/8] Writing restore notes and manifest"
cat > "$WORK/RESTORE-NOTES.txt" <<'NOTES'
NUSTECH LOGSERVER HOST BACKUP
=============================

This archive contains application files (including private runtime configuration),
a PostgreSQL cluster dump, package inventories, service definitions, rsyslog and
PostgreSQL configuration, and network/service inventories.

SECURITY:
- This archive contains credentials, encryption keys, database contents and possibly
  subscriber/customer information. Keep it root-only and encrypt it for off-host storage.
- NEVER commit this archive, SQL dump, private config, logs or credentials to GitHub.
- Restrict access to the backup and securely delete temporary copies after migration.

RESTORE OVERVIEW:
1. Install a supported Ubuntu release and the package set documented in
   docs/RESTORE.md.
2. Install the same PostgreSQL major version recorded in system/postgresql-client-version.txt.
3. Restore PostgreSQL using: sudo -u postgres psql -d postgres -f postgresql/cluster.sql
   Only do this on a fresh target cluster; it may drop/replace objects.
4. Extract application/application.tar.gz into /opt.
5. Recreate the venv using the app's requirements.txt (or the captured lock file).
6. Review and restore private-config and systemd definitions; adjust paths, users,
   IP addresses, firewall rules and interface names for the new host.
7. Restore rsyslog rules and ensure UDP/514 is allowed only from trusted router sources.
8. Run systemctl daemon-reload, enable/start services, then verify health, DB access,
   router access, syslog reception and collector status.
9. Do not start collectors until application config, DB and permissions are verified.

The archive intentionally records network and firewall settings but does not apply them.
NOTES

cat > "$WORK/system/backup-manifest.txt" <<EOF
created_at=$STAMP
hostname=$(hostname)
application_dir=$APP_DIR
os=$( . /etc/os-release && echo "$PRETTY_NAME" )
EOF

echo "[8/8] Creating archive and checksum"
tar -czf "$ARCHIVE" -C "$WORK" .
chmod 0600 "$ARCHIVE"
sha256sum "$ARCHIVE" > "$ARCHIVE.sha256"
chmod 0600 "$ARCHIVE.sha256"

echo "Backup complete: $ARCHIVE"
du -h "$ARCHIVE"
echo "Verify with: sha256sum -c '$ARCHIVE.sha256'"
