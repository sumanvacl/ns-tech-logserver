# Host backup and migration

This repository contains deployment instructions and scripts, not production backup data.

## Create a complete host backup

Run on the existing Ubuntu Logserver:

```bash
sudo install -m 0750 scripts/backup_host.sh /usr/local/sbin/nustech-backup
sudo /usr/local/sbin/nustech-backup
```

The script creates a root-only archive under `/root/nustech-logserver-backups/`.
It includes:

- Application tree, including private runtime configuration under the application directory
- PostgreSQL cluster dump (databases, roles and global objects)
- `/etc/nustech-logserver/`
- Relevant systemd unit files and drop-ins
- rsyslog and PostgreSQL configuration
- OS/package and Python dependency inventories
- Network, firewall, listening-port and scheduled-task inventories

It excludes the Python virtual environment, Git metadata, application log folder and live
MikroTik log contents. The archive is sensitive and must never be committed to GitHub.

## Prepare a fresh Ubuntu host

Use Ubuntu 24.04 LTS (or the same supported release as the source host). Copy the repository
to the new host and run:

```bash
sudo bash scripts/install_dependencies.sh
```

Check the PostgreSQL major version on the source and target before restoring. PostgreSQL
major versions should match for this migration workflow.

## Restore sequence

1. Transfer the archive securely and verify its checksum:

   ```bash
   sha256sum -c nustech-logserver-host-YYYYMMDD-HHMMSS.tar.gz.sha256
   ```

2. Inspect the archive before extraction. Extract it into a root-only directory:

   ```bash
   sudo install -d -m 0700 /root/nustech-restore
   sudo tar -xzf nustech-logserver-host-YYYYMMDD-HHMMSS.tar.gz -C /root/nustech-restore
   ```

3. **Only on a fresh target PostgreSQL cluster**, restore the cluster dump:

   ```bash
   sudo -u postgres psql -d postgres -f /root/nustech-restore/postgresql/cluster.sql
   ```

   This is a cluster-level restore and may create, drop or replace roles/databases. Do not
   run it against a target that already contains data you need to keep.

4. Extract the application archive into `/opt`. Review ownership and permissions:

   ```bash
   sudo tar -xzf /root/nustech-restore/application/application.tar.gz -C /opt
   sudo chown -R root:root /opt/nustech-logserver
   ```

   Match the application service account and directory permissions to the source host
   before starting services.

5. Recreate the virtual environment:

   ```bash
   cd /opt/nustech-logserver
   sudo python3 -m venv venv
   sudo ./venv/bin/pip install --upgrade pip
   sudo ./venv/bin/pip install -r requirements.txt
   ```

6. Review and restore private configuration, systemd units, rsyslog and PostgreSQL
   configuration from the archive. Preserve the original Fernet key in
   `/etc/nustech-logserver/security.ini`; otherwise stored RouterOS API credentials
   cannot be decrypted. Never copy old network addresses blindly.

7. Run `sudo systemctl daemon-reload`. Validate database connectivity, file permissions,
   application health, router API access, syslog reception and collector status. Enable
   and start collectors only after validation.

## Important limitations

- The script records network/firewall settings but does not automatically apply them.
  Review interface names, IP addresses, routes and firewall rules for the new host.
- It does not include the contents of `/var/log/mikrotik/`. Those logs can be large and
  may contain subscriber/customer data. Back them up separately only if required.
- It does not capture every host setting (for example, TLS certificates managed outside
  the application, external DNS, hypervisor settings or upstream firewall configuration).
- Keep at least one encrypted off-host copy of the archive. It contains production secrets
  and a complete database dump.
