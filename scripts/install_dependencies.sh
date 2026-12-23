#!/usr/bin/env bash
# Base OS packages for a fresh Nustech Logserver host.
set -Eeuo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl openssh-client \
  python3 python3-venv python3-pip python3-dev \
  build-essential libpq-dev \
  postgresql postgresql-contrib postgresql-client \
  rsyslog logrotate

echo
echo "Base dependencies installed."
echo "Next: install project Python dependencies from requirements.txt in a venv."
echo "Check PostgreSQL major version against the source backup before restoring."
