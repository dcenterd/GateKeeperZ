#!/bin/sh
# MikroTik Traffic Checker - uninstaller.
#   sudo ./uninstall.sh          remove service + program, KEEP database, backups and config
#   sudo ./uninstall.sh --purge  remove everything, including the database and the service user
set -eu
APP_NAME="mikrotik-usage"
APP_DIR="${APP_DIR:-/opt/$APP_NAME}"
DATA_DIR="${DATA_DIR:-/var/lib/$APP_NAME}"
CONF_DIR="${CONF_DIR:-/etc/$APP_NAME}"
SVC_USER="${SVC_USER:-$APP_NAME}"
PURGE=0
case "${1:-}" in --purge) PURGE=1 ;; "") ;; *) echo "Usage: $0 [--purge]"; exit 1 ;; esac
[ "$(id -u)" -eq 0 ] || { echo "Run as root."; exit 1; }

if [ "$PURGE" = 1 ]; then
  printf 'This deletes the database and all backups in %s. Type YES to continue: ' "$DATA_DIR"
  read -r ok </dev/tty || ok=""
  [ "$ok" = YES ] || { echo "Cancelled."; exit 0; }
fi

echo "==> Stopping and removing the service"
if [ -f "/etc/systemd/system/$APP_NAME.service" ]; then
  systemctl disable --now "$APP_NAME" 2>/dev/null || true
  rm -f "/etc/systemd/system/$APP_NAME.service"
  systemctl daemon-reload 2>/dev/null || true
fi
if [ -f "/etc/init.d/$APP_NAME" ]; then
  if command -v rc-service >/dev/null 2>&1; then rc-service "$APP_NAME" stop 2>/dev/null || true; rc-update del "$APP_NAME" default 2>/dev/null || true
  else "/etc/init.d/$APP_NAME" stop 2>/dev/null || true
    command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f "$APP_NAME" remove >/dev/null 2>&1 || true
    command -v chkconfig >/dev/null 2>&1 && chkconfig --del "$APP_NAME" >/dev/null 2>&1 || true
  fi
  rm -f "/etc/init.d/$APP_NAME" "/etc/conf.d/$APP_NAME"
fi

echo "==> Removing program files $APP_DIR"
rm -rf "$APP_DIR"

if [ "$PURGE" = 1 ]; then
  echo "==> Removing data, config, log and user"
  rm -rf "$DATA_DIR" "$CONF_DIR" "/var/log/$APP_NAME.log"
  if id "$SVC_USER" >/dev/null 2>&1; then
    if command -v userdel >/dev/null 2>&1; then userdel "$SVC_USER" 2>/dev/null || true
    else deluser "$SVC_USER" 2>/dev/null || true; fi
  fi
  echo "Done. Everything is removed."
else
  echo "Done. Kept: $DATA_DIR (database, backups) and $CONF_DIR (settings)."
  echo "Re-running install.sh later will offer to keep using them."
fi
