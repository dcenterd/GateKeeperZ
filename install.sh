#!/bin/sh
# GateKeeperZ - installer wizard for any Linux.
#
#   sudo ./install.sh              interactive wizard (install, upgrade or reconfigure)
#   sudo ./install.sh --upgrade    non-interactive: update the program files of an existing install, keep data
#   sudo ADMIN_PASSWORD=... MT_HOST=... ./install.sh --unattended
#                                  no questions: answers come from environment variables (MT_HOST, MT_SNMP_COMMUNITY,
#                                  MT_IFACE, WEB_PORT, MT_WIFI, MT_PUBLIC, ADMIN_USER, ADMIN_PASSWORD, ...), else defaults
#
# What it sets up:
#   /opt/mikrotik-usage                 program files + Python venv (Flask)
#   /var/lib/mikrotik-usage             usage.db, netflow.db, backups   (owned by the service user)
#   /etc/mikrotik-usage/mikrotik-usage.env   configuration (MT_* variables)
#   service "mikrotik-usage"            systemd, OpenRC or SysV init - whichever this machine uses
#
# Paths and names can be changed before running:  APP_DIR=/srv/mt DATA_DIR=/srv/mt-data sudo -E ./install.sh
set -eu

APP_NAME="mikrotik-usage"
APP_DIR="${APP_DIR:-/opt/$APP_NAME}"
DATA_DIR="${DATA_DIR:-/var/lib/$APP_NAME}"
CONF_DIR="${CONF_DIR:-/etc/$APP_NAME}"
ENV_FILE="$CONF_DIR/$APP_NAME.env"
SVC_USER="${SVC_USER:-$APP_NAME}"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_FILES="mikrotik_usage.py check_today.py requirements.txt"      # plus the gatekeeperz/ folder (the program itself)

# ------------------------------------------------------------------ helpers
if [ -t 1 ]; then B="$(printf '\033[1m')"; G="$(printf '\033[32m')"; Y="$(printf '\033[33m')"; R="$(printf '\033[31m')"; N="$(printf '\033[0m')"
else B=""; G=""; Y=""; R=""; N=""; fi
say()  { printf '%s==>%s %s\n' "$G$B" "$N" "$*"; }
warn() { printf '%s!!%s  %s\n' "$Y$B" "$N" "$*"; }
die()  { printf '%sERROR:%s %s\n' "$R$B" "$N" "$*" >&2; exit 1; }

UNATTENDED=0
ask() {        # ask VAR "Question" "default"   (unattended: keep VAR from the environment, else the default)
  _var="$1"; _q="$2"; _def="${3:-}"
  if [ "$UNATTENDED" = 1 ]; then
    eval "_cur=\${$_var:-}"
    [ -n "$_cur" ] || { _cur="$_def"; eval "$_var=\$_def"; }
    printf '%s: %s\n' "$_q" "$_cur"; return 0
  fi
  if [ -n "$_def" ]; then printf '%s [%s]: ' "$_q" "$_def"; else printf '%s: ' "$_q"; fi
  read -r _ans </dev/tty || _ans=""
  [ -z "$_ans" ] && _ans="$_def"
  eval "$_var=\$_ans"
}
ask_yn() {     # ask_yn "Question" y|n  -> exit status 0 = yes
  _d="$2"
  if [ "$UNATTENDED" = 1 ]; then printf '%s: %s\n' "$1" "$_d"; [ "$_d" = y ]; return; fi
  if [ "$_d" = y ]; then printf '%s [Y/n]: ' "$1"; else printf '%s [y/N]: ' "$1"; fi
  read -r _ans </dev/tty || _ans=""
  [ -z "$_ans" ] && _ans="$_d"
  case "$_ans" in y|Y|yes|YES|Yes) return 0 ;; *) return 1 ;; esac
}
ask_secret() { # ask_secret VAR "Question"  (not echoed)
  _var="$1"
  [ "$UNATTENDED" = 1 ] && return 0      # keeps the value from the environment
  printf '%s: ' "$2"
  stty -echo </dev/tty 2>/dev/null || true
  read -r _ans </dev/tty || _ans=""
  stty echo </dev/tty 2>/dev/null || true
  printf '\n'
  eval "$_var=\$_ans"
}
valid_port() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
env_get() {    # env_get KEY  -> value from an existing env file (empty if missing)
  [ -f "$ENV_FILE" ] || return 0
  sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1 | sed "s/^'\(.*\)'\$/\1/; s/^\"\(.*\)\"\$/\1/"
}
q() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }   # shell-quote a value

# ------------------------------------------------------------------ checks
[ "$(id -u)" -eq 0 ] || die "Run as root:  sudo ./install.sh   (or: su -c ./install.sh)"
[ "$(uname -s)" = Linux ] || die "This installer is for Linux."
for f in $APP_FILES; do [ -f "$SRC_DIR/$f" ] || die "Missing $f next to install.sh - run it from the unpacked folder."; done
[ -f "$SRC_DIR/gatekeeperz/app.py" ] || die "Missing the gatekeeperz folder next to install.sh - run it from the unpacked folder."

MODE="wizard"
case "${1:-}" in
  --upgrade) MODE="upgrade" ;;
  --unattended) UNATTENDED=1 ;;
  -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
  "") ;;
  *) die "Unknown option: $1" ;;
esac

# ------------------------------------------------------------------ init system
detect_init() {
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then echo systemd
  elif command -v openrc-run >/dev/null 2>&1 || [ -x /sbin/openrc-run ]; then echo openrc
  elif [ -d /etc/init.d ]; then echo sysv
  else echo none; fi
}
INIT="$(detect_init)"

svc_stop() {
  case "$INIT" in
    systemd) systemctl stop "$APP_NAME" 2>/dev/null || true ;;
    openrc)  rc-service "$APP_NAME" stop 2>/dev/null || true ;;
    sysv)    [ -x "/etc/init.d/$APP_NAME" ] && "/etc/init.d/$APP_NAME" stop 2>/dev/null || true ;;
  esac
}
svc_start() {
  case "$INIT" in
    systemd) systemctl restart "$APP_NAME" ;;
    openrc)  rc-service "$APP_NAME" restart ;;
    sysv)    "/etc/init.d/$APP_NAME" restart ;;
  esac
}
svc_running() {
  case "$INIT" in
    systemd) systemctl is-active --quiet "$APP_NAME" ;;
    openrc)  rc-service "$APP_NAME" status >/dev/null 2>&1 ;;
    sysv)    "/etc/init.d/$APP_NAME" status >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

# ------------------------------------------------------------------ packages
install_packages() {
  say "Installing system packages (python3, venv, ping, openssl)"
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv python3-pip iputils-ping ca-certificates openssl >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3 python3-pip iputils ca-certificates openssl
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q python3 python3-pip iputils ca-certificates openssl
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive -q install python3 python3-pip iputils ca-certificates openssl
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed python python-pip iputils ca-certificates openssl >/dev/null
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache python3 py3-pip iputils ca-certificates openssl tzdata >/dev/null
  else
    warn "Unknown package manager: make sure python3 (3.9+ with venv) and ping are installed."
  fi
  command -v python3 >/dev/null 2>&1 || die "python3 is not installed."
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "Python 3.9 or newer is needed."
  python3 -c 'import venv, ensurepip' 2>/dev/null || {
    # Debian/Ubuntu split ensurepip into a versioned package (python3.X-venv)
    if command -v apt-get >/dev/null 2>&1; then
      PV="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "python$PV-venv" >/dev/null || true
    fi
  }
}

create_user() {
  if id "$SVC_USER" >/dev/null 2>&1; then return; fi
  say "Creating system user $SVC_USER"
  NOLOGIN="$(command -v nologin 2>/dev/null || echo /bin/false)"
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" --no-create-home --shell "$NOLOGIN" "$SVC_USER"
  elif command -v adduser >/dev/null 2>&1; then          # busybox / Alpine
    addgroup -S "$SVC_USER" 2>/dev/null || true
    adduser -S -D -H -h "$DATA_DIR" -s "$NOLOGIN" -G "$SVC_USER" "$SVC_USER"
  else
    die "No useradd/adduser found to create the service user."
  fi
}

install_program() {
  say "Copying program files to $APP_DIR"
  mkdir -p "$APP_DIR"
  # coming from the single-file version: keep that script (its page files stay too), so going back is one copy
  if [ -f "$APP_DIR/mikrotik_usage.py" ] && [ ! -d "$APP_DIR/gatekeeperz" ]; then cp -p "$APP_DIR/mikrotik_usage.py" "$APP_DIR/mikrotik_usage.py.bak"; fi
  for f in $APP_FILES; do install -m 644 "$SRC_DIR/$f" "$APP_DIR/$f"; done
  rm -rf "$APP_DIR/gatekeeperz.new"
  cp -R "$SRC_DIR/gatekeeperz" "$APP_DIR/gatekeeperz.new"
  find "$APP_DIR/gatekeeperz.new" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
  find "$APP_DIR/gatekeeperz.new" -type d -exec chmod 755 {} +
  find "$APP_DIR/gatekeeperz.new" -type f -exec chmod 644 {} +
  rm -rf "$APP_DIR/gatekeeperz"
  mv "$APP_DIR/gatekeeperz.new" "$APP_DIR/gatekeeperz"
  [ -f "$SRC_DIR/VERSION" ] && install -m 644 "$SRC_DIR/VERSION" "$APP_DIR/VERSION"
  install -m 755 "$SRC_DIR/uninstall.sh" "$APP_DIR/uninstall.sh" 2>/dev/null || true
  # launcher used by OpenRC / SysV / manual starts (systemd reads the env file itself)
  cat > "$APP_DIR/run.sh" <<EOF
#!/bin/sh
# Starts GateKeeperZ with the settings from $ENV_FILE
set -a; . "$ENV_FILE"; set +a
cd "$DATA_DIR"
exec "$APP_DIR/venv/bin/python" "$APP_DIR/mikrotik_usage.py"
EOF
  chmod 755 "$APP_DIR/run.sh"
  chown -R root:root "$APP_DIR"

  if [ ! -x "$APP_DIR/venv/bin/python" ]; then
    say "Creating Python virtual environment"
    python3 -m venv "$APP_DIR/venv" || die "Could not create a venv (install the python3-venv package)."
  fi
  say "Installing Flask into the venv"
  "$APP_DIR/venv/bin/python" -m pip install -q --disable-pip-version-check --upgrade pip >/dev/null 2>&1 || true
  "$APP_DIR/venv/bin/python" -m pip install -q --disable-pip-version-check -r "$APP_DIR/requirements.txt" || die "pip could not install Flask (no internet?)."
  "$APP_DIR/venv/bin/python" -m compileall -q "$APP_DIR/mikrotik_usage.py" "$APP_DIR/gatekeeperz" || die "The program files do not compile."
  find "$APP_DIR" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
}

make_dirs() {
  mkdir -p "$DATA_DIR/backups" "$CONF_DIR"
  chown -R "$SVC_USER:$SVC_USER" "$DATA_DIR"
  chmod 750 "$DATA_DIR"
  chown root:"$SVC_USER" "$CONF_DIR"       # OpenRC / SysV start the app as this user, which reads the file in here
  chmod 750 "$CONF_DIR"
}

# ------------------------------------------------------------------ SNMP probe (uses the app's own SNMP client)
snmp_probe() {   # prints interface names, one per line; non-zero exit if the router does not answer
  PYTHONDONTWRITEBYTECODE=1 MT_HOST="$1" MT_SNMP_COMMUNITY="$2" MT_SNMP_VERSION="$3" MT_SNMP_PORT="$4" MT_DB=/nonexistent/probe.db \
  timeout 20 "$APP_DIR/venv/bin/python" - "$APP_DIR" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from gatekeeperz.router.oids import OID_IFNAME, OID_SYS_DESCR
from gatekeeperz.router.snmp import snmp_get, snmp_walk
try:
    names = [v for _, v in snmp_walk(OID_IFNAME)]
    descr = snmp_get(OID_SYS_DESCR)
except Exception as e:
    print(f"no answer: {e}", file=sys.stderr); sys.exit(1)
print("#", next(iter(descr.values()), "") if isinstance(descr, dict) else descr)
for n in names: print(n)
PY
}

# ------------------------------------------------------------------ wizard
wizard() {
  printf '\n%sGateKeeperZ - setup wizard%s\n' "$B" "$N"
  echo "Press Enter to accept the value in [brackets]."
  echo
  echo "On the router first enable SNMP for this machine, e.g.:"
  echo "    /snmp set enabled=yes"
  echo "    /snmp community set [find default] name=public addresses=<this-machine-ip>/32"
  echo

  ask MT_HOST "Router IP address" "$(env_get MT_HOST)"
  [ -n "$MT_HOST" ] || MT_HOST="192.168.88.1"
  ask MT_SNMP_COMMUNITY "SNMP community" "$(env_get MT_SNMP_COMMUNITY)"
  [ -n "$MT_SNMP_COMMUNITY" ] || MT_SNMP_COMMUNITY="public"
  _d="$(env_get MT_SNMP_VERSION)"; ask MT_SNMP_VERSION "SNMP version (2c or 1)" "${_d:-2c}"
  case "$MT_SNMP_VERSION" in 1|2c) ;; *) warn "Using 2c"; MT_SNMP_VERSION=2c ;; esac
  while :; do _d="$(env_get MT_SNMP_PORT)"; ask MT_SNMP_PORT "SNMP port" "${_d:-161}"; valid_port "$MT_SNMP_PORT" && break; warn "Not a port number"; done

  IFACES=""
  if ask_yn "Test SNMP now and list the router's interfaces?" y; then
    if OUT="$(snmp_probe "$MT_HOST" "$MT_SNMP_COMMUNITY" "$MT_SNMP_VERSION" "$MT_SNMP_PORT" 2>&1)"; then
      printf '%sRouter answered:%s %s\n' "$G" "$N" "$(printf '%s\n' "$OUT" | sed -n 's/^# //p')"
      IFACES="$(printf '%s\n' "$OUT" | grep -v '^# ' || true)"
      echo "Interfaces:"; printf '%s\n' "$IFACES" | sed 's/^/    /' | head -40
    else
      warn "The router did not answer SNMP ($OUT)."
      warn "You can finish the install anyway and fix the router or the settings later."
    fi
  fi
  _d="$(env_get MT_IFACE)"; ask MT_IFACE "WAN interface name (the one facing the internet)" "${_d:-ether1}"
  if [ -n "$IFACES" ] && ! printf '%s\n' "$IFACES" | grep -qx "$MT_IFACE"; then warn "\"$MT_IFACE\" is not in the list above - check the name."; fi

  while :; do _d="$(env_get WEB_PORT)"; ask WEB_PORT "Web dashboard port" "${_d:-8080}"; valid_port "$WEB_PORT" && break; warn "Not a port number"; done

  _d="${MT_WIFI:-$(env_get MT_WIFI)}"
  if ask_yn "Track Wi-Fi clients per device?" "$([ "${_d:-1}" = 1 ] && echo y || echo n)"; then
    MT_WIFI=1
    _d="$(env_get MT_WIFI_SOURCE)"; ask MT_WIFI_SOURCE "Wi-Fi source: auto, snmp or rest (RouterOS 7 'wifi' package needs rest)" "${_d:-auto}"
    case "$MT_WIFI_SOURCE" in auto|snmp|rest) ;; *) MT_WIFI_SOURCE=auto ;; esac
    if [ "$MT_WIFI_SOURCE" != snmp ]; then
      echo "REST API login (a read-only router user; used as fallback for the Wi-Fi list)."
      _d="$(env_get MT_URL)"; ask MT_URL "Router REST base URL" "${_d:-http://$MT_HOST}"
      _d="$(env_get MT_USER)"; ask MT_USER "Router REST user" "${_d:-monitor}"
      ask_secret MT_PASS "Router REST password (Enter = keep current / empty)"
      [ -n "${MT_PASS:-}" ] || MT_PASS="$(env_get MT_PASS)"
    fi
  else
    MT_WIFI=0
  fi

  _d="${MT_PUBLIC:-$(env_get MT_PUBLIC)}"
  if ask_yn "Dashboards visible without login? (Settings/Database always need login)" "$([ "${_d:-1}" = 1 ] && echo y || echo n)"; then MT_PUBLIC=1; else MT_PUBLIC=0; fi
}

ask_admin() {
  echo
  echo "Admin login for the Settings and Database pages:"
  ask ADMIN_USER "Admin username" "admin"
  if [ "$UNATTENDED" = 1 ]; then
    ADMIN_PW="${ADMIN_PASSWORD:-}"
    [ "${#ADMIN_PW}" -ge 6 ] || die "--unattended needs ADMIN_PASSWORD (min 6 chars) for a new database."
    return 0
  fi
  while :; do
    ask_secret ADMIN_PW "Admin password (min 6 chars)"
    [ "${#ADMIN_PW}" -ge 6 ] || { warn "Too short"; continue; }
    ask_secret ADMIN_PW2 "Repeat password"
    [ "$ADMIN_PW" = "$ADMIN_PW2" ] && break
    warn "Passwords do not match"
  done
}

write_env() {
  say "Writing $ENV_FILE"
  TMPF="$(mktemp)"
  {
    echo "# GateKeeperZ configuration - written by install.sh on $(date)"
    echo "# Edit, then restart the service. Every MT_* option is described at the top of $APP_DIR/gatekeeperz/config.py"
    echo "MT_HOST=$(q "$MT_HOST")"
    echo "MT_SNMP_COMMUNITY=$(q "$MT_SNMP_COMMUNITY")"
    echo "MT_SNMP_VERSION=$(q "$MT_SNMP_VERSION")"
    echo "MT_SNMP_PORT=$(q "$MT_SNMP_PORT")"
    echo "MT_IFACE=$(q "$MT_IFACE")"
    echo "WEB_PORT=$(q "$WEB_PORT")"
    echo "MT_PUBLIC=$(q "$MT_PUBLIC")"
    echo "MT_WIFI=$(q "$MT_WIFI")"
    if [ "$MT_WIFI" = 1 ]; then
      echo "MT_WIFI_SOURCE=$(q "${MT_WIFI_SOURCE:-auto}")"
      [ -n "${MT_URL:-}" ]  && echo "MT_URL=$(q "$MT_URL")"
      [ -n "${MT_USER:-}" ] && echo "MT_USER=$(q "$MT_USER")"
      [ -n "${MT_PASS:-}" ] && echo "MT_PASS=$(q "$MT_PASS")"
    fi
    echo "MT_DB=$(q "$DATA_DIR/usage.db")"
    echo "MT_NETFLOW_DB=$(q "$DATA_DIR/netflow.db")"
    echo "MT_BACKUP_DIR=$(q "$DATA_DIR/backups")"
    echo "MT_DISK_PATH=$(q "$DATA_DIR")"
    echo "PYTHONUNBUFFERED=1"
    # keep any extra options the user added by hand to an older file
    if [ -f "$ENV_FILE" ]; then
      grep -E '^[A-Z_][A-Z0-9_]*=' "$ENV_FILE" | grep -vE '^(MT_HOST|MT_SNMP_COMMUNITY|MT_SNMP_VERSION|MT_SNMP_PORT|MT_IFACE|WEB_PORT|MT_PUBLIC|MT_WIFI|MT_WIFI_SOURCE|MT_URL|MT_USER|MT_PASS|MT_DB|MT_NETFLOW_DB|MT_BACKUP_DIR|MT_DISK_PATH|PYTHONUNBUFFERED)=' || true
    fi
  } > "$TMPF"
  install -m 640 -o root -g "$SVC_USER" "$TMPF" "$ENV_FILE"
  rm -f "$TMPF"
}

create_empty_db() {
  DB="$DATA_DIR/usage.db"
  if [ -f "$DB" ]; then
    BK="$DATA_DIR/backups/usage-before-reinstall-$(date +%Y%m%d-%H%M%S).db"
    say "Moving the old database aside: $BK"
    mv "$DB" "$BK"
    rm -f "$DB-wal" "$DB-shm"
    [ -f "$DATA_DIR/netflow.db" ] && mv "$DATA_DIR/netflow.db" "${BK%.db}-netflow.db" && rm -f "$DATA_DIR/netflow.db-wal" "$DATA_DIR/netflow.db-shm"
  fi
  say "Creating a new, empty database"
  # run as the service user so the files get the right owner; admin login is seeded once and never stored in plain text
  run_as "$SVC_USER" env PYTHONDONTWRITEBYTECODE=1 MT_DB="$DB" MT_NETFLOW_DB="$DATA_DIR/netflow.db" MT_BACKUP_DIR="$DATA_DIR/backups" \
      MT_ADMIN_USER="$ADMIN_USER" MT_ADMIN_PASSWORD="$ADMIN_PW" \
      "$APP_DIR/venv/bin/python" -c "import sys; sys.path.insert(0, '$APP_DIR'); from gatekeeperz.core.schema import init_db, init_nf_db; init_db(); init_nf_db(); print('database ready')"
  find "$APP_DIR" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
}

run_as() {     # run_as USER cmd...
  _u="$1"; shift
  if command -v runuser >/dev/null 2>&1; then runuser -u "$_u" -- "$@"
  elif command -v setpriv >/dev/null 2>&1; then setpriv --reuid="$_u" --regid="$_u" --init-groups -- "$@"
  elif command -v su >/dev/null 2>&1; then su -s /bin/sh "$_u" -c "$(for a in "$@"; do q "$a"; printf ' '; done)"
  else die "No runuser/setpriv/su available."; fi
}

# ------------------------------------------------------------------ service files
install_service() {
  case "$INIT" in
  systemd)
    say "Installing systemd service $APP_NAME"
    cat > "/etc/systemd/system/$APP_NAME.service" <<EOF
[Unit]
Description=GateKeeperZ (MikroTik usage dashboard)
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=$SVC_USER
Group=$SVC_USER
EnvironmentFile=$ENV_FILE
WorkingDirectory=$DATA_DIR
ExecStart=$APP_DIR/venv/bin/python $APP_DIR/mikrotik_usage.py
Restart=always
RestartSec=5
# ping needs raw sockets on systems where unprivileged ICMP is off
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$APP_NAME" >/dev/null 2>&1 || true
    ;;
  openrc)
    say "Installing OpenRC service $APP_NAME"
    cat > "/etc/init.d/$APP_NAME" <<EOF
#!/sbin/openrc-run
name="GateKeeperZ"
description="SNMP usage dashboard for MikroTik routers"
command="$APP_DIR/run.sh"
command_user="$SVC_USER:$SVC_USER"
directory="$DATA_DIR"
supervisor=supervise-daemon
respawn_delay=5
respawn_max=0
output_log="/var/log/$APP_NAME.log"
error_log="/var/log/$APP_NAME.log"

depend() { need net; after firewall; }

start_pre() { checkpath -f -o $SVC_USER:$SVC_USER -m 640 /var/log/$APP_NAME.log; }
EOF
    chmod 755 "/etc/init.d/$APP_NAME"
    rc-update add "$APP_NAME" default >/dev/null 2>&1 || true
    ;;
  sysv)
    say "Installing SysV init script /etc/init.d/$APP_NAME"
    cat > "/etc/init.d/$APP_NAME" <<EOF
#!/bin/sh
### BEGIN INIT INFO
# Provides:          $APP_NAME
# Required-Start:    \$network \$remote_fs
# Required-Stop:     \$network \$remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: GateKeeperZ
### END INIT INFO
# chkconfig: 2345 90 10
PIDF=$DATA_DIR/.service.pid
LOG=/var/log/$APP_NAME.log
running() { [ -f \$PIDF ] && kill -0 "\$(cat \$PIDF)" 2>/dev/null; }
start() {
  running && { echo "already running"; return 0; }
  touch \$LOG; chown $SVC_USER \$LOG
  # the loop records its own PID and restarts the app 5 s after a crash
  setsid su -s /bin/sh $SVC_USER -c 'echo \$\$ > $DATA_DIR/.service.pid; cd $DATA_DIR; while :; do $APP_DIR/run.sh; sleep 5; done' >>\$LOG 2>&1 </dev/null &
  sleep 1; running && echo "started" || { echo "failed, see \$LOG"; return 1; }
}
stop() {
  [ -f \$PIDF ] && kill "\$(cat \$PIDF)" 2>/dev/null
  for p in /proc/[0-9]*; do
    tr '\0' ' ' < \$p/cmdline 2>/dev/null | grep -q "^$APP_DIR/venv/bin/python $APP_DIR/mikrotik_usage.py" && kill "\${p#/proc/}" 2>/dev/null
  done
  rm -f \$PIDF; echo "stopped"
}
case "\$1" in
  start) start ;;
  stop) stop ;;
  restart) stop; sleep 1; start ;;
  status) if running; then echo "running"; else echo "stopped"; exit 3; fi ;;
  *) echo "Usage: \$0 {start|stop|restart|status}"; exit 1 ;;
esac
EOF
    chmod 755 "/etc/init.d/$APP_NAME"
    if command -v update-rc.d >/dev/null 2>&1; then update-rc.d "$APP_NAME" defaults >/dev/null 2>&1 || true
    elif command -v chkconfig >/dev/null 2>&1; then chkconfig --add "$APP_NAME" >/dev/null 2>&1 || true
    else warn "Could not register the init script for boot; add /etc/init.d/$APP_NAME to your startup yourself."; fi
    ;;
  *)
    warn "No supported init system found. Start the app by hand:"
    warn "  sudo -u $SVC_USER $APP_DIR/run.sh"
    ;;
  esac
}

open_firewall() {
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ask_yn "ufw firewall is active. Open port $WEB_PORT/tcp for the dashboard?" y && ufw allow "$WEB_PORT/tcp" >/dev/null && say "ufw: port $WEB_PORT opened"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if ask_yn "firewalld is active. Open port $WEB_PORT/tcp for the dashboard?" y; then
      firewall-cmd --permanent --add-port="$WEB_PORT/tcp" >/dev/null && firewall-cmd --reload >/dev/null && say "firewalld: port $WEB_PORT opened"
    fi
  fi
  return 0
}

finish() {
  svc_start || true
  sleep 3
  WEB_PORT="${WEB_PORT:-$(env_get WEB_PORT)}"; WEB_PORT="${WEB_PORT:-8080}"
  IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
  [ -n "$IP" ] || IP="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
  [ -n "$IP" ] || IP="<this-machine>"
  echo
  if svc_running; then printf '%s%sService is running.%s\n' "$G" "$B" "$N"
  else warn "The service did not stay up - see the log command below."; fi
  echo
  if [ "$(env_get WEB_HTTPS)" = 0 ]; then echo "  Dashboard:   http://$IP:$WEB_PORT/"
  else echo "  Dashboard:   https://$IP:$WEB_PORT/   (the browser warns once about the self-signed certificate, see INSTALL.md)"; fi
  echo "  Config:      $ENV_FILE"
  echo "  Data:        $DATA_DIR"
  echo "  Program:     $APP_DIR"
  case "$INIT" in
    systemd) echo "  Control:     systemctl {status|restart|stop} $APP_NAME"; echo "  Log:         journalctl -u $APP_NAME -f" ;;
    openrc)  echo "  Control:     rc-service $APP_NAME {status|restart|stop}"; echo "  Log:         tail -f /var/log/$APP_NAME.log" ;;
    sysv)    echo "  Control:     /etc/init.d/$APP_NAME {status|restart|stop}"; echo "  Log:         tail -f /var/log/$APP_NAME.log" ;;
  esac
  echo "  Uninstall:   sudo $APP_DIR/uninstall.sh   (add --purge to delete the data too)"
  echo
}

# ------------------------------------------------------------------ main
EXISTING=0
[ -f "$ENV_FILE" ] && [ -f "$APP_DIR/mikrotik_usage.py" ] && EXISTING=1

if [ "$MODE" = upgrade ]; then
  [ "$EXISTING" = 1 ] || die "Nothing installed yet - run without --upgrade."
  say "Upgrading program files (data and config kept). Init system: $INIT"
  install_packages </dev/null; svc_stop; install_program </dev/null; make_dirs; install_service; finish; exit 0
fi

say "Init system: $INIT   |   program: $APP_DIR   |   data: $DATA_DIR"
ACTION="install"
if [ "$EXISTING" = 1 ]; then
  echo
  echo "An existing installation was found."
  echo "  1) Upgrade      - update program files, keep database and settings (recommended)"
  echo "  2) Reconfigure  - update files and re-run the questions, keep the database"
  echo "  3) Fresh start  - re-run the questions and start with an EMPTY database (old one is backed up)"
  echo "  4) Cancel"
  CH=""; ask CH "Choose" "1"
  case "$CH" in 1) ACTION=upgrade ;; 2) ACTION=reconfigure ;; 3) ACTION=install ;; *) echo "Cancelled."; exit 0 ;; esac
fi

install_packages </dev/null
create_user
svc_stop
install_program </dev/null
make_dirs

case "$ACTION" in
  upgrade) ;;
  reconfigure) wizard; write_env ;;
  install)
    wizard
    ask_admin
    write_env
    create_empty_db
    ;;
esac

install_service
if [ "$ACTION" != upgrade ]; then open_firewall; fi
finish
