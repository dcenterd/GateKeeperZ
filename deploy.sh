#!/usr/bin/env bash
# One-command deploy to the Podman container on the Pi:  ./deploy.sh
#   - asks for the Pi's user and address (your last answers are offered as defaults)
#   - shows which files differ from the version that is running, and stops if there are none
#   - uploads the source, becomes root on the Pi (su or sudo) and builds the new image there
#   - tests the image, then restarts the service; until then the running version is not touched
#   - goes back to the previous image by itself if the new version does not answer
# It never touches the data volume (database, backups, certificate) or /etc/gatekeeperz.env.
#
#   ./deploy.sh --rebuild     build again even if nothing changed, with the newest Python base image (security updates)
#
# Skip the questions by setting variables:  PI_USER=pi PI_HOST=192.168.1.50 ELEVATE=su ./deploy.sh
# Saved answers live in .deploy.conf next to this script (delete it to be asked everything again).
# The service must exist already: /etc/containers/systemd/gatekeeperz.container on the Pi
# (first setup: "Podman on a Raspberry Pi" in DOCKER.md).
set -euo pipefail
cd "$(dirname "$0")"

CONF=".deploy.conf"
STAGE=".deploy_gatekeeperz"                           # in the home folder on the Pi, removed afterwards
SERVICE="${SERVICE:-gatekeeperz}"                     # systemd service and container name
IMAGE="localhost/gatekeeperz"
DEPLOYED="/var/lib/gatekeeperz-deployed.sha256"       # on the Pi: checksums of the files in the running image

REBUILD=0
case "${1:-}" in
  "") ;;
  --rebuild) REBUILD=1 ;;
  *) echo "Usage: ./deploy.sh [--rebuild]"; exit 1 ;;
esac

# ---- saved answers -------------------------------------------------------
SAVED_USER="" SAVED_HOST="" SAVED_ELEVATE=""
if [ -f "$CONF" ]; then
  # shellcheck disable=SC1090
  . "./$CONF"
fi

ask() {   # ask "Question" "default" -> sets REPLY
  local prompt="$1" def="$2" answer
  read -r -p "$prompt [$def]: " answer; REPLY="${answer:-$def}"
}

if [ -z "${PI_USER:-}" ]; then ask "Pi user (normal ssh user)" "${SAVED_USER:-pi}"; PI_USER="$REPLY"; fi
if [ -z "${PI_HOST:-}" ]; then ask "Pi address (IP or name)" "${SAVED_HOST:-raspberrypi.local}"; PI_HOST="$REPLY"; fi
ELEVATE="${ELEVATE:-$SAVED_ELEVATE}"
case "$ELEVATE" in su|sudo) ;; *) ask "Become root with su or sudo" "su"; ELEVATE="$REPLY" ;; esac
case "$ELEVATE" in su|sudo) ;; *) echo "ELEVATE must be su or sudo"; exit 1 ;; esac
[[ "$PI_USER$PI_HOST" =~ ^[A-Za-z0-9._:-]+$ ]] || { echo "Unexpected characters in user/address"; exit 1; }
[[ "$SERVICE" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "Unexpected characters in the service name"; exit 1; }

{ echo "SAVED_USER='$PI_USER'"; echo "SAVED_HOST='$PI_HOST'"; echo "SAVED_ELEVATE='$ELEVATE'"; } > "$CONF"

TARGET="$PI_USER@$PI_HOST"
SSH_OPTS=(-o ControlMaster=auto -o "ControlPath=/tmp/mt-deploy-%r@%h:%p" -o ControlPersist=120)

# ---- local check ----------------------------------------------------------
echo "==> Checking syntax"
python3 -m compileall -q mikrotik_usage.py check_today.py gatekeeperz
find . -name __pycache__ -type d -prune -exec rm -rf {} +

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mapfile -t FILES < <(find Dockerfile .dockerignore requirements.txt constraints.txt mikrotik_usage.py check_today.py gatekeeperz -type f | LC_ALL=C sort)
sha256sum "${FILES[@]}" > "$WORK/files.sha256"

# ---- what is different on the Pi? ------------------------------------------
echo "==> Comparing with the running version on $TARGET"
ssh "${SSH_OPTS[@]}" "$TARGET" "systemctl cat $SERVICE.service >/dev/null 2>&1" < /dev/null \
  || { echo "Cannot connect to $TARGET, or it has no service named $SERVICE. Nothing was changed."; exit 1; }
ssh "${SSH_OPTS[@]}" "$TARGET" "cat $DEPLOYED 2>/dev/null || true" < /dev/null > "$WORK/running.sha256"

if [ ! -s "$WORK/running.sha256" ]; then
  echo "No record of an earlier deploy with this script: all ${#FILES[@]} files will be sent."
else
  CHANGES="$(awk '{ name = substr($0, 67) }
    NR == FNR { old[name] = $1; next }
    { seen[name] = 1; if (!(name in old)) print "    new      " name; else if (old[name] != $1) print "    modified " name }
    END { for (name in old) if (!(name in seen)) print "    removed  " name }' "$WORK/running.sha256" "$WORK/files.sha256")"
  if [ -n "$CHANGES" ]; then echo "Changes:"; echo "$CHANGES"
  elif [ "$REBUILD" = 1 ]; then echo "No file changed: rebuilding with the newest base image."
  else echo "Nothing to do: the Pi already runs the latest files."; exit 0; fi
fi
read -r -p "Build and switch to the new version? [Y/n]: " go
case "${go:-y}" in n|N) echo "Cancelled."; exit 0 ;; esac

# ---- this part runs as root on the Pi ---------------------------------------
cat > "$WORK/install.sh" <<'EOF'
#!/bin/sh
# usage: install.sh <uploaded folder> <service> <image> <checksum record> <rebuild 0|1>
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
STAGE=$1 SERVICE=$2 IMAGE=$3 DEPLOYED=$4 REBUILD=$5
umask 022

FREE=$(df -Pk /var/lib/containers | awk 'NR == 2 { print int($4 / 1024) }')
[ "$FREE" -ge 500 ] || { echo "Only $FREE MB free on the Pi, 500 needed. Nothing was changed."; exit 1; }

SRC=$(mktemp -d /var/tmp/gatekeeperz-build.XXXXXX)
trap 'rm -rf "$SRC"' EXIT
cp -R "$STAGE/src/." "$SRC/"
chown -R root:root "$SRC"
chmod -R u=rwX,go=rX "$SRC"

echo "==> Building the image (the running version stays up)"
set -- --format docker -t "$IMAGE:new"
[ "$REBUILD" = 0 ] || set -- "$@" --pull=always --no-cache
podman build "$@" "$SRC" || { echo "Build failed. The running version was not touched."; exit 1; }

echo "==> Testing the image"
podman run --rm --network none --cap-drop=all --tmpfs /data "$IMAGE:new" python -c 'import mikrotik_usage' \
  || { echo "The new version does not load. The running version was not touched."; podman rmi "$IMAGE:new" >/dev/null || true; exit 1; }

OLD=$(podman image inspect -f '{{.Id}}' "$IMAGE:latest" 2>/dev/null || true)
OLDER=$(podman image inspect -f '{{.Id}}' "$IMAGE:previous" 2>/dev/null || true)
NEW=$(podman image inspect -f '{{.Id}}' "$IMAGE:new")

answers() {   # is the dashboard answering? up to 90 seconds
  n=0
  while [ "$n" -lt 30 ]; do
    if podman exec "$SERVICE" python -c "import os, ssl, urllib.request as u; s = 's' * (os.getenv('WEB_HTTPS', '1').strip() != '0'); u.urlopen('http' + s + '://127.0.0.1:' + os.getenv('WEB_PORT', '8080') + '/api/auth', timeout=8, context=ssl._create_unverified_context())" >/dev/null 2>&1
    then return 0; fi
    n=$((n + 1)); sleep 3
  done
  return 1
}

echo "==> Switching to the new version"
podman tag "$IMAGE:new" "$IMAGE:latest"
podman rmi "$IMAGE:new" >/dev/null 2>&1 || true      # only drops the temporary name; the image stays as :latest
if systemctl restart "$SERVICE" && answers; then
  cp "$STAGE/files.sha256" "$DEPLOYED" && chmod 644 "$DEPLOYED"
  if [ -n "$OLD" ] && [ "$OLD" != "$NEW" ]; then
    podman tag "$OLD" "$IMAGE:previous"
    # the image before the previous one is no longer needed
    if [ -n "$OLDER" ] && [ "$OLDER" != "$OLD" ] && [ "$OLDER" != "$NEW" ]; then podman rmi "$OLDER" >/dev/null 2>&1 || true; fi
  fi
  echo "==> The new version is running and answering."
  exit 0
fi

echo "!!! The new version does not answer. Its last messages:"
journalctl -u "$SERVICE" -n 30 --no-pager || true
[ -n "$OLD" ] && [ "$OLD" != "$NEW" ] || { echo "!!! There is no earlier image to go back to."; exit 1; }
echo "==> Going back to the previous version"
podman tag "$OLD" "$IMAGE:latest"
if systemctl restart "$SERVICE" && answers; then echo "==> The previous version is running again."
else echo "!!! The previous version does not answer either: journalctl -u $SERVICE -n 50"; fi
exit 1
EOF
sh -n "$WORK/install.sh"

# ---- upload + install -------------------------------------------------------
echo "==> Uploading to $TARGET:~/$STAGE"
mkdir "$WORK/src"
tar cf - "${FILES[@]}" | tar xf - -C "$WORK/src"
tar czf - -C "$WORK" src files.sha256 install.sh | ssh "${SSH_OPTS[@]}" "$TARGET" "rm -rf $STAGE && mkdir -m 700 $STAGE && tar xzf - -C $STAGE"
REMOTE="$(ssh "${SSH_OPTS[@]}" "$TARGET" 'echo $HOME' < /dev/null)/$STAGE"

echo "==> Becoming root on the Pi ($ELEVATE)"
CMD="sh $REMOTE/install.sh $REMOTE $SERVICE $IMAGE $DEPLOYED $REBUILD"
STATUS=0
if [ "$ELEVATE" = "sudo" ]; then ssh -t "${SSH_OPTS[@]}" "$TARGET" "sudo $CMD" || STATUS=$?
else ssh -t "${SSH_OPTS[@]}" "$TARGET" "su -c '$CMD'" || STATUS=$?; fi
ssh "${SSH_OPTS[@]}" "$TARGET" "rm -rf $STAGE" < /dev/null || true

if [ "$STATUS" != 0 ]; then echo "==> Not deployed (see the messages above)."; exit 1; fi
echo "==> Done. Hard-refresh the browser (Ctrl+Shift+R) if a page looks old."
