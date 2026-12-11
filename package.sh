#!/bin/sh
# Builds a release archive you can copy to any Linux machine:
#   ./package.sh            -> dist/mikrotik-traffic-checker-<version>.tar.gz
# On the target:  tar xzf mikrotik-traffic-checker-*.tar.gz && cd mikrotik-traffic-checker-* && sudo ./install.sh
# Only program files go in: no database, no .deploy.conf, no demo pages.
set -eu
cd "$(dirname "$0")"
VERSION="${VERSION:-$(date +%Y.%m.%d)}"
NAME="mikrotik-traffic-checker-$VERSION"
FILES="mikrotik_usage.py index.html devices.html history.html database.html settings.html login.html style.css common.js tz.js check_today.py install.sh uninstall.sh INSTALL.md"

python3 -m py_compile mikrotik_usage.py && rm -rf __pycache__
sh -n install.sh && sh -n uninstall.sh

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/$NAME" dist
for f in $FILES; do cp -p "$f" "$STAGE/$NAME/"; done
echo "$VERSION" > "$STAGE/$NAME/VERSION"
chmod 755 "$STAGE/$NAME/install.sh" "$STAGE/$NAME/uninstall.sh"
tar -C "$STAGE" --owner=0 --group=0 -czf "dist/$NAME.tar.gz" "$NAME"
echo "Built dist/$NAME.tar.gz ($(du -h "dist/$NAME.tar.gz" | cut -f1))"
echo "Copy it to the target machine, then:"
echo "  tar xzf $NAME.tar.gz && cd $NAME && sudo ./install.sh"
