#!/bin/sh
# Builds a release archive you can copy to any Linux machine:
#   ./package.sh            -> dist/gatekeeperz-<version>.tar.gz
# On the target:  tar xzf gatekeeperz-*.tar.gz && cd gatekeeperz-* && sudo ./install.sh
# Only program files go in: no database, no .deploy.conf, no demo pages.
set -eu
cd "$(dirname "$0")"
VERSION="${VERSION:-$(date +%Y.%m.%d)}"
NAME="gatekeeperz-$VERSION"
FILES="mikrotik_usage.py check_today.py requirements.txt install.sh uninstall.sh INSTALL.md README.md DOCKER.md Dockerfile constraints.txt docker-compose.yml docker-compose.bridge.yml gatekeeperz.container deploy.sh .dockerignore .env.example"

python3 -m compileall -q mikrotik_usage.py gatekeeperz
find . -name __pycache__ -type d -prune -exec rm -rf {} +
sh -n install.sh && sh -n uninstall.sh

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/$NAME" dist
for f in $FILES; do cp -p "$f" "$STAGE/$NAME/"; done
cp -Rp gatekeeperz "$STAGE/$NAME/"
echo "$VERSION" > "$STAGE/$NAME/VERSION"
chmod 755 "$STAGE/$NAME/install.sh" "$STAGE/$NAME/uninstall.sh"
tar -C "$STAGE" --owner=0 --group=0 -czf "dist/$NAME.tar.gz" "$NAME"
echo "Built dist/$NAME.tar.gz ($(du -h "dist/$NAME.tar.gz" | cut -f1))"
echo "Copy it to the target machine, then:"
echo "  tar xzf $NAME.tar.gz && cd $NAME && sudo ./install.sh"
