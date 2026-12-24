# Running in a container

Needs Linux with Docker and Docker Compose.

## Start

```
cp .env.example .env && chmod 600 .env     # set the router address, WAN interface, TZ and an admin password
docker compose up -d --build
docker compose logs -f
```

Open `https://<this-machine>:8080/`; the browser warns once about the self-signed certificate ("HTTPS" in INSTALL.md). With `MT_ADMIN_PASSWORD` empty, the first login is admin / admin: change it at once.
Do not expose the dashboard to the internet.

**Stop the normally installed service first** (`systemctl disable --now mikrotik-usage`) if it is on the same machine:
both use ports 8080 and 2055.

## Podman on a Raspberry Pi

Instead of Docker, Podman 4.4 or newer can run the container as a system service (`podman --version` shows yours).

**First setup**, on the Pi, as root, in the folder with these files:

```
podman build --format docker -t localhost/gatekeeperz:latest .
install -m 600 .env.example /etc/gatekeeperz.env      # then edit it: router address, WAN interface, TZ, admin password
mkdir -p /etc/containers/systemd
install -m 644 gatekeeperz.container /etc/containers/systemd/
systemctl daemon-reload
systemctl start gatekeeperz
journalctl -u gatekeeperz -f
```

It also starts at every boot. In `/etc/gatekeeperz.env`, write values without quotes and put comments on lines of their own.
If the normally installed service is on the same machine, stop it first (see "Start").

**Updates**, from your own computer (needs bash, Python 3 and ssh access to the Pi):

```
./deploy.sh
```

It asks for the Pi's user and address, shows what changed, builds and tests the new image on the Pi, and only then restarts the
service. If the new version does not answer, it goes back to the previous image by itself. It needs 500 MB of free space on the Pi
and does not touch the data or `/etc/gatekeeperz.env`. Your answers are saved in `.deploy.conf`, which git ignores.
`./deploy.sh --rebuild` builds again with the newest Python base image, for security updates.

## Data

Everything is in the `gatekeeperz-data` volume, mounted at `/data`: `usage.db`, `netflow.db`, `backups/`, `tls/` (the certificate) and the IP owner
list. `docker compose down` keeps it. `docker compose down -v` **deletes it**.

To copy the backups out: `docker cp gatekeeperz:/data/backups ./backups`

## Move an existing installation into the container

```
sudo systemctl disable --now mikrotik-usage
docker compose build && docker compose create
docker run --rm --user root -v gatekeeperz-data:/data -v /var/lib/mikrotik-usage:/old:ro gatekeeperz:latest \
  sh -c 'cp -a /old/. /data/ && chown -R gatekeeperz:gatekeeperz /data'
docker compose up -d
```

The old folder is only read, so going back is `docker compose down` and `sudo systemctl enable --now mikrotik-usage`.
Copy your `MT_*` options from `/etc/mikrotik-usage/mikrotik-usage.env` to `.env`, but **leave out** `MT_DB`,
`MT_NETFLOW_DB`, `MT_BACKUP_DIR` and `MT_DISK_PATH`: the image sets those. The login and settings come with the database.

**Set `TZ` in `.env` to the old machine's time zone** (`cat /etc/timezone` or `timedatectl` there). It is not in the old
options file. Without it, days, reports and scheduled backups follow UTC.

## Network

The default uses the host's network. The router must allow this machine's address for SNMP, and NetFlow is sent to this
machine's address, exactly as without a container.

If port mapping is needed instead:

```
docker compose -f docker-compose.yml -f docker-compose.bridge.yml up -d
```

The container cannot see this machine's address then, so put it in `WEB_NAMES` in `.env` before the first start.

Docker may then show visitors with its own gateway address. In that case the IP access list cannot tell visitors apart,
and five wrong passwords from one person lock the login for everyone for a few minutes.

## What the container connects to

Besides the router (SNMP, and REST when `MT_PASS` is set), the ping targets and the DNS servers, it opens connections to:

- the speed test servers you enter under Settings → Speed test (Cloudflare is entered at first; the schedule is off by default)
- `upgrade.mikrotik.com`, once a day, for the newest RouterOS version (Settings → Alerts switches it off)
- `api.telegram.org`, `ifconfig.me`, `ipnumberia.com` and `iptoasn.com`, as without a container

The speed test measures from this machine, over the route the router chooses for it. An internal server is reached the same way as
from the machine itself; if its name only exists in your network, this machine's DNS must know it.

## Your own certificate

Mount the files read-only and name them in `.env`, for example `- /etc/ssl/gatekeeperz:/certs:ro` under `volumes`, with
`WEB_CERT=/certs/fullchain.pem` and `WEB_KEY=/certs/key.pem`. User 1000 in the container must be able to read them.

## Update

Unpack the new version over this folder (your `.env` is not part of it) and run `docker compose up -d --build`. The database is upgraded at the first start and keeps its history and settings.
Make a backup first if you may want to go back: Settings → Database backup → Back up now.
