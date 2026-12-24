# GateKeeperZ: installing on any Linux machine

Works on Debian/Ubuntu/Raspberry Pi OS, Fedora/RHEL/Rocky/Alma, openSUSE, Arch and Alpine.
Supported service managers: systemd, OpenRC and SysV init.
Needs Python 3.9 or newer.

Router: tested on MikroTik RouterOS 7 and later.
Host: tested on a Raspberry Pi, where it runs well.

> **Security:** do not expose the dashboard to the internet (no port forwarding to it). Keep it on your local network, and use a VPN (for example WireGuard on the router) to reach it from outside.

To run it in a container instead, see [DOCKER.md](DOCKER.md).

## 1. Prepare the router
```
/snmp set enabled=yes
/snmp community set [find default] name=public addresses=<linux-machine-ip>/32
```
On RouterOS 7 with the `wifi` package, you also need a read-only user for the REST API (it gives the Wi-Fi client list):
```
/user group add name=monitor policy=read,api,rest-api
/user add name=monitor group=monitor password=<password>
```

## 2. Install
Copy the release archive (made with `./package.sh`) to the machine, then run:
```
tar xzf gatekeeperz-*.tar.gz
cd gatekeeperz-*
sudo ./install.sh          # or: su -c ./install.sh
```
The wizard:
- installs Python 3, venv, ping and openssl with the system package manager
- creates the system user `mikrotik-usage`
- asks for the router IP, SNMP details and WAN interface (it can test SNMP and list the interfaces), the web port, Wi-Fi tracking and the admin login
- creates an **empty database**
- installs and starts the `mikrotik-usage` service, which starts on boot and restarts after a crash

Then open `https://<machine-ip>:8080/`. See "HTTPS" below for the browser warning.

| What | Where |
|---|---|
| Program + venv | `/opt/mikrotik-usage` |
| Database, backups, certificate | `/var/lib/mikrotik-usage` |
| Configuration | `/etc/mikrotik-usage/mikrotik-usage.env` |

After you edit the config, restart the service: `systemctl restart mikrotik-usage` (OpenRC: `rc-service mikrotik-usage restart`).
Most other options (Telegram, alerts, daily / weekly / monthly reports, speed test servers and schedule, RouterOS update check, ping and
DNS targets) are set on the **Settings** page. The speed test schedule and the reports are off until you switch them on there. Once a day
the program asks `upgrade.mikrotik.com` for the newest RouterOS version, unless you switch that off.

### HTTPS
The dashboard uses HTTPS on the normal port. An old `http://` address on that port is sent on to `https://`.

The first start makes a **self-signed certificate** (in `tls/` next to the database, valid 825 days; a restart in its last 60 days
makes a new one). The connection is encrypted, but browsers do not know the certificate, so each one **warns once**: choose
Advanced, then continue. To avoid the warning, use your own certificate. Options for the config file:

| Option | Meaning |
|---|---|
| `WEB_CERT`, `WEB_KEY` | your certificate (full chain) and key as PEM files the service user can read; restart after renewing them |
| `WEB_NAMES` | extra names or addresses for the self-signed certificate; delete the `tls` folder and restart to apply |
| `WEB_HTTPS=0` | plain HTTP again, e.g. behind a reverse proxy that does the HTTPS |

## 3. Update to a new version
Unpack the new archive and run `sudo ./install.sh`. Choose **1) Upgrade**, which keeps the database and settings.
To skip the questions, run `sudo ./install.sh --upgrade`.

Upgrading from the single-file version works the same way. The dashboard then moves to HTTPS, and everyone logs in again if they used it over HTTP before. The old script is kept as `mikrotik_usage.py.bak`; to go back,
stop the service, copy it over `mikrotik_usage.py` and start the service again.

## 4. Remove
```
sudo /opt/mikrotik-usage/uninstall.sh           # keeps database + config
sudo /opt/mikrotik-usage/uninstall.sh --purge   # deletes everything
```

## Logs
- systemd: `journalctl -u mikrotik-usage -f`
- OpenRC / SysV: `tail -f /var/log/mikrotik-usage.log`
