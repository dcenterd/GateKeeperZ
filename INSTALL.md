# GateKeeperZ: installing on any Linux machine

Works on Debian/Ubuntu/Raspberry Pi OS, Fedora/RHEL/Rocky/Alma, openSUSE, Arch and Alpine.
Supported service managers: systemd, OpenRC and SysV init.

Router: tested on MikroTik RouterOS 7 and later.
Host: tested on a Raspberry Pi, where it runs well.

> **Security:** do not expose the dashboard to the internet (no port forwarding to it). Keep it on your local network, and use a VPN (for example WireGuard on the router) to reach it from outside.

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
- installs Python 3, venv and ping with the system package manager
- creates the system user `mikrotik-usage`
- asks for the router IP, SNMP details and WAN interface (it can test SNMP and list the interfaces), the web port, Wi-Fi tracking and the admin login
- creates an **empty database**
- installs and starts the `mikrotik-usage` service, which starts on boot and restarts after a crash

Then open `http://<machine-ip>:8080/`.

| What | Where |
|---|---|
| Program + venv | `/opt/mikrotik-usage` |
| Database, backups | `/var/lib/mikrotik-usage` |
| Configuration | `/etc/mikrotik-usage/mikrotik-usage.env` |

After you edit the config, restart the service: `systemctl restart mikrotik-usage` (OpenRC: `rc-service mikrotik-usage restart`).
Most other options (Telegram, alerts, reports, ping and DNS targets) are set on the **Settings** page.

## 3. Update to a new version
Unpack the new archive and run `sudo ./install.sh`. Choose **1) Upgrade**, which keeps the database and settings.
To skip the questions, run `sudo ./install.sh --upgrade`.

## 4. Remove
```
sudo /opt/mikrotik-usage/uninstall.sh           # keeps database + config
sudo /opt/mikrotik-usage/uninstall.sh --purge   # deletes everything
```

## Logs
- systemd: `journalctl -u mikrotik-usage -f`
- OpenRC / SysV: `tail -f /var/log/mikrotik-usage.log`
