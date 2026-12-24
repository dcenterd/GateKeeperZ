# GateKeeperZ

[![Tested on Raspberry Pi](https://img.shields.io/badge/Tested%20on-Raspberry%20Pi-A22846?logo=raspberrypi&logoColor=white)](https://www.raspberrypi.com/)
[![RouterOS 7+](https://img.shields.io/badge/RouterOS-7%2B-293239?logo=mikrotik&logoColor=white)](https://mikrotik.com/software)

A self-hosted web dashboard that tracks internet usage on a MikroTik router.

- **WAN usage:** polls the router's 64-bit interface counters over SNMP v2c and stores them in SQLite. It shows live, hourly, daily and monthly graphs.
- **Per-device usage:** shows per-device traffic for Wi-Fi clients, taken from the wireless registration table or the RouterOS 7 REST API.
- **History and database tools:** history pages, automatic backups, and database export and import.
- **Apps:** with NetFlow on, shows which apps each device uses (WhatsApp, Instagram, YouTube and others) with logos and percentages. The amounts are data used, not time spent.
- **Settings:** alerts, Telegram reports, ping and DNS checks, an IP allow-list and an admin login.

It is a single Python (Flask) service. SNMP is built in, so no net-snmp tools are needed.

> **Compatibility:** tested on MikroTik RouterOS 7 and later, with GateKeeperZ running on a Raspberry Pi. It runs well there.
>
> **Security:** do not expose the dashboard to the internet. Keep it on your local network, and use a VPN (for example WireGuard on the router) to reach it from outside.

## Screenshots

The screenshots use demo data: the devices, addresses and traffic are made up.

**WAN usage**: billing cycle, live speed, who is using the bandwidth, tunnels and internet quality

![WAN usage dashboard](docs/screenshots/wan-dashboard.png)

**Wi-Fi devices**: who is connected, live speed per device and daily totals

![Wi-Fi devices page](docs/screenshots/wifi-devices.png)

**Apps**: which apps use the most data, for everyone and for each device

![Apps card](docs/screenshots/apps.png)

**History**: monthly WAN and per-device usage

![History page](docs/screenshots/history.png)

## Install

Download the latest release archive from the [Releases](https://github.com/dcenterd/GateKeeperZ/releases) page, then run the installer:

```sh
curl -LO https://github.com/dcenterd/GateKeeperZ/releases/download/v2026.12.24/gatekeeperz-2026.12.24.tar.gz
tar xzf gatekeeperz-*.tar.gz
cd gatekeeperz-*
sudo ./install.sh
```

The wizard installs the dependencies and asks for your router details. It then creates an empty database and starts the `mikrotik-usage` service. When it finishes, open `https://<machine-ip>:8080/` (the browser warns once about the self-signed certificate).

It runs on Debian/Ubuntu/Raspberry Pi OS, Fedora/RHEL, openSUSE, Arch and Alpine, with systemd, OpenRC or SysV init.

To run it in a container instead, see [DOCKER.md](DOCKER.md).

See [INSTALL.md](INSTALL.md) for router preparation, upgrading, uninstalling and logs.

## Build a release archive from source

```sh
./package.sh        # -> dist/gatekeeperz-<version>.tar.gz
```

## Structure

```
mikrotik_usage.py        start script (name kept, so the service files still match)
gatekeeperz/
  config.py              every environment variable, with its description
  app.py                 builds the Flask app (starts no threads)
  workers.py             the background threads
  tracing.py             records which module calls which, for the System map page
  core/                  database, schema, settings, security, time zone, cache
  router/                talks to the MikroTik: SNMP client, REST client, readers
  monitors/              pollers that store samples: WAN, Wi-Fi, health, interfaces, latency, DNS, speed test, RouterOS version
  netflow/               flow collector, site names, offline IP owner list
  services/              calculations and jobs: usage totals, limits, heatmap, quality, backups, clean-up
  notifications/         Telegram client, alert rules, daily / weekly / monthly reports, bot commands
  web/                   HTTPS server (server.py), login and access checks, and routes/ with one file per area
  static/                HTML, CSS and JavaScript
tests/                   python -m unittest discover tests
```

Dependencies point downwards: `web` and `notifications` use `services` and `monitors`, which use `router` and `core`.
Nothing imports from `web/routes` except `app.py`.

## System map

The **System map** page (`/map`, login needed) draws the modules and their connections, lights them up as they are called,
and lists the last traces with every call in order. The connections are read from the source files; `tracing.py` explains
how calls are recorded and what is never kept. `MT_TRACE=0` switches the recording off.

## Speed test, reports and RouterOS notice

- **Speed test** (WAN usage page; servers and schedule under Settings → Speed test; schedule off by default). Set at least one
  *internal* server (inside the provider's national network) and one *external* one. The router chooses the route from the
  address, the program only measures it. Accepted: `https://speed.cloudflare.com`, any LibreSpeed server, or a link to a file of
  5 MB or more (download only). Servers are tested one after the other. A test is real traffic: it counts towards the totals and
  the data cap, and can show up as the peak speed of the day.
- **Weekly and monthly reports** (Settings → Reports, off by default) cover the last complete week or month. The comparison is
  left out when the period before was not recorded completely. Interface downtime reaches back only as far as
  "Keep interface up/down logs" allows, and the report says so.
- **RouterOS notice**: the installed version is read over SNMP (or REST), the newest from `upgrade.mikrotik.com` once a day.
  Nothing is installed. Only RouterOS 7 is compared. `MT_ROS_URL` changes the address; Settings switches the check off.

## Rules to keep

- **New module?** Add its description to `services/code_map.py` (a test tells you when one is missing).
- **New background loop or thread?** Call `tracing.cycle()` at the top of each round; start threads with `target=tracing.carry(fn)`.

- **One process only.** Live state (connected clients, interface states, NetFlow buffers) is in memory. Several workers
  would each poll the router and count traffic more than once.
- **Write settings only through `core/settings.py`.** It keeps the settings in memory and refreshes them on each write.

## Run from source

```
python3 -m venv venv && venv/bin/pip install -r requirements.txt
MT_HOST=192.168.88.1 MT_IFACE=ether2 venv/bin/python mikrotik_usage.py
```

## License

MIT

App logos: paths from [Simple Icons](https://simpleicons.org) (CC0). The logos are trademarks of their owners.
