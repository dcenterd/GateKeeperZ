# GateKeeperZ

[![Tested on Raspberry Pi](https://img.shields.io/badge/Tested%20on-Raspberry%20Pi-A22846?logo=raspberrypi&logoColor=white)](https://www.raspberrypi.com/)
[![RouterOS 7+](https://img.shields.io/badge/RouterOS-7%2B-293239?logo=mikrotik&logoColor=white)](https://mikrotik.com/software)

A self-hosted web dashboard that tracks internet usage on a MikroTik router.

- **WAN usage:** polls the router's 64-bit interface counters over SNMP v2c and stores them in SQLite. It shows live, hourly, daily and monthly graphs.
- **Per-device usage:** shows per-device traffic for Wi-Fi clients, taken from the wireless registration table or the RouterOS 7 REST API.
- **History and database tools:** history pages, automatic backups, and database export and import.
- **Settings:** alerts, Telegram reports, ping and DNS checks, an IP allow-list and an admin login.

It is a single Python (Flask) service. SNMP is built in, so no net-snmp tools are needed.

> **Compatibility:** tested on MikroTik RouterOS 7 and later, with GateKeeperZ running on a Raspberry Pi. It runs well there.
>
> **Security:** do not expose the dashboard to the internet. Keep it on your local network, and use a VPN (for example WireGuard on the router) to reach it from outside.

## Screenshots

The screenshots use demo data: the devices, addresses and traffic are made up.

**WAN usage**: router health, billing cycle, tunnels, latency and live speed

![WAN usage dashboard](docs/screenshots/wan-dashboard.png)

**Wi-Fi devices**: who is connected, live speed per device and daily totals

![Wi-Fi devices page](docs/screenshots/wifi-devices.png)

**History**: monthly WAN and per-device usage

![History page](docs/screenshots/history.png)

## Install

Download the latest release archive from the [Releases](https://github.com/dcenterd/GateKeeperZ/releases) page, then run the installer:

```sh
curl -LO https://github.com/dcenterd/GateKeeperZ/releases/download/v2026.12.11/gatekeeperz-2026.12.11.tar.gz
tar xzf gatekeeperz-*.tar.gz
cd gatekeeperz-*
sudo ./install.sh
```

The wizard installs the dependencies and asks for your router details. It then creates an empty database and starts the `mikrotik-usage` service. When it finishes, open `http://<machine-ip>:8080/`.

It runs on Debian/Ubuntu/Raspberry Pi OS, Fedora/RHEL, openSUSE, Arch and Alpine, with systemd, OpenRC or SysV init.

See [INSTALL.md](INSTALL.md) for router preparation, upgrading, uninstalling and logs.

## Build a release archive from source

```sh
./package.sh        # -> dist/gatekeeperz-<version>.tar.gz
```

## License

MIT
