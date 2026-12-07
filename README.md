<div align="center">

# ◈ RollingVPN

**Automated VPN server rotation daemon & local Flask control panel for Linux.**

Rotate seamlessly across WireGuard, OpenVPN, NetworkManager (`nmcli`), and custom CLI VPN providers with health verification, automatic failover, an optional fail-closed `iptables` kill switch, and a dark-mode web dashboard with proxy-chain support.

[![Python](https://img.shields.io/badge/Python-3-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Backends](https://img.shields.io/badge/Backends-WireGuard%20%7C%20OpenVPN%20%7C%20nmcli%20%7C%20CLI-22D3EE?style=for-the-badge)](#supported-backends)
[![Kill Switch](https://img.shields.io/badge/Kill%20Switch-Linux%20iptables-EF4444?style=for-the-badge&logo=linux&logoColor=white)](#kill-switch-linux)

[Quick Start](#-quick-start) • [Architecture](#-architecture) • [CLI Usage](#-cli-reference) • [Configuration](#%EF%B8%8F-configuration) • [Web Control Panel](#%EF%B8%8F-web-control-panel) • [Security Notes](#-security--operational-notes)

</div>

---

## ✨ Key Features

- **🔄 Scheduled Server Rotation** — Cycles sequentially through a configured book of VPN servers on a customizable interval (`rotation_interval`), persisting the last active index in `rolling_vpn.state.json` across restarts.
- **🧩 4 Pluggable Backends (Mix & Match)** — Supports `wireguard`, `openvpn`, `nmcli`, and arbitrary `command` backends—globally or overridden per server inside the same rotation book.
- **🩺 Active Verification & Failover** — Confirms interface/handshake/tunnel state after `startup_wait`, checks live external IP connectivity against `health_check_url`, warns if your IP matches the pre-VPN baseline, and automatically fails over across up to `max_failover_attempts` servers.
- **🛡️ Fail-Closed `iptables` Kill Switch** — Optional Linux `OUTPUT` chain (`ROLLINGVPN`) that blocks all outbound traffic except loopback, VPN tunnel interfaces (`wg+`, `tun+`, `tap+`), established connections, configured LAN CIDRs, and resolved VPN endpoints.
- **🖥️ Local Flask Control Panel** — Zero-bloat web UI bound to `127.0.0.1` by default with live status polling, server/proxy/chain CRUD, generated config inspection, log tailing, CSRF protection, and optional HTTP Basic Auth.
- **⛓️ Proxy Chaining Support** — Build `strict_chain`, `dynamic_chain`, or `random_chain` proxy lists (`socks5`, `socks4`, `http`) in the web UI to wrap the daemon via `proxychains`/`proxychains4` or `HTTP(S)_PROXY`/`ALL_PROXY` environment variables.
- **🧪 Safe Dry-Run Mode** — Test server rotation, config parsing, and kill-switch rule generation without touching your network stack.

---

## 🧭 Architecture

```mermaid
flowchart LR
    UI["Flask Web Control Panel<br/>(webapp/app.py · 127.0.0.1:5000)"] -->|Reads / Writes| Store[("JSON Store<br/>webapp/data/state.json")]
    UI -->|Start / Once / Stop / Panic| Mgr["VPNManager & ProxyGen<br/>(webapp/manager.py · proxygen.py)"]
    Mgr -->|Generates| GenCfg["generated_rolling_vpn.json<br/>& proxychains.conf"]
    Mgr -->|Spawns / Wraps| Daemon["rolling_vpn.py<br/>(CLI & Rotation Daemon)"]
    Config["rolling_vpn.json<br/>(Standalone CLI Config)"] --> Daemon

    Daemon --> Backends["Backends<br/>WireGuard · OpenVPN · nmcli · Command"]
    Daemon --> Health["Health Check<br/>Interface + External IP"]
    Daemon --> KS["Linux Kill Switch<br/>iptables ROLLINGVPN chain"]
```

---

## 🚀 Quick Start

### 1. Clone the Repository

```bash
git clone https://github.com/20cdelmonaco/RollingVPN.git
cd RollingVPN
```

### 2. Option A — Run the CLI Daemon Directly

The core daemon (`rolling_vpn.py`) uses only the **Python standard library**—no extra packages required.

```bash
# Copy an example config and edit it with your servers
cp rolling_vpn.example.json rolling_vpn.json

# Verify your server book and test safely without changing the network
python3 rolling_vpn.py list
python3 rolling_vpn.py --dry-run --interval 15

# Run live (requires root/sudo for VPN interfaces and iptables)
sudo python3 rolling_vpn.py run -c rolling_vpn.json
```

### 3. Option B — Launch the Web Control Panel

Install Flask (`requirements-web.txt`) and launch the local control panel:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-web.txt

# Run with sudo if you want the panel to start/stop live VPN & iptables sessions
sudo .venv/bin/python webapp/app.py
```

Open **[http://127.0.0.1:5000](http://127.0.0.1:5000)** in your browser.

> [!TIP]
> You can also run `python3 webapp/app.py` without `sudo` and enable **Dry-run mode** under **Settings** to configure and test your server book, proxy chains, and generated configs safely.

---

## 🔌 Supported Backends

Set a default `"backend"` at the top level of your config, or override `"type"` on individual server entries to mix backends in a single rotation.

| Backend | Required Server Fields | Optional Fields | How It Connects & Verifies |
| :--- | :--- | :--- | :--- |
| **`wireguard`** | `config` (path to `.conf`) | `interface` (defaults to config filename stem) | Runs `wg-quick up/down`, verifies via `wg show <iface> latest-handshakes`, parses `Endpoint =` for kill switch. |
| **`openvpn`** | `config` (path to `.ovpn`) | — | Spawns `openvpn --config`, verifies `tun`/`tap` route or link via `ip`, parses `remote` hosts for kill switch. |
| **`nmcli`** | `connection` (or `config` / `name`) | — | Runs `nmcli connection up/down`, checks `GENERAL.STATE` for `activated`. |
| **`command`** | `up` (command string or argv list) | `down` (command string or argv list) | Executes arbitrary CLI commands (e.g., `mullvad`, `nordvpn`, custom scripts). |

---

## ⚙️ Configuration

### Top-Level Settings (`rolling_vpn.json`)

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `backend` | `string` | `"wireguard"` | Default backend (`wireguard`, `openvpn`, `nmcli`, `command`). |
| `rotation_interval` | `integer` | `300` | Seconds between server rotations (minimum `5`). |
| `health_check_url` | `string` | `"https://api.ipify.org"` | HTTP(S) endpoint returning your plain-text external IP. |
| `health_check_timeout` | `number` | `10` | Timeout in seconds per external IP request. |
| `startup_wait` | `number` | `3` | Seconds to wait after connecting before running active/health checks. |
| `max_failover_attempts` | `integer` | `3` | Maximum consecutive servers to try before reporting failure. |
| `kill_switch` | `boolean` | `false` | Enable the fail-closed Linux `iptables` kill switch. |
| `allowed_lan` | `string[]` | `["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]` | CIDR ranges kept reachable when the kill switch is active. |
| `dry_run` | `boolean` | `false` | Log commands without modifying network state. |
| `log_file` | `string` | `null` | Path to write timestamped logs (relative to config file or absolute). |
| `state_file` | `string` | `"rolling_vpn.state.json"` | Path storing the last connected server index and timestamp. |
| `servers` | `object[]` | *(required)* | Non-empty list of server objects to rotate through. |

<details>
<summary><strong>📄 Example: WireGuard Configuration (<code>rolling_vpn.example.json</code>)</strong></summary>

```json
{
  "backend": "wireguard",
  "rotation_interval": 300,
  "health_check_url": "https://api.ipify.org",
  "health_check_timeout": 10,
  "startup_wait": 3,
  "max_failover_attempts": 3,
  "kill_switch": false,
  "allowed_lan": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
  "log_file": "rolling_vpn.log",
  "state_file": "rolling_vpn.state.json",
  "servers": [
    { "name": "us-nyc-1", "type": "wireguard", "config": "/etc/wireguard/us-nyc-1.conf" },
    { "name": "us-lax-1", "type": "wireguard", "config": "/etc/wireguard/us-lax-1.conf" },
    { "name": "eu-ams-1", "type": "wireguard", "config": "/etc/wireguard/eu-ams-1.conf" },
    { "name": "eu-fra-1", "type": "wireguard", "config": "/etc/wireguard/eu-fra-1.conf" }
  ]
}
```

</details>

<details>
<summary><strong>📄 Example: Custom CLI Command Configuration (<code>rolling_vpn.example.command.json</code>)</strong></summary>

```json
{
  "backend": "command",
  "rotation_interval": 600,
  "health_check_url": "https://api.ipify.org",
  "health_check_timeout": 10,
  "startup_wait": 8,
  "max_failover_attempts": 3,
  "kill_switch": false,
  "log_file": "rolling_vpn.log",
  "state_file": "rolling_vpn.state.json",
  "servers": [
    {
      "name": "provider-nyc",
      "type": "command",
      "up": ["mullvad", "relay", "set", "us-nyc-wg-001"],
      "down": ["mullvad", "disconnect"]
    },
    {
      "name": "provider-lax",
      "type": "command",
      "up": ["mullvad", "relay", "set", "us-lax-wg-002"],
      "down": ["mullvad", "disconnect"]
    },
    {
      "name": "provider-ams",
      "type": "command",
      "up": ["mullvad", "relay", "set", "nl-ams-wg-101"],
      "down": ["mullvad", "disconnect"]
    }
  ]
}
```

</details>

---

## 💻 CLI Reference

```text
python3 rolling_vpn.py [command] [options]
```

### Commands

| Command | Description |
| :--- | :--- |
| `run` *(default)* | Start the continuous rotation loop, optionally enabling the kill switch and cleaning up on `SIGINT`/`SIGTERM`. |
| `once` | Rotate once to the next server in the book, verify health, and exit. |
| `status` | Print the last recorded server/index, active settings, and current external IP. |
| `list` | List all configured VPN servers, their backends, and targets. |
| `stop` | Remove the `ROLLINGVPN` iptables kill switch and tear down all configured VPN connections. |
| `panic` | Immediately flush and delete the `ROLLINGVPN` iptables kill-switch chain to restore outbound access. |

### Flags

| Flag | Description |
| :--- | :--- |
| `-c`, `--config <path>` | Path to JSON config file (defaults to `rolling_vpn.json` next to `rolling_vpn.py`). |
| `--dry-run` | Log commands without making network or firewall changes. |
| `--interval <seconds>` | Override `rotation_interval` (minimum `5`). |
| `--kill-switch` | Force-enable the Linux `iptables` kill switch. |
| `--no-kill-switch` | Force-disable the Linux `iptables` kill switch. |

---

## 🖥️ Web Control Panel

The Flask dashboard (`webapp/app.py`) provides six focused views:

| Route | View | Capabilities |
| :--- | :--- | :--- |
| `/` | **Dashboard** | Real-time status polling (`/api/status` every 5s), external IP, daemon PID, **Start rolling / Rotate once / Stop / Panic** controls, and recent log output. |
| `/servers` | **VPN Servers** | Add, edit, enable/disable, and delete servers across all 4 backends. |
| `/proxies` | **Proxies** | Manage individual `socks5`, `socks4`, and `http` proxy hops (with optional credentials). |
| `/chains` | **Chains** | Compose ordered proxy chains (`strict_chain`, `dynamic_chain`, `random_chain`), choose the default chain, and run a live exit-IP test. |
| `/logs` | **Logs & Config** | View the generated `generated_rolling_vpn.json`, generated `proxychains.conf`, and last 300 lines of `rolling_vpn.manager.log`. |
| `/settings` | **Settings** | Configure rotation timing, failover, health checks, proxy mode (`off`, `env`, `proxychains`), `allowed_lan` CIDRs, kill switch, and dry-run mode. |

### Webapp Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WEBAPP_HOST` | `127.0.0.1` | Bind address for the Flask server. |
| `WEBAPP_PORT` | `5000` | Listening port. |
| `WEBAPP_DEBUG` | `""` | Set to `1` / `true` / `yes` to enable Flask debug mode (reloader stays disabled). |
| `WEBAPP_USER` | *(unset)* | Enables HTTP Basic Auth across all routes when set. |
| `WEBAPP_PASS` | `""` | Password paired with `WEBAPP_USER`. |
| `WEBAPP_SECRET_KEY` | *(auto-generated)* | Flask session/CSRF secret key (auto-persisted to `webapp/data/secret_key` with `0600` perms if unset). |

### Status API

`GET /api/status` returns a JSON snapshot of daemon status, PID, cached external IP, last rotated server state, active proxy mode/chain summary, resource counts, and core settings.

---

## 🛡️ Security & Operational Notes

### Kill Switch (Linux)

When `kill_switch` is enabled, `rolling_vpn.py` inserts a `ROLLINGVPN` chain at rule `#1` of the `OUTPUT` table allowing only:

1. Loopback (`-o lo`)
2. Tunnel interfaces (`wg+`, `tun+`, `tap+`)
3. `ESTABLISHED,RELATED` conntrack packets
4. Configured `allowed_lan` CIDRs
5. Resolved endpoint IPs extracted from WireGuard (`Endpoint =`) and OpenVPN (`remote`) configs

> [!WARNING]
> **`command` and `nmcli` backends** do not expose endpoint IPs statically in a config file, so `rolling_vpn.py` cannot whitelist their server IPs automatically. Keep `kill_switch` off for those backends or manually manage firewall rules—and remember **`sudo python3 rolling_vpn.py panic`** (or the dashboard **Panic** button) removes the `ROLLINGVPN` chain immediately if you ever get locked out.

### Proxy Chaining Caveat

Proxy modes (`env` and `proxychains`) wrap TCP traffic initiated by the `rolling_vpn.py` process (such as health checks and TCP-based CLI commands). **WireGuard uses UDP and is not routed through SOCKS/HTTP proxy chains.**

### Root Privileges & Disclaimer

- Linux VPN interface creation (`wg-quick`, `openvpn`) and `iptables` rules typically require `root` (`sudo`).
- On connect, if the external IP still matches your pre-VPN baseline IP, a warning is logged so you can detect split-tunnel or routing misconfigurations.
- **Note:** As documented in `rolling_vpn.py`, *this tool manages VPN connections; it does not itself provide anonymity.*

---

## 📁 Project Structure

```text
RollingVPN/
├── rolling_vpn.py                   # Core VPN rotation daemon, backends, health checks & kill switch
├── rolling_vpn.example.json         # Example WireGuard configuration
├── rolling_vpn.example.command.json # Example custom CLI command configuration
├── requirements-web.txt             # Python dependencies for the web control panel (Flask)
└── webapp/
    ├── app.py                       # Flask routes, Basic Auth, CSRF protection & /api/status
    ├── manager.py                   # Daemon lifecycle, config generation & chain testing
    ├── proxygen.py                  # Proxy URL/env builder & proxychains.conf generator
    ├── store.py                     # Thread-safe atomic JSON state persistence (webapp/data/)
    ├── static/
    │   ├── app.js                   # Live 5-second dashboard polling
    │   └── style.css                # Dark-mode control panel theme
    └── templates/                   # Jinja2 templates (dashboard, servers, proxies, chains, logs, settings)
```
