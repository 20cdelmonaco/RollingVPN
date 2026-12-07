#!/usr/bin/env python3
"""Rolling VPN - rotate through a book of VPN servers on a schedule.

Backends: wireguard, openvpn, nmcli, command.
An optional Linux iptables kill switch is available and is OFF by default.

Run with sudo/root for the VPN backends and the kill switch.
This tool manages connections; it does not itself provide anonymity.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = SCRIPT_DIR / "rolling_vpn.json"
DEFAULT_HEALTH_URL = "https://api.ipify.org"
VALID_BACKENDS = ("wireguard", "openvpn", "nmcli", "command")


class ConfigError(Exception):
    pass


def timestamp():
    return time.strftime("%Y-%m-%d %H:%M:%S")


class Logger:
    def __init__(self, path=None):
        self.path = Path(path) if path else None

    def _write(self, message, level):
        line = f"[{timestamp()}] [{level}] {message}"
        print(line, flush=True)
        if self.path:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            except Exception:
                pass

    def info(self, message):
        self._write(message, "INFO")

    def warn(self, message):
        self._write(message, "WARN")

    def error(self, message):
        self._write(message, "ERROR")


def run_command(cmd, log, dry_run=False, timeout=None, check=True):
    """Run a command and return (returncode, stdout, stderr)."""
    is_shell = isinstance(cmd, str)
    display = cmd if is_shell else " ".join(cmd)
    if dry_run:
        log.info(f"[dry-run] would run: {display}")
        return 0, "", ""
    log.info(f"run: {display}")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=is_shell,
        )
    except FileNotFoundError:
        name = cmd if is_shell else cmd[0]
        raise RuntimeError(f"command not found: {name}")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"command timed out: {display}")

    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {display}\n{err or out}")
    return proc.returncode, out, err


class Config:
    def __init__(self, data, path):
        self.path = Path(path)
        base = self.path.parent

        def resolve(value):
            candidate = Path(value)
            return candidate if candidate.is_absolute() else (base / candidate)

        self.backend = data.get("backend", "wireguard")
        if self.backend not in VALID_BACKENDS:
            raise ConfigError(f"unknown backend '{self.backend}' (expected one of {VALID_BACKENDS})")

        self.rotation_interval = int(data.get("rotation_interval", 300))
        if self.rotation_interval < 5:
            raise ConfigError("rotation_interval must be >= 5 seconds")

        self.health_check_url = data.get("health_check_url", DEFAULT_HEALTH_URL)
        self.health_check_timeout = float(data.get("health_check_timeout", 10))
        self.startup_wait = float(data.get("startup_wait", 3))
        self.max_failover_attempts = max(1, int(data.get("max_failover_attempts", 3)))
        self.kill_switch = bool(data.get("kill_switch", False))
        self.allowed_lan = data.get(
            "allowed_lan",
            ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        )
        self.dry_run = bool(data.get("dry_run", False))
        self.log_file = resolve(data["log_file"]) if data.get("log_file") else None
        self.state_file = resolve(data.get("state_file", "rolling_vpn.state.json"))

        servers = data.get("servers") or []
        if not isinstance(servers, list) or not servers:
            raise ConfigError("config must contain a non-empty 'servers' list")
        for index, server in enumerate(servers):
            if not isinstance(server, dict):
                raise ConfigError(f"server #{index + 1} must be an object")
            server.setdefault("name", f"server-{index + 1}")
        self.servers = servers

    @classmethod
    def load(cls, path):
        config_path = Path(path)
        if not config_path.exists():
            raise ConfigError(f"config not found: {config_path}")
        try:
            data = json.loads(config_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid JSON in {config_path}: {exc}")
        return cls(data, config_path)


class Backend:
    def __init__(self, server, config, log):
        self.server = server
        self.config = config
        self.log = log

    def up(self):
        raise NotImplementedError

    def down(self):
        raise NotImplementedError

    def is_active(self):
        return True, "assumed active"

    def endpoint_ips(self):
        return []

    def _require(self, key):
        value = self.server.get(key)
        if not value:
            raise ConfigError(f"server '{self.server['name']}' is missing '{key}'")
        return value

    def _read_config_text(self):
        try:
            return Path(self._require("config")).read_text(errors="ignore")
        except Exception:
            return ""


class WireGuardBackend(Backend):
    def config_path(self):
        return self._require("config")

    def interface(self):
        return self.server.get("interface") or Path(self.config_path()).stem

    def up(self):
        run_command(["wg-quick", "up", self.config_path()], self.log, self.config.dry_run)

    def down(self):
        iface = self.interface()
        rc, out, _ = run_command(
            ["wg", "show", "interfaces"], self.log, self.config.dry_run, check=False
        )
        if self.config.dry_run or iface in out.split():
            run_command(
                ["wg-quick", "down", self.config_path()],
                self.log,
                self.config.dry_run,
                check=False,
            )

    def is_active(self):
        iface = self.interface()
        rc, out, _ = run_command(
            ["wg", "show", iface, "latest-handshakes"],
            self.log,
            self.config.dry_run,
            check=False,
        )
        if rc != 0:
            return False, f"interface '{iface}' is not available"
        handshakes = [int(token) for token in out.split() if token.isdigit()]
        if any(value > 0 for value in handshakes):
            return True, "WireGuard handshake confirmed"
        return False, "no WireGuard handshake yet"

    def endpoint_ips(self):
        ips = []
        for match in re.finditer(r"(?im)^\s*Endpoint\s*=\s*([^\s#]+)", self._read_config_text()):
            host = match.group(1)
            if host.startswith("["):
                inner = re.match(r"\[([^\]]+)\]", host)
                if inner:
                    ips.append(inner.group(1))
            else:
                ips.append(host.rsplit(":", 1)[0])
        return ips


class OpenVPNBackend(Backend):
    def __init__(self, server, config, log):
        super().__init__(server, config, log)
        self.proc = None

    def config_path(self):
        return self._require("config")

    def up(self):
        if self.config.dry_run:
            self.log.info(f"[dry-run] would start: openvpn --config {self.config_path()}")
            return
        self.proc = subprocess.Popen(
            ["openvpn", "--config", self.config_path()],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1.0)
        if self.proc.poll() is not None:
            raise RuntimeError(f"openvpn exited early (code {self.proc.returncode})")

    def down(self):
        if self.config.dry_run:
            self.log.info("[dry-run] would stop openvpn")
            return
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        else:
            run_command(
                ["pkill", "-f", self.config_path()], self.log, self.config.dry_run, check=False
            )
        self.proc = None

    def is_active(self):
        if self.proc is not None and self.proc.poll() is not None:
            return False, "openvpn process exited"
        rc, out, _ = run_command(
            ["ip", "route", "show", "default"], self.log, self.config.dry_run, check=False
        )
        if re.search(r"\bdev\s+(tun|tap)\S*", out):
            return True, "tun/tap default route present"
        rc, out, _ = run_command(
            ["ip", "-o", "link", "show", "type", "tun"], self.log, self.config.dry_run, check=False
        )
        if out.strip():
            return True, "tun interface present"
        return False, "no tun/tap interface detected"

    def endpoint_ips(self):
        ips = []
        for match in re.finditer(r"(?im)^\s*remote\s+(\S+)", self._read_config_text()):
            ips.append(match.group(1))
        return ips


class NmcliBackend(Backend):
    def connection(self):
        return self.server.get("connection") or self.server.get("config") or self.server["name"]

    def up(self):
        run_command(
            ["nmcli", "connection", "up", self.connection()], self.log, self.config.dry_run
        )

    def down(self):
        run_command(
            ["nmcli", "connection", "down", self.connection()],
            self.log,
            self.config.dry_run,
            check=False,
        )

    def is_active(self):
        rc, out, _ = run_command(
            ["nmcli", "-t", "-f", "GENERAL.STATE", "connection", "show", self.connection()],
            self.log,
            self.config.dry_run,
            check=False,
        )
        if "activated" in out.lower():
            return True, "nmcli state activated"
        return False, f"nmcli state: {out or 'unknown'}"


class CommandBackend(Backend):
    def up(self):
        self._exec("up")

    def down(self):
        self._exec("down", check=False)

    def _exec(self, key, check=True):
        cmd = self.server.get(key)
        if not cmd:
            if key == "down":
                return
            raise ConfigError(f"server '{self.server['name']}' is missing '{key}' command")
        run_command(cmd, self.log, self.config.dry_run, check=check)


BACKENDS = {
    "wireguard": WireGuardBackend,
    "openvpn": OpenVPNBackend,
    "nmcli": NmcliBackend,
    "command": CommandBackend,
}


def make_backend(server, config, log):
    kind = server.get("type", config.backend)
    backend_cls = BACKENDS.get(kind)
    if not backend_cls:
        raise ConfigError(f"unknown backend '{kind}' for server '{server.get('name')}'")
    return backend_cls(server, config, log)


class KillSwitch:
    CHAIN = "ROLLINGVPN"

    def __init__(self, config, log):
        self.config = config
        self.log = log

    def available(self):
        return platform.system().lower() == "linux" and shutil.which("iptables") is not None

    def enable(self, endpoint_ips):
        if not self.config.kill_switch:
            return
        if not self.available():
            self.log.warn("kill switch requested but iptables on Linux was not found; skipping")
            return

        self.log.info("enabling iptables kill switch (fail-closed)")
        run_command(["iptables", "-N", self.CHAIN], self.log, self.config.dry_run, check=False)
        run_command(["iptables", "-F", self.CHAIN], self.log, self.config.dry_run, check=False)

        rules = [
            ["-A", self.CHAIN, "-o", "lo", "-j", "ACCEPT"],
            ["-A", self.CHAIN, "-o", "wg+", "-j", "ACCEPT"],
            ["-A", self.CHAIN, "-o", "tun+", "-j", "ACCEPT"],
            ["-A", self.CHAIN, "-o", "tap+", "-j", "ACCEPT"],
            ["-A", self.CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ]
        for network in self.config.allowed_lan:
            rules.append(["-A", self.CHAIN, "-d", network, "-j", "ACCEPT"])
        for ip in sorted(set(endpoint_ips)):
            rules.append(["-A", self.CHAIN, "-d", ip, "-j", "ACCEPT"])
        rules.append(["-A", self.CHAIN, "-j", "DROP"])

        for rule in rules:
            run_command(["iptables"] + rule, self.log, self.config.dry_run)

        rc, _, _ = run_command(
            ["iptables", "-C", "OUTPUT", "-j", self.CHAIN], self.log, self.config.dry_run, check=False
        )
        if rc != 0:
            run_command(
                ["iptables", "-I", "OUTPUT", "1", "-j", self.CHAIN],
                self.log,
                self.config.dry_run,
            )
        self.log.info("kill switch active")

    def disable(self):
        if not self.available():
            return
        run_command(
            ["iptables", "-D", "OUTPUT", "-j", self.CHAIN], self.log, self.config.dry_run, check=False
        )
        run_command(["iptables", "-F", self.CHAIN], self.log, self.config.dry_run, check=False)
        run_command(["iptables", "-X", self.CHAIN], self.log, self.config.dry_run, check=False)


class RollingVPN:
    def __init__(self, config, log):
        self.config = config
        self.log = log
        self.current_backend = None
        self.current_index = None
        self.last_index = self._load_state()
        self.stop_requested = False
        self.baseline_ip = None
        self.kill_switch = KillSwitch(config, log)
        self._install_signal_handlers()

    def _load_state(self):
        try:
            data = json.loads(Path(self.config.state_file).read_text(encoding="utf-8"))
            return int(data.get("index", -1))
        except Exception:
            return -1

    def _save_state(self):
        if self.current_index is None:
            return
        try:
            payload = {
                "index": self.current_index,
                "server": self.config.servers[self.current_index]["name"],
                "updated": timestamp(),
            }
            Path(self.config.state_file).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except Exception as exc:
            self.log.warn(f"could not save state: {exc}")

    def _install_signal_handlers(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, self._handle_signal)
            except Exception:
                pass

    def _handle_signal(self, signum, frame):
        self.log.warn(f"received signal {signum}; shutting down after current step")
        self.stop_requested = True

    def external_ip(self):
        try:
            request = urllib.request.Request(
                self.config.health_check_url, headers={"User-Agent": "RollingVPN/1.0"}
            )
            with urllib.request.urlopen(request, timeout=self.config.health_check_timeout) as resp:
                return resp.read().decode("utf-8", "ignore").strip()
        except Exception as exc:
            self.log.warn(f"external IP check failed: {exc}")
            return None

    def health_check(self, retries=2):
        for _ in range(retries):
            ip = self.external_ip()
            if ip:
                return ip
            if self.stop_requested:
                return None
            time.sleep(1)
        return None

    def connect(self, index):
        server = self.config.servers[index]
        kind = server.get("type", self.config.backend)
        self.log.info(f"connecting to '{server['name']}' ({kind})")
        try:
            backend = make_backend(server, self.config, self.log)
        except Exception as exc:
            self.log.error(f"cannot build backend: {exc}")
            return False

        try:
            backend.up()
        except Exception as exc:
            self.log.error(f"connection failed: {exc}")
            try:
                backend.down()
            except Exception:
                pass
            return False

        if not self.config.dry_run:
            time.sleep(max(0.0, self.config.startup_wait))
            active, detail = backend.is_active()
            if not active:
                self.log.error(f"VPN is not active after connect: {detail}")
                try:
                    backend.down()
                except Exception:
                    pass
                return False

            ip = self.health_check()
            if not ip:
                self.log.error("connectivity health check failed")
                try:
                    backend.down()
                except Exception:
                    pass
                return False

            if self.baseline_ip and ip == self.baseline_ip:
                self.log.warn(
                    f"external IP ({ip}) matches the pre-VPN IP; traffic may NOT be routed through the VPN"
                )
            else:
                self.log.info(f"external IP after connect: {ip}")
        else:
            self.log.info("[dry-run] skipping active/health verification")

        self.current_backend = backend
        self.current_index = index
        self.last_index = index
        self._save_state()
        self.log.info(f"now using '{server['name']}'")
        return True

    def disconnect_current(self):
        if self.current_backend is None:
            return
        name = self.config.servers[self.current_index]["name"] if self.current_index is not None else "?"
        self.log.info(f"disconnecting '{name}'")
        try:
            self.current_backend.down()
        except Exception as exc:
            self.log.warn(f"disconnect error: {exc}")
        self.current_backend = None

    def next_indices(self, start, count):
        total = len(self.config.servers)
        for offset in range(count):
            yield (start + offset) % total

    def connect_next(self):
        total = len(self.config.servers)
        start = (self.last_index + 1) % total
        attempts = min(self.config.max_failover_attempts, total)
        for index in self.next_indices(start, attempts):
            if self.stop_requested:
                return False
            self.disconnect_current()
            if self.connect(index):
                return True
            self.log.warn("server failed, failing over to the next one")
        self.log.error("all failover attempts failed")
        return False

    def collect_endpoints(self):
        ips = []
        for server in self.config.servers:
            try:
                backend = make_backend(server, self.config, self.log)
                ips.extend(backend.endpoint_ips())
            except Exception as exc:
                self.log.warn(f"endpoint detection failed for '{server['name']}': {exc}")

        resolved = []
        for host in ips:
            try:
                resolved.append(socket.gethostbyname(host))
            except Exception:
                if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
                    resolved.append(host)
        return sorted(set(resolved))

    def run(self):
        self.log.info(
            f"starting rolling VPN: {len(self.config.servers)} servers, "
            f"{self.config.rotation_interval}s interval"
        )
        if not self.config.dry_run:
            self.baseline_ip = self.external_ip()
            if self.baseline_ip:
                self.log.info(f"pre-VPN external IP: {self.baseline_ip}")

        endpoints = self.collect_endpoints()
        if self.config.kill_switch and not endpoints:
            self.log.warn(
                "kill switch is on but no endpoint IPs were found; this backend may be blocked"
            )
        self.kill_switch.enable(endpoints)

        try:
            if not self.connect_next():
                self.log.error("could not establish an initial connection")
                return 1
            while not self.stop_requested:
                self._sleep(self.config.rotation_interval)
                if self.stop_requested:
                    break
                if not self.connect_next():
                    self.log.warn("rotation failed; will retry at the next interval")
        finally:
            self.disconnect_current()
            if self.config.kill_switch:
                self.kill_switch.disable()
            self.log.info("rolling VPN stopped")
        return 0

    def once(self):
        if not self.config.dry_run:
            self.baseline_ip = self.external_ip()
        return 0 if self.connect_next() else 1

    def _sleep(self, seconds):
        end = time.time() + seconds
        while not self.stop_requested and time.time() < end:
            time.sleep(min(1.0, max(0.0, end - time.time())))


def show_status(config, log):
    state_path = Path(config.state_file)
    print("=== Rolling VPN Status ===")
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
        print(f"Last server: {state.get('server')} (index {state.get('index')})")
        print(f"Updated:     {state.get('updated')}")
    except Exception:
        print("Last server: <none>")
    print(f"Backend:     {config.backend}")
    print(f"Interval:    {config.rotation_interval}s")
    print(f"Kill switch: {'on' if config.kill_switch else 'off'}")
    vpn = RollingVPN(config, log)
    print(f"Current ext IP: {vpn.external_ip() or '<unreachable>'}")
    return 0


def show_list(config):
    print("=== Configured VPN Servers ===")
    for index, server in enumerate(config.servers):
        kind = server.get("type", config.backend)
        target = server.get("config") or server.get("connection") or ""
        print(f"{index:>2}. {server['name']:<20} {kind:<10} {target}")
    return 0


def stop_all(config, log):
    kill_switch = KillSwitch(config, log)
    kill_switch.disable()
    for server in config.servers:
        try:
            backend = make_backend(server, config, log)
            backend.down()
        except Exception as exc:
            log.warn(f"cleanup failed for '{server['name']}': {exc}")
    log.info("removed kill switch and tore down configured VPN connections")
    return 0


def panic(config, log):
    kill_switch = KillSwitch(config, log)
    kill_switch.disable()
    log.info("kill switch removed (panic)")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="Rotate through a book of VPN servers on a schedule."
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="run",
        choices=["run", "once", "status", "list", "stop", "panic"],
    )
    parser.add_argument("-c", "--config", default=str(DEFAULT_CONFIG))
    parser.add_argument("--dry-run", action="store_true", help="log commands without changing the network")
    parser.add_argument("--interval", type=int, help="override rotation_interval (seconds)")
    parser.add_argument("--kill-switch", action="store_true", help="force-enable the Linux kill switch")
    parser.add_argument("--no-kill-switch", action="store_true", help="force-disable the Linux kill switch")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        config = Config.load(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    if args.dry_run:
        config.dry_run = True
    if args.interval:
        config.rotation_interval = max(5, args.interval)
    if args.kill_switch:
        config.kill_switch = True
    if args.no_kill_switch:
        config.kill_switch = False

    log = Logger(config.log_file)

    if os.geteuid() != 0 and args.command in ("run", "once", "stop", "panic"):
        log.warn("not running as root; VPN and iptables commands may fail (use sudo)")

    if args.command == "list":
        return show_list(config)
    if args.command == "status":
        return show_status(config, log)
    if args.command == "stop":
        return stop_all(config, log)
    if args.command == "panic":
        return panic(config, log)
    if args.command == "once":
        return RollingVPN(config, log).once()

    return RollingVPN(config, log).run()


if __name__ == "__main__":
    sys.exit(main())
