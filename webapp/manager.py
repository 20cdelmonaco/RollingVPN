import json
import os
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

import proxygen


class VPNManager:
    def __init__(self, project_root, data_dir, store):
        self.project_root = Path(project_root)
        self.data_dir = Path(data_dir)
        self.store = store
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.script = self.project_root / "rolling_vpn.py"
        self.config_path = self.data_dir / "generated_rolling_vpn.json"
        self.state_path = self.data_dir / "rolling_vpn.state.json"
        self.pid_path = self.data_dir / "rolling_vpn.pid"
        self.log_path = self.data_dir / "rolling_vpn.manager.log"
        self.proxychains_path = self.data_dir / "proxychains.conf"

    def pid(self):
        try:
            return int(self.pid_path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return None

    def is_running(self):
        pid = self.pid()
        if pid is None:
            return False
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True

    def _enabled_servers(self):
        data = self.store.snapshot()
        servers = []
        for server in data["servers"]:
            if not server.get("enabled", True):
                continue
            entry = {
                "name": server.get("name", "unnamed"),
                "type": server.get("type") or data["settings"].get("default_backend", "wireguard"),
            }
            if server.get("config"):
                entry["config"] = server["config"]
            if server.get("connection"):
                entry["connection"] = server["connection"]
            for key in ("up", "down"):
                if server.get(key):
                    try:
                        entry[key] = shlex.split(server[key])
                    except ValueError as exc:
                        raise ValueError(f"server '{entry['name']}' has invalid {key} command: {exc}")
            servers.append(entry)
        return servers

    def build_config(self):
        data = self.store.snapshot()
        settings = data["settings"]
        servers = self._enabled_servers()
        if not servers:
            raise ValueError("no enabled VPN servers configured")

        return {
            "backend": settings.get("default_backend", "wireguard"),
            "rotation_interval": int(settings.get("rotation_interval", 300)),
            "health_check_url": settings.get("health_check_url", "https://api.ipify.org"),
            "health_check_timeout": float(settings.get("health_check_timeout", 10)),
            "startup_wait": float(settings.get("startup_wait", 3)),
            "max_failover_attempts": int(settings.get("max_failover_attempts", 3)),
            "kill_switch": bool(settings.get("kill_switch", False)),
            "dry_run": bool(settings.get("dry_run", False)),
            "allowed_lan": settings.get("allowed_lan") or [],
            "log_file": str(self.data_dir / "rolling_vpn.log"),
            "state_file": str(self.state_path),
            "servers": servers,
        }

    def write_config(self):
        config = self.build_config()
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        return config

    def _proxy_context(self):
        data = self.store.snapshot()
        mode = data.get("proxy_mode", "off")
        if mode not in ("env", "proxychains"):
            return mode, {}, None
        chain = self.store.default_chain()
        proxies = self.store.chain_proxies(chain)
        if not chain or not proxies:
            return mode, {}, None
        env = proxygen.build_env(chain, proxies)
        proxygen.write_proxychains(chain, proxies, self.proxychains_path)
        binary = proxygen.proxychains_binary()
        return mode, env, binary

    def launch_command(self, once=False):
        cmd = [sys.executable, str(self.script), "once" if once else "run", "-c", str(self.config_path)]
        mode, env, binary = self._proxy_context()
        if mode == "proxychains":
            if binary:
                cmd = [binary, "-f", str(self.proxychains_path)] + cmd
                env = {}
        return cmd, env

    def start(self, once=False):
        if self.is_running():
            return False, "Rolling VPN is already running"

        try:
            self.write_config()
        except ValueError as exc:
            return False, str(exc)

        cmd, extra_env = self.launch_command(once=once)
        env = os.environ.copy()
        env.update(extra_env)

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        log_handle = open(self.log_path, "ab")
        log_handle.write(f"\n=== launch {time.strftime('%Y-%m-%d %H:%M:%S')} ({'once' if once else 'run'}) ===\n".encode())
        log_handle.flush()

        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(self.project_root),
                env=env,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except Exception as exc:
            log_handle.close()
            return False, f"failed to launch: {exc}"
        finally:
            log_handle.close()

        self.pid_path.write_text(str(proc.pid), encoding="utf-8")
        mode, _, binary = self._proxy_context()
        suffix = ""
        if mode == "proxychains":
            suffix = f" via proxychains ({binary or 'env fallback'})"
        elif mode == "env":
            suffix = " with proxy env"
        return True, f"started (pid {proc.pid}){suffix}"

    def stop(self):
        pid = self.pid()
        if pid is not None:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    os.kill(pid, 0)
                except OSError:
                    break
                time.sleep(0.2)
            else:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        try:
            self.pid_path.unlink()
        except OSError:
            pass

        self._run_cleanup("stop")
        return True, "stopped rolling VPN and cleaned up"

    def panic(self):
        self._run_cleanup("panic")
        try:
            self.pid_path.unlink()
        except OSError:
            pass
        return True, "kill switch removed (panic)"

    def _run_cleanup(self, action):
        if not self.config_path.exists():
            try:
                self.write_config()
            except ValueError:
                return
        try:
            subprocess.run(
                [sys.executable, str(self.script), action, "-c", str(self.config_path)],
                cwd=str(self.project_root),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
        except Exception:
            pass

    def test_chain(self):
        chain = self.store.default_chain()
        proxies = self.store.chain_proxies(chain)
        if not chain or not proxies:
            return False, "no active chain with proxies configured"

        proxygen.write_proxychains(chain, proxies, self.proxychains_path)
        binary = proxygen.proxychains_binary()
        test_script = (
            "import urllib.request;"
            "print(urllib.request.urlopen('https://api.ipify.org', timeout=10).read().decode())"
        )

        try:
            if binary:
                proc = subprocess.run(
                    [binary, "-f", str(self.proxychains_path), sys.executable, "-c", test_script],
                    capture_output=True,
                    text=True,
                    timeout=45,
                )
            else:
                first = proxies[0]
                if first.get("type") != "http":
                    return False, "proxychains not installed and first hop is not HTTP"
                url = proxygen.proxy_url(first)
                env = os.environ.copy()
                env.update({
                    "HTTP_PROXY": url,
                    "HTTPS_PROXY": url,
                    "http_proxy": url,
                    "https_proxy": url,
                })
                proc = subprocess.run(
                    [sys.executable, "-c", test_script],
                    capture_output=True,
                    text=True,
                    timeout=45,
                    env=env,
                )
        except Exception as exc:
            return False, f"chain test error: {exc}"

        if proc.returncode == 0:
            return True, f"chain OK, exit IP: {proc.stdout.strip()}"
        detail = (proc.stderr or proc.stdout or "test failed").strip()
        return False, detail[:400]

    def tail_log(self, lines=120):
        if not self.log_path.exists():
            return ""
        try:
            content = self.log_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return ""
        return "\n".join(content[-lines:])

    def last_state(self):
        if not self.state_path.exists():
            return None
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def generated_config_text(self):
        if self.config_path.exists():
            return self.config_path.read_text(encoding="utf-8", errors="ignore")
        try:
            return json.dumps(self.build_config(), indent=2)
        except ValueError as exc:
            return f"# cannot build config: {exc}"

    def proxychains_text(self):
        if self.proxychains_path.exists():
            return self.proxychains_path.read_text(encoding="utf-8", errors="ignore")
        return "# proxychains.conf will be generated when a chain is active and mode is 'proxychains'"
