import json
import os
import threading
import uuid
from pathlib import Path


def new_id():
    return uuid.uuid4().hex[:12]


def default_state():
    return {
        "settings": {
            "default_backend": "wireguard",
            "rotation_interval": 300,
            "health_check_url": "https://api.ipify.org",
            "health_check_timeout": 10,
            "startup_wait": 3,
            "max_failover_attempts": 3,
            "kill_switch": False,
            "dry_run": False,
            "allowed_lan": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            "auto_start": False,
        },
        "servers": [],
        "proxies": [],
        "chains": [],
        "proxy_mode": "off",
    }


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        if not self.path.exists():
            self._save(default_state())
        self.data = self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            data = default_state()
        base = default_state()
        base.update(data if isinstance(data, dict) else {})
        base["settings"] = {**default_state()["settings"], **base.get("settings", {})}
        for key in ("servers", "proxies", "chains"):
            if not isinstance(base.get(key), list):
                base[key] = []
        return base

    def _save(self, data):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        os.replace(tmp, self.path)

    def save(self):
        with self._lock:
            self._save(self.data)

    def snapshot(self):
        with self._lock:
            return json.loads(json.dumps(self.data))

    def settings(self):
        return self.data["settings"]

    def update_settings(self, updates):
        with self._lock:
            self.data["settings"].update(updates)
            self.save()

    def set_proxy_mode(self, mode):
        with self._lock:
            self.data["proxy_mode"] = mode
            self.save()

    def _find(self, collection, item_id):
        for item in self.data[collection]:
            if item.get("id") == item_id:
                return item
        return None

    def server(self, server_id):
        return self._find("servers", server_id)

    def proxy(self, proxy_id):
        return self._find("proxies", proxy_id)

    def chain(self, chain_id):
        return self._find("chains", chain_id)

    def upsert_server(self, payload, server_id=None):
        with self._lock:
            if server_id:
                server = self._find("servers", server_id)
                if server is None:
                    return None
                server.update(payload)
                self.save()
                return server
            server = {"id": new_id(), **payload}
            self.data["servers"].append(server)
            self.save()
            return server

    def delete_server(self, server_id):
        with self._lock:
            before = len(self.data["servers"])
            self.data["servers"] = [s for s in self.data["servers"] if s.get("id") != server_id]
            self.save()
            return len(self.data["servers"]) != before

    def toggle_server(self, server_id):
        with self._lock:
            server = self._find("servers", server_id)
            if server is None:
                return None
            server["enabled"] = not server.get("enabled", True)
            self.save()
            return server

    def upsert_proxy(self, payload, proxy_id=None):
        with self._lock:
            if proxy_id:
                proxy = self._find("proxies", proxy_id)
                if proxy is None:
                    return None
                proxy.update(payload)
                self.save()
                return proxy
            proxy = {"id": new_id(), **payload}
            self.data["proxies"].append(proxy)
            self.save()
            return proxy

    def delete_proxy(self, proxy_id):
        with self._lock:
            before = len(self.data["proxies"])
            self.data["proxies"] = [p for p in self.data["proxies"] if p.get("id") != proxy_id]
            for chain in self.data["chains"]:
                chain["proxy_ids"] = [pid for pid in chain.get("proxy_ids", []) if pid != proxy_id]
            self.save()
            return len(self.data["proxies"]) != before

    def upsert_chain(self, payload, chain_id=None):
        with self._lock:
            if chain_id:
                chain = self._find("chains", chain_id)
                if chain is None:
                    return None
                chain.update(payload)
                self.save()
                return chain
            chain = {"id": new_id(), **payload}
            self.data["chains"].append(chain)
            self.save()
            return chain

    def delete_chain(self, chain_id):
        with self._lock:
            before = len(self.data["chains"])
            self.data["chains"] = [c for c in self.data["chains"] if c.get("id") != chain_id]
            self.save()
            return len(self.data["chains"]) != before

    def set_default_chain(self, chain_id):
        with self._lock:
            for chain in self.data["chains"]:
                chain["default"] = chain.get("id") == chain_id
            self.save()

    def default_chain(self):
        for chain in self.data["chains"]:
            if chain.get("default"):
                return chain
        return self.data["chains"][0] if self.data["chains"] else None

    def chain_proxies(self, chain):
        if not chain:
            return []
        lookup = {p["id"]: p for p in self.data["proxies"]}
        return [lookup[pid] for pid in chain.get("proxy_ids", []) if pid in lookup]
