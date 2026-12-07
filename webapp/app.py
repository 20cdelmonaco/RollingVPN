#!/usr/bin/env python3
"""Rolling VPN web control panel.

A local Flask dashboard for managing VPN server books, proxy chains, rotation
settings, and the underlying rolling_vpn.py daemon. Binds to localhost only.
"""

import os
import secrets
import shutil
import threading
import time
import urllib.request
from pathlib import Path

from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

import proxygen
from manager import VPNManager
from store import Store

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)


def load_secret_key():
    env_key = os.environ.get("WEBAPP_SECRET_KEY")
    if env_key:
        return env_key
    path = DATA_DIR / "secret_key"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    key = secrets.token_hex(32)
    path.write_text(key, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
)
app.secret_key = load_secret_key()

store = Store(DATA_DIR / "state.json")
manager = VPNManager(PROJECT_ROOT, DATA_DIR, store)

WEBAPP_USER = os.environ.get("WEBAPP_USER")
WEBAPP_PASS = os.environ.get("WEBAPP_PASS", "")

_ip_cache = {"value": None, "at": 0.0}
_ip_lock = threading.Lock()


def csrf_token():
    token = session.get("csrf")
    if not token:
        token = secrets.token_hex(16)
        session["csrf"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


def _bool(name):
    return request.form.get(name) in ("on", "true", "1", "yes")


def _int(name, default):
    raw = request.form.get(name, "").strip()
    if not raw:
        return default
    return int(raw)


def _float(name, default):
    raw = request.form.get(name, "").strip()
    if not raw:
        return default
    return float(raw)


def external_ip(force=False):
    now = time.time()
    with _ip_lock:
        if not force and _ip_cache["value"] and now - _ip_cache["at"] < 15:
            return _ip_cache["value"]
    data = store.snapshot()
    url = data["settings"].get("health_check_url", "https://api.ipify.org")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "RollingVPN-Web/1.0"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            value = resp.read().decode("utf-8", "ignore").strip()
    except Exception:
        value = None
    with _ip_lock:
        _ip_cache["value"] = value
        _ip_cache["at"] = now
    return value


@app.before_request
def require_auth():
    if not WEBAPP_USER:
        return None
    auth = request.authorization
    ok = (
        auth is not None
        and secrets.compare_digest(auth.username or "", WEBAPP_USER)
        and secrets.compare_digest(auth.password or "", WEBAPP_PASS)
    )
    if not ok:
        return Response(
            "Authentication required",
            401,
            {"WWW-Authenticate": 'Basic realm="Rolling VPN"'},
        )
    return None


@app.before_request
def csrf_protect():
    if request.method != "POST":
        return None
    token = session.get("csrf")
    supplied = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
    if not token or not supplied or not secrets.compare_digest(token, supplied):
        abort(400, description="Invalid or missing CSRF token")
    return None


@app.context_processor
def inject_globals():
    data = store.snapshot()
    chain = store.default_chain()
    proxies = store.chain_proxies(chain)
    return {
        "is_running": manager.is_running(),
        "active_chain_summary": proxygen.summarize_chain(chain, proxies),
        "active_chain": chain,
        "proxy_mode": data.get("proxy_mode", "off"),
        "settings": data["settings"],
        "proxychains_binary": proxygen.proxychains_binary(),
    }


@app.route("/")
def dashboard():
    data = store.snapshot()
    chain = store.default_chain()
    proxies = store.chain_proxies(chain)
    counts = {
        "servers": len(data["servers"]),
        "enabled": sum(1 for s in data["servers"] if s.get("enabled", True)),
        "proxies": len(data["proxies"]),
        "chains": len(data["chains"]),
    }
    return render_template(
        "dashboard.html",
        counts=counts,
        last_state=manager.last_state(),
        log_tail=manager.tail_log(40),
        ip=external_ip(),
        chain_summary=proxygen.summarize_chain(chain, proxies),
        chain_hop_count=len(proxies),
    )


@app.route("/servers")
def servers():
    data = store.snapshot()
    edit_id = request.args.get("edit")
    editing = store.server(edit_id) if edit_id else None
    return render_template(
        "servers.html",
        servers=data["servers"],
        editing=editing,
        backends=("wireguard", "openvpn", "nmcli", "command"),
    )


@app.post("/servers/save")
def save_server():
    server_id = request.form.get("id") or None
    name = request.form.get("name", "").strip()
    if not name:
        flash("Server name is required", "error")
        return redirect(url_for("servers"))

    payload = {
        "name": name,
        "type": request.form.get("type", "wireguard"),
        "config": request.form.get("config", "").strip(),
        "connection": request.form.get("connection", "").strip(),
        "up": request.form.get("up", "").strip(),
        "down": request.form.get("down", "").strip(),
        "enabled": _bool("enabled"),
    }
    if request.form.get("type") not in ("wireguard", "openvpn", "nmcli", "command"):
        flash("Unknown server type", "error")
        return redirect(url_for("servers"))

    store.upsert_server(payload, server_id)
    flash(f"Server '{name}' saved", "success")
    return redirect(url_for("servers"))


@app.post("/servers/<server_id>/delete")
def delete_server(server_id):
    if store.delete_server(server_id):
        flash("Server removed", "success")
    else:
        flash("Server not found", "error")
    return redirect(url_for("servers"))


@app.post("/servers/<server_id>/toggle")
def toggle_server(server_id):
    server = store.toggle_server(server_id)
    if server:
        state = "enabled" if server.get("enabled") else "disabled"
        flash(f"Server '{server['name']}' {state}", "success")
    return redirect(url_for("servers"))


@app.route("/proxies")
def proxies():
    data = store.snapshot()
    edit_id = request.args.get("edit")
    editing = store.proxy(edit_id) if edit_id else None
    return render_template(
        "proxies.html",
        proxies=data["proxies"],
        editing=editing,
        proxy_types=("socks5", "socks4", "http"),
    )


@app.post("/proxies/save")
def save_proxy():
    proxy_id = request.form.get("id") or None
    name = request.form.get("name", "").strip()
    host = request.form.get("host", "").strip()
    if not name or not host:
        flash("Proxy name and host are required", "error")
        return redirect(url_for("proxies"))
    try:
        port = int(request.form.get("port", "0"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        flash("Proxy port must be between 1 and 65535", "error")
        return redirect(url_for("proxies"))

    payload = {
        "name": name,
        "type": request.form.get("type", "socks5"),
        "host": host,
        "port": port,
        "username": request.form.get("username", "").strip(),
    }
    password = request.form.get("password", "")
    existing = store.proxy(proxy_id) if proxy_id else None
    if password:
        payload["password"] = password
    elif existing:
        payload["password"] = existing.get("password", "")

    store.upsert_proxy(payload, proxy_id)
    flash(f"Proxy '{name}' saved", "success")
    return redirect(url_for("proxies"))


@app.post("/proxies/<proxy_id>/delete")
def delete_proxy(proxy_id):
    if store.delete_proxy(proxy_id):
        flash("Proxy removed and detached from chains", "success")
    else:
        flash("Proxy not found", "error")
    return redirect(url_for("proxies"))


@app.route("/chains")
def chains():
    data = store.snapshot()
    edit_id = request.args.get("edit")
    editing = store.chain(edit_id) if edit_id else None
    return render_template(
        "chains.html",
        chains=data["chains"],
        proxies=data["proxies"],
        editing=editing,
        chain_types=("strict_chain", "dynamic_chain", "random_chain"),
    )


@app.post("/chains/save")
def save_chain():
    chain_id = request.form.get("id") or None
    name = request.form.get("name", "").strip()
    if not name:
        flash("Chain name is required", "error")
        return redirect(url_for("chains"))

    selected = set(request.form.getlist("proxy_ids"))
    ordered = [p["id"] for p in store.snapshot()["proxies"] if p["id"] in selected]
    chain_type = request.form.get("chain_type", "strict_chain")
    if chain_type not in ("strict_chain", "dynamic_chain", "random_chain"):
        chain_type = "strict_chain"

    chain = store.upsert_chain(
        {"name": name, "chain_type": chain_type, "proxy_ids": ordered},
        chain_id,
    )
    if chain and _bool("default"):
        store.set_default_chain(chain["id"])
    flash(f"Chain '{name}' saved", "success")
    return redirect(url_for("chains"))


@app.post("/chains/<chain_id>/delete")
def delete_chain(chain_id):
    if store.delete_chain(chain_id):
        flash("Chain removed", "success")
    else:
        flash("Chain not found", "error")
    return redirect(url_for("chains"))


@app.post("/chains/<chain_id>/default")
def make_default_chain(chain_id):
    if store.chain(chain_id):
        store.set_default_chain(chain_id)
        flash("Default chain updated", "success")
    return redirect(url_for("chains"))


@app.post("/proxy/test")
def test_proxy_chain():
    ok, message = manager.test_chain()
    flash(message, "success" if ok else "error")
    return redirect(url_for("chains"))


@app.route("/settings", methods=["GET", "POST"])
def settings_page():
    if request.method == "POST":
        try:
            allowed = [
                line.strip()
                for line in request.form.get("allowed_lan", "").splitlines()
                if line.strip()
            ]
            updates = {
                "default_backend": request.form.get("default_backend", "wireguard"),
                "rotation_interval": max(5, _int("rotation_interval", 300)),
                "health_check_url": request.form.get("health_check_url", "").strip()
                or "https://api.ipify.org",
                "health_check_timeout": max(1.0, _float("health_check_timeout", 10)),
                "startup_wait": max(0.0, _float("startup_wait", 3)),
                "max_failover_attempts": max(1, _int("max_failover_attempts", 3)),
                "kill_switch": _bool("kill_switch"),
                "dry_run": _bool("dry_run"),
                "allowed_lan": allowed,
            }
        except ValueError:
            flash("Numeric fields contain invalid values", "error")
            return redirect(url_for("settings_page"))

        store.update_settings(updates)
        mode = request.form.get("proxy_mode", "off")
        if mode not in ("off", "env", "proxychains"):
            mode = "off"
        store.set_proxy_mode(mode)
        flash("Settings saved", "success")
        return redirect(url_for("settings_page"))

    data = store.snapshot()
    return render_template(
        "settings.html",
        data=data,
        root_user=(os.geteuid() == 0) if hasattr(os, "geteuid") else False,
        script_exists=manager.script.exists(),
        proxychains=proxygen.proxychains_binary(),
    )


@app.post("/actions/<action>")
def do_action(action):
    if action == "start":
        ok, message = manager.start()
    elif action == "once":
        ok, message = manager.start(once=True)
    elif action == "stop":
        ok, message = manager.stop()
    elif action == "panic":
        ok, message = manager.panic()
    else:
        abort(404)
    flash(message, "success" if ok else "error")
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/logs")
def logs():
    return render_template(
        "logs.html",
        log_tail=manager.tail_log(300),
        generated_config=manager.generated_config_text(),
        proxychains_text=manager.proxychains_text(),
        script_exists=manager.script.exists(),
    )


@app.route("/api/status")
def api_status():
    data = store.snapshot()
    chain = store.default_chain()
    proxies = store.chain_proxies(chain)
    return jsonify(
        {
            "running": manager.is_running(),
            "pid": manager.pid(),
            "external_ip": external_ip(),
            "last_state": manager.last_state(),
            "proxy_mode": data.get("proxy_mode", "off"),
            "active_chain": proxygen.summarize_chain(chain, proxies),
            "counts": {
                "servers": len(data["servers"]),
                "enabled": sum(1 for s in data["servers"] if s.get("enabled", True)),
                "proxies": len(data["proxies"]),
                "chains": len(data["chains"]),
            },
            "settings": {
                "backend": data["settings"].get("default_backend"),
                "rotation_interval": data["settings"].get("rotation_interval"),
                "kill_switch": data["settings"].get("kill_switch"),
                "dry_run": data["settings"].get("dry_run"),
            },
        }
    )


if __name__ == "__main__":
    host = os.environ.get("WEBAPP_HOST", "127.0.0.1")
    port = int(os.environ.get("WEBAPP_PORT", "5000"))
    debug = os.environ.get("WEBAPP_DEBUG", "").lower() in ("1", "true", "yes")
    print(f"Rolling VPN control panel on http://{host}:{port}  (ctrl+c to stop)")
    app.run(host=host, port=port, debug=debug, use_reloader=False)
