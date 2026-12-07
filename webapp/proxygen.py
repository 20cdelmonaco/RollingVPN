import shutil
from pathlib import Path
from urllib.parse import quote

KNOWN_PROXYCHAINS = ("proxychains4", "proxychains")


def proxychains_binary():
    for name in KNOWN_PROXYCHAINS:
        path = shutil.which(name)
        if path:
            return path
    return None


def _clean(value):
    return str(value).replace("\n", " ").replace("\r", " ").strip()


def proxy_url(proxy):
    scheme = proxy.get("type", "socks5")
    if scheme == "socks5":
        scheme = "socks5h"
    auth = ""
    username = proxy.get("username")
    if username:
        auth = quote(_clean(username), safe="")
        password = proxy.get("password")
        if password:
            auth += ":" + quote(_clean(password), safe="")
        auth += "@"
    return f"{scheme}://{auth}{_clean(proxy.get('host'))}:{int(proxy.get('port', 0))}"


def build_env(chain, proxies):
    if not chain or not proxies:
        return {}
    url = proxy_url(proxies[0])
    return {
        "HTTP_PROXY": url,
        "HTTPS_PROXY": url,
        "ALL_PROXY": url,
        "http_proxy": url,
        "https_proxy": url,
        "all_proxy": url,
        "NO_PROXY": "localhost,127.0.0.1,::1",
        "no_proxy": "localhost,127.0.0.1,::1",
    }


def write_proxychains(chain, proxies, path):
    chain_type = chain.get("chain_type", "strict_chain") if chain else "strict_chain"
    if chain_type not in ("strict_chain", "dynamic_chain", "random_chain"):
        chain_type = "strict_chain"

    lines = [
        chain_type,
        "proxy_dns",
        "remote_dns_subnet 224",
        "tcp_read_time_out 15000",
        "tcp_connect_time_out 8000",
        "",
        "[ProxyList]",
    ]
    for proxy in proxies:
        ptype = proxy.get("type", "socks5")
        if ptype not in ("socks4", "socks5", "http"):
            ptype = "socks5"
        entry = f"{ptype} {_clean(proxy.get('host'))} {int(proxy.get('port', 0))}"
        if proxy.get("username"):
            entry += f" {_clean(proxy.get('username'))}"
            if proxy.get("password"):
                entry += f" {_clean(proxy.get('password'))}"
        lines.append(entry)

    if not proxies:
        lines.append("# no proxies configured")

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def summarize_chain(chain, proxies):
    if not chain:
        return "No active chain"
    if not proxies:
        return f"{chain.get('name')} (empty)"
    hops = " -> ".join(f"{p.get('name', p.get('host'))}" for p in proxies)
    return f"{chain.get('name')} [{chain.get('chain_type', 'strict_chain')}]: {hops}"
