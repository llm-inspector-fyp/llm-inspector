"""
Outbound URL guard (SSRF protection) for requests the web app makes on a
user's behalf: connection tests, Ollama model listing, target registration.

Rules:
  - only http/https;
  - link-local (incl. cloud metadata 169.254.169.254), multicast,
    unspecified and reserved addresses are always blocked;
  - private network ranges are blocked unless allow-listed;
  - loopback is allowed by default, because local models (Ollama) are a
    core use case; set LLM_INSPECTOR_ALLOW_LOOPBACK=false to block it.

Allow-list: LLM_INSPECTOR_ALLOWED_HOSTS, comma-separated hostnames, IPs or
CIDR ranges (e.g. "10.0.5.0/24,llm.internal.example").
Every resolved address of a host must pass, and callers must not follow
redirects (a redirect could point somewhere the guard never checked).
"""

from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlsplit


class BlockedURLError(ValueError):
    pass


def _allow_list() -> tuple[set[str], list[ipaddress._BaseNetwork]]:
    hosts: set[str] = set()
    nets: list[ipaddress._BaseNetwork] = []
    for item in (os.getenv("LLM_INSPECTOR_ALLOWED_HOSTS") or "").split(","):
        item = item.strip().lower()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            hosts.add(item)
    return hosts, nets


def _loopback_allowed() -> bool:
    return (os.getenv("LLM_INSPECTOR_ALLOW_LOOPBACK") or "true").lower() not in ("0", "false", "no")


def check_url(url: str) -> str:
    """Return the URL if it is allowed, else raise BlockedURLError."""
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https"):
        raise BlockedURLError("Only http:// and https:// URLs are allowed.")
    host = (parts.hostname or "").lower()
    if not host:
        raise BlockedURLError("The URL has no host.")

    allowed_hosts, allowed_nets = _allow_list()
    if host in allowed_hosts:
        return url

    try:
        infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80))
    except socket.gaierror as e:
        raise BlockedURLError(f"Could not resolve host {host!r}.") from e

    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if any(ip in net for net in allowed_nets):
            continue
        if ip.is_loopback:  # checked first: ::1 also counts as "reserved"
            if _loopback_allowed():
                continue
            raise BlockedURLError(f"{host} is a loopback address and loopback targets are disabled.")
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise BlockedURLError(f"{host} resolves to {ip}, a blocked address range.")
        if ip.is_private:
            raise BlockedURLError(
                f"{host} resolves to private address {ip}. Add it to "
                "LLM_INSPECTOR_ALLOWED_HOSTS if you are authorized to test it."
            )
    return url
