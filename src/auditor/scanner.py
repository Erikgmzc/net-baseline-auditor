"""Motor de escaneo TCP concurrente usando únicamente la librería estándar."""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any


def expand_targets(target_spec: str) -> list[str]:
    """Acepta una IP única (127.0.0.1) o un bloque CIDR (192.168.1.0/24)."""
    target_spec = target_spec.strip()

    if "/" in target_spec:
        network = ipaddress.ip_network(target_spec, strict=False)
        if network.num_addresses > 1024:
            raise ValueError(
                f"Rango demasiado grande ({network.num_addresses} IPs). "
                "Limita la auditoría a subredes /22 o menores por seguridad."
            )
        hosts = [str(ip) for ip in network.hosts()]
        return hosts if hosts else [str(network.network_address)]

    ip = ipaddress.ip_address(target_spec)
    return [str(ip)]


def _grab_banner(sock: socket.socket) -> str | None:
    """Lee un banner inicial corto filtrando bytes de control binarios."""
    try:
        sock.settimeout(0.4)
        data = sock.recv(128)
        if not data:
            return None
        cleaned = "".join(
            ch if 32 <= ord(ch) <= 126 else " "
            for ch in data.decode("utf-8", errors="ignore")
        )
        normalized = " ".join(cleaned.split())
        return normalized[:80] if normalized else None
    except (socket.timeout, OSError):
        return None


def scan_port(ip: str, port: int, service: str, timeout: float = 0.5) -> dict[str, Any] | None:
    """Comprueba si un puerto TCP está abierto y devuelve su ficha."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            banner = _grab_banner(sock)
            return {
                "port": port,
                "service": service,
                "banner": banner,
            }
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def scan_host(ip: str, ports: dict[int, str], timeout: float = 0.5, workers: int = 32) -> dict[str, Any]:
    """Escanea todos los puertos indicados sobre una IP concreta."""
    open_ports: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=min(workers, max(len(ports), 1))) as pool:
        futures = [
            pool.submit(scan_port, ip, port, service, timeout)
            for port, service in ports.items()
        ]
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                open_ports.append(result)

    open_ports.sort(key=lambda item: item["port"])

    return {
        "ip": ip,
        "status": "up" if open_ports else "no_open_ports",
        "open_ports": open_ports,
    }


def run_audit(
    target_spec: str,
    ports: dict[int, str],
    timeout: float = 0.5,
    workers: int = 32,
) -> dict[str, Any]:
    """Ejecuta la auditoría completa sobre uno o varios hosts."""
    targets = expand_targets(target_spec)
    hosts: list[dict[str, Any]] = []

    for ip in targets:
        host_result = scan_host(ip, ports, timeout=timeout, workers=workers)
        # En escaneos de subred, guardamos solo los hosts con puertos abiertos
        if len(targets) == 1 or host_result["open_ports"]:
            hosts.append(host_result)

    return {
        "metadata": {
            "target": target_spec,
            "scanned_hosts": len(targets),
            "active_hosts": sum(1 for h in hosts if h["open_ports"]),
            "ports_checked": sorted(ports.keys()),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        },
        "hosts": hosts,
    }