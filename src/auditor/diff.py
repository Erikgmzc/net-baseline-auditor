"""Comparación entre un escaneo actual y un archivo baseline."""

from __future__ import annotations

from typing import Any

HIGH_RISK_PORTS = {23, 102, 445, 502, 1883, 3389, 4840, 20000, 44818}


def _index_hosts(report: dict[str, Any]) -> dict[str, dict[int, dict[str, Any]]]:
    """Convierte la lista de hosts en un mapa {ip: {puerto: datos}}."""
    indexed: dict[str, dict[int, dict[str, Any]]] = {}
    for host in report.get("hosts", []):
        ports_map = {p["port"]: p for p in host.get("open_ports", [])}
        if ports_map:
            indexed[host["ip"]] = ports_map
    return indexed


def compare_with_baseline(
    current: dict[str, Any],
    baseline: dict[str, Any],
) -> dict[str, Any]:
    """Detecta hosts nuevos, hosts caídos y cambios de puertos."""
    curr_map = _index_hosts(current)
    base_map = _index_hosts(baseline)

    curr_ips = set(curr_map.keys())
    base_ips = set(base_map.keys())

    new_hosts = sorted(curr_ips - base_ips)
    missing_hosts = sorted(base_ips - curr_ips)
    common_ips = sorted(curr_ips & base_ips)

    findings: list[dict[str, Any]] = []

    for ip in new_hosts:
        ports = sorted(curr_map[ip].keys())
        severity = "high" if any(p in HIGH_RISK_PORTS for p in ports) else "medium"
        findings.append({
            "type": "new_host",
            "severity": severity,
            "ip": ip,
            "ports": ports,
            "message": f"Host no registrado en baseline con puertos abiertos: {ports}",
        })

    for ip in missing_hosts:
        findings.append({
            "type": "missing_host",
            "severity": "medium",
            "ip": ip,
            "ports": sorted(base_map[ip].keys()),
            "message": "Host presente en baseline que no responde en ningún puerto comprobado",
        })

    for ip in common_ips:
        curr_ports = set(curr_map[ip].keys())
        base_ports = set(base_map[ip].keys())

        for port in sorted(curr_ports - base_ports):
            service = curr_map[ip][port].get("service", "unknown")
            severity = "high" if port in HIGH_RISK_PORTS else "medium"
            findings.append({
                "type": "port_opened",
                "severity": severity,
                "ip": ip,
                "port": port,
                "service": service,
                "message": f"Nuevo puerto abierto: {port}/tcp ({service})",
            })

        for port in sorted(base_ports - curr_ports):
            service = base_map[ip][port].get("service", "unknown")
            findings.append({
                "type": "port_closed",
                "severity": "low",
                "ip": ip,
                "port": port,
                "service": service,
                "message": f"Puerto cerrado respecto a baseline: {port}/tcp ({service})",
            })

    return {
        "baseline_timestamp": baseline.get("metadata", {}).get("timestamp_utc"),
        "current_timestamp": current.get("metadata", {}).get("timestamp_utc"),
        "has_drift": len(findings) > 0,
        "summary": {
            "new_hosts": len(new_hosts),
            "missing_hosts": len(missing_hosts),
            "total_findings": len(findings),
            "high_severity": sum(1 for f in findings if f["severity"] == "high"),
        },
        "findings": findings,
    }