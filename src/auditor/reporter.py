"""Exportación de resultados de auditoría a CSV y Markdown."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any


def export_csv(report: dict[str, Any], path: Path) -> None:
    """Exporta los puertos abiertos detectados en formato CSV (UTF-8 BOM para Excel)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    timestamp = report["metadata"]["timestamp_utc"]

    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle, delimiter=";")
        writer.writerow(["timestamp_utc", "ip", "status", "port", "service", "banner"])

        for host in report.get("hosts", []):
            if not host["open_ports"]:
                writer.writerow([timestamp, host["ip"], host["status"], "", "", ""])
                continue
            for entry in host["open_ports"]:
                writer.writerow([
                    timestamp,
                    host["ip"],
                    host["status"],
                    entry["port"],
                    entry["service"],
                    entry["banner"] or "",
                ])


def export_markdown(
    report: dict[str, Any],
    path: Path,
    diff: dict[str, Any] | None = None,
) -> None:
    """Genera un informe técnico en Markdown con el escaneo y las desviaciones."""
    path.parent.mkdir(parents=True, exist_ok=True)
    meta = report["metadata"]

    lines = [
        "# Informe de Auditoría de Red",
        "",
        f"- **Objetivo:** `{meta['target']}`",
        f"- **Fecha (UTC):** `{meta['timestamp_utc']}`",
        f"- **Hosts analizados:** {meta['scanned_hosts']}",
        f"- **Hosts activos:** {meta['active_hosts']}",
        "",
        "## Servicios detectados",
        "",
        "| IP | Puerto | Servicio | Banner |",
        "| :--- | :--- | :--- | :--- |",
    ]

    rows_added = 0
    for host in report.get("hosts", []):
        for entry in host["open_ports"]:
            banner = (entry["banner"] or "—").replace("|", "\\|")
            lines.append(
                f"| `{host['ip']}` | `{entry['port']}/tcp` | {entry['service']} | `{banner}` |"
            )
            rows_added += 1

    if rows_added == 0:
        lines.append("| — | — | Sin puertos abiertos | — |")

    if diff is not None:
        lines.extend([
            "",
            "## Comparación con Baseline",
            "",
            f"- **Baseline referencia:** `{diff['baseline_timestamp']}`",
            f"- **Desviaciones detectadas:** {diff['summary']['total_findings']} "
            f"(críticas/altas: {diff['summary']['high_severity']})",
            "",
        ])

        if diff["has_drift"]:
            lines.extend([
                "| Severidad | Tipo | IP | Detalle |",
                "| :--- | :--- | :--- | :--- |",
            ])
            for item in diff["findings"]:
                lines.append(
                    f"| **{item['severity'].upper()}** | `{item['type']}` | `{item['ip']}` | {item['message']} |"
                )
        else:
            lines.append("Sin cambios respecto al baseline.")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")