"""Interfaz de línea de comandos para NetBaseline Auditor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from auditor.profiles import parse_ports
from auditor.scanner import run_audit


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="net-audit",
        description="Auditoría TCP defensiva y detección de cambios respecto a baseline (solo redes autorizadas).",
    )
    parser.add_argument(
        "target",
        help="IP única o subred CIDR autorizada (ej: 127.0.0.1 o 192.168.1.0/24)",
    )
    parser.add_argument(
        "-p", "--profile",
        choices=["it", "ot", "all"],
        default="all",
        help="Perfil de puertos a comprobar (por defecto: all)",
    )
    parser.add_argument(
        "--ports",
        help="Lista manual de puertos separados por coma (ej: 22,80,443,502,8000)",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=0.5,
        help="Timeout por puerto en segundos (por defecto: 0.5)",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        help="Ruta opcional para guardar el resultado en JSON (ej: baselines/lab.json)",
    )
    return parser


def print_summary(report: dict) -> None:
    meta = report["metadata"]
    print(f"\n[OT/Net Auditor] Objetivo: {meta['target']} | Hosts analizados: {meta['scanned_hosts']}")
    print(f"Fecha (UTC): {meta['timestamp_utc']} | Activos con puertos abiertos: {meta['active_hosts']}\n")

    if not report["hosts"]:
        print("  No se detectaron puertos abiertos en el rango indicado.")
        return

    for host in report["hosts"]:
        print(f"Host: {host['ip']} ({host['status']})")
        if not host["open_ports"]:
            print("  (sin puertos abiertos en la lista comprobada)")
            continue
        for entry in host["open_ports"]:
            banner_txt = f" | banner: {entry['banner']}" if entry["banner"] else ""
            print(f"  - {entry['port']:>5}/tcp  {entry['service']:<18}{banner_txt}")
        print()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        ports = parse_ports(args.profile, args.ports)
        report = run_audit(args.target, ports, timeout=args.timeout)
    except ValueError as exc:
        print(f"Error de configuración: {exc}", file=sys.stderr)
        return 2

    print_summary(report)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Resultado guardado en: {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())