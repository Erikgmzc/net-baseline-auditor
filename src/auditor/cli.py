"""Interfaz de línea de comandos para NetBaseline Auditor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from auditor.diff import compare_with_baseline
from auditor.profiles import parse_ports
from auditor.reporter import export_csv, export_markdown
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
        help="Ruta para guardar el resultado en JSON (ej: baselines/lab.json)",
    )
    parser.add_argument(
        "-b", "--baseline",
        type=Path,
        help="Archivo baseline JSON contra el que comparar cambios",
    )
    parser.add_argument(
        "--csv",
        type=Path,
        help="Exportar resultados a archivo CSV (ej: reports/audit.csv)",
    )
    parser.add_argument(
        "--md",
        type=Path,
        help="Exportar informe técnico en Markdown (ej: reports/audit.md)",
    )
    return parser


def print_summary(report: dict[str, Any]) -> None:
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


def print_diff(diff: dict[str, Any]) -> None:
    print("--- Comparación con Baseline ---")
    if not diff["has_drift"]:
        print("[OK] Sin desviaciones respecto al baseline.\n")
        return

    summary = diff["summary"]
    print(
        f"[ALERTA] {summary['total_findings']} cambio(s) detectado(s) "
        f"(severidad alta: {summary['high_severity']}):\n"
    )
    for finding in diff["findings"]:
        sev = finding["severity"].upper()
        print(f"  [{sev:<6}] {finding['ip']} -> {finding['message']}")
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

    diff_result: dict[str, Any] | None = None
    if args.baseline:
        if not args.baseline.exists():
            print(f"Error: no existe el archivo baseline '{args.baseline}'.", file=sys.stderr)
            return 2
        baseline_data = json.loads(args.baseline.read_text(encoding="utf-8"))
        diff_result = compare_with_baseline(report, baseline_data)
        print_diff(diff_result)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        payload = {**report, "diff": diff_result} if diff_result is not None else report
        args.output.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"JSON guardado en: {args.output}")

    if args.csv:
        export_csv(report, args.csv)
        print(f"CSV guardado en: {args.csv}")

    if args.md:
        export_markdown(report, args.md, diff=diff_result)
        print(f"Informe Markdown guardado en: {args.md}")

    # Código de salida 1 si se detectó drift (útil para CI/CD o tareas programadas)
    return 1 if (diff_result and diff_result["has_drift"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())