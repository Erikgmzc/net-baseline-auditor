"""Tests unitarios para perfiles, validación de rangos, diff de baseline y exportadores."""

from __future__ import annotations

from pathlib import Path

import pytest

from auditor.diff import compare_with_baseline
from auditor.profiles import parse_ports
from auditor.reporter import export_csv, export_markdown
from auditor.scanner import expand_targets


def test_parse_ports_profiles_and_custom() -> None:
    ot_ports = parse_ports("ot")
    assert 502 in ot_ports
    assert ot_ports[502] == "Modbus-TCP"

    custom = parse_ports("all", "22, 502, 9999")
    assert custom == {22: "SSH", 502: "Modbus-TCP", 9999: "unknown"}

    with pytest.raises(ValueError):
        parse_ports("all", "70000")


def test_expand_targets_valid_and_safety_limit() -> None:
    assert expand_targets("127.0.0.1") == ["127.0.0.1"]
    assert expand_targets("10.10.20.0/30") == ["10.10.20.1", "10.10.20.2"]

    with pytest.raises(ValueError, match="Rango demasiado grande"):
        expand_targets("10.0.0.0/16")


def test_compare_with_baseline_detects_drift_and_severity() -> None:
    baseline = {
        "metadata": {"timestamp_utc": "2026-12-01T10:00:00+00:00"},
        "hosts": [
            {
                "ip": "10.10.20.11",
                "status": "up",
                "open_ports": [
                    {"port": 80, "service": "HTTP", "banner": None},
                    {"port": 443, "service": "HTTPS", "banner": None},
                ],
            },
            {
                "ip": "10.10.20.12",
                "status": "up",
                "open_ports": [{"port": 22, "service": "SSH", "banner": "SSH-2.0-OpenSSH"}],
            },
        ],
    }

    current = {
        "metadata": {"timestamp_utc": "2026-12-01T12:00:00+00:00"},
        "hosts": [
            {
                "ip": "10.10.20.11",
                "status": "up",
                "open_ports": [
                    {"port": 80, "service": "HTTP", "banner": None},
                    {"port": 502, "service": "Modbus-TCP", "banner": None},
                ],
            },
            {
                "ip": "10.10.20.99",
                "status": "up",
                "open_ports": [{"port": 8080, "service": "HTTP-Proxy", "banner": None}],
            },
        ],
    }

    diff = compare_with_baseline(current, baseline)

    assert diff["has_drift"] is True
    assert diff["summary"]["new_hosts"] == 1
    assert diff["summary"]["missing_hosts"] == 1
    assert diff["summary"]["high_severity"] == 1

    types_found = {(f["type"], f["ip"], f.get("port")) for f in diff["findings"]}
    assert ("new_host", "10.10.20.99", None) in types_found
    assert ("missing_host", "10.10.20.12", None) in types_found
    assert ("port_opened", "10.10.20.11", 502) in types_found
    assert ("port_closed", "10.10.20.11", 443) in types_found


def test_compare_with_baseline_no_drift() -> None:
    snapshot = {
        "metadata": {"timestamp_utc": "2026-12-01T10:00:00+00:00"},
        "hosts": [
            {
                "ip": "127.0.0.1",
                "status": "up",
                "open_ports": [{"port": 8000, "service": "HTTP-Alt", "banner": None}],
            }
        ],
    }

    diff = compare_with_baseline(snapshot, snapshot)
    assert diff["has_drift"] is False
    assert diff["summary"]["total_findings"] == 0


def test_exporters_create_valid_csv_and_markdown(tmp_path: Path) -> None:
    report = {
        "metadata": {
            "target": "127.0.0.1",
            "scanned_hosts": 1,
            "active_hosts": 1,
            "ports_checked": [8000],
            "timestamp_utc": "2026-12-01T12:00:00+00:00",
        },
        "hosts": [
            {
                "ip": "127.0.0.1",
                "status": "up",
                "open_ports": [{"port": 8000, "service": "HTTP-Alt", "banner": "PHP/8.5"}],
            }
        ],
    }

    csv_file = tmp_path / "audit.csv"
    md_file = tmp_path / "audit.md"

    export_csv(report, csv_file)
    export_markdown(report, md_file)

    csv_content = csv_file.read_text(encoding="utf-8-sig")
    md_content = md_file.read_text(encoding="utf-8")

    assert "127.0.0.1;up;8000;HTTP-Alt;PHP/8.5" in csv_content
    assert "| `127.0.0.1` | `8000/tcp` | HTTP-Alt | `PHP/8.5` |" in md_content