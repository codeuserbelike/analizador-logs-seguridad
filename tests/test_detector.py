"""Pruebas unitarias para el motor de detección SOC y generación de reportes."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.detector import analyze_logs, parse_log_line
from src.html_report import generate_html_report


def _make_line(
    ip: str,
    ts: datetime,
    method: str,
    path: str,
    status: int,
    size_bytes: int = 500,
    user: str = "-",
) -> str:
    ts_str = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (
        f'{ip} - {user} [{ts_str}] "{method} {path} HTTP/1.1" '
        f'{status} {size_bytes} "TestAgent/1.0" host=api.caribedigital.local'
    )


def test_parse_log_line() -> None:
    """Verifica el parseo correcto de líneas válidas y el descarte de líneas malformadas."""
    valid = (
        '192.0.2.15 - usr_101 [15/Mar/2026:08:15:22 +0000] '
        '"GET /api/cuentas/saldo HTTP/1.1" 200 1428 "CaribeDigitalApp/3.2" host=api.caribedigital.local'
    )
    parsed = parse_log_line(valid)
    assert parsed is not None
    assert parsed["ip"] == "192.0.2.15"
    assert parsed["usuario"] == "usr_101"
    assert parsed["metodo"] == "GET"
    assert parsed["ruta"] == "/api/cuentas/saldo"
    assert parsed["status"] == 200
    assert parsed["bytes_enviados"] == 1428
    assert parsed["hora"] == 8

    assert parse_log_line("linea invalida sin formato http") is None


def test_detect_brute_force_and_compromise_t1110(tmp_path: Path) -> None:
    """Detecta ráfaga de 401 en /api/auth/login seguida de 200 OK como CRÍTICA (T1110)."""
    base = datetime(2026, 3, 15, 3, 0, 0, tzinfo=timezone.utc)
    lines = [
        _make_line("203.0.113.45", base + timedelta(seconds=i * 5), "POST", "/api/auth/login", 401)
        for i in range(25)
    ]
    lines.append(
        _make_line(
            "203.0.113.45",
            base + timedelta(seconds=135),
            "POST",
            "/api/auth/login",
            200,
            user="usr_admin",
        )
    )

    log_file = tmp_path / "bf.log"
    log_file.write_text("\n".join(lines), encoding="utf-8")

    report = analyze_logs(log_file, tmp_path / "soc.db", tmp_path / "resumen.json")
    t1110 = [a for a in report["alertas"] if a["mitre_tecnica"] == "T1110"]
    assert len(t1110) == 1
    assert t1110[0]["severidad"] == "CRÍTICA"
    assert t1110[0]["ip_origen"] == "203.0.113.45"
    assert "usr_admin" in t1110[0]["evidencia"]


def test_detect_sqli_xss_path_traversal_t1190(tmp_path: Path) -> None:
    """Detecta firmas de SQLi, XSS y Path Traversal mapeadas a T1190."""
    base = datetime(2026, 3, 15, 11, 0, 0, tzinfo=timezone.utc)
    lines = [
        _make_line("198.51.100.214", base, "GET", "/api/clientes?q=a'%20OR%201=1--", 400),
        _make_line("198.51.100.214", base + timedelta(seconds=10), "GET", "/api/cuentas?id=1%20UNION%20SELECT%201,2--", 403),
        _make_line("198.51.100.229", base + timedelta(seconds=20), "GET", "/api/ticket?msg=<script>alert(1)</script>", 400),
        _make_line("198.51.100.229", base + timedelta(seconds=30), "GET", "/api/doc?f=%2e%2e%2fetc%2fpasswd", 403),
    ]

    log_file = tmp_path / "web.log"
    log_file.write_text("\n".join(lines), encoding="utf-8")

    report = analyze_logs(log_file, tmp_path / "soc.db", tmp_path / "resumen.json")
    t1190 = [a for a in report["alertas"] if a["mitre_tecnica"] == "T1190"]
    assert len(t1190) == 2
    ips = {a["ip_origen"] for a in t1190}
    assert ips == {"198.51.100.214", "198.51.100.229"}


def test_detect_directory_scanner_t1595(tmp_path: Path) -> None:
    """Detecta ráfaga de errores 404 en rutas sensibles como escaneo T1595."""
    base = datetime(2026, 3, 15, 9, 30, 0, tzinfo=timezone.utc)
    paths = ["/.env", "/wp-admin", "/phpmyadmin", "/actuator/env", "/.git/config"]
    lines = [
        _make_line("203.0.113.91", base + timedelta(seconds=i * 2), "GET", paths[i % len(paths)], 404)
        for i in range(30)
    ]

    log_file = tmp_path / "scan.log"
    log_file.write_text("\n".join(lines), encoding="utf-8")

    report = analyze_logs(log_file, tmp_path / "soc.db", tmp_path / "resumen.json")
    t1595 = [a for a in report["alertas"] if a["mitre_tecnica"] == "T1595"]
    assert len(t1595) == 1
    assert t1595[0]["severidad"] == "MEDIA"
    assert t1595[0]["ip_origen"] == "203.0.113.91"


def test_detect_data_exfiltration_t1530(tmp_path: Path) -> None:
    """Detecta descarga superior a 50 MB en 10 minutos sobre /api/export (T1530)."""
    base = datetime(2026, 3, 15, 2, 30, 0, tzinfo=timezone.utc)
    lines = [
        _make_line(
            "203.0.113.112",
            base + timedelta(seconds=i * 30),
            "GET",
            "/api/export/clientes",
            200,
            size_bytes=6_000_000,
            user="svc_reportes",
        )
        for i in range(10)
    ]

    log_file = tmp_path / "exfil.log"
    log_file.write_text("\n".join(lines), encoding="utf-8")

    report = analyze_logs(log_file, tmp_path / "soc.db", tmp_path / "resumen.json")
    t1530 = [a for a in report["alertas"] if a["mitre_tecnica"] == "T1530"]
    assert len(t1530) == 1
    assert t1530[0]["severidad"] == "CRÍTICA"
    assert t1530[0]["ip_origen"] == "203.0.113.112"


def test_generate_html_report(tmp_path: Path) -> None:
    """Verifica que el reporte SOC HTML se genere con las secciones clave."""
    sample_report = {
        "metadata": {
            "archivo_analizado": "sample.log",
            "fecha_analisis_utc": "2026-03-15 12:00:00 UTC",
            "host_monitoreado": "api.caribedigital.local",
            "total_eventos_validos": 100,
            "lineas_descartadas": 0,
            "total_alertas": 1,
            "conteo_severidad": {"CRÍTICA": 1, "ALTA": 0, "MEDIA": 0},
            "ips_atacantes_unicas": 1,
        },
        "alertas": [
            {
                "id_alerta": "SOC-001",
                "regla": "Fuerza Bruta con Posible Compromiso",
                "severidad": "CRÍTICA",
                "mitre_tecnica": "T1110",
                "mitre_tactica": "Credential Access",
                "mitre_nombre": "Brute Force",
                "ip_origen": "203.0.113.45",
                "eventos_relacionados": 26,
                "ventana_inicio": "2026-03-15T03:00:00+00:00",
                "ventana_fin": "2026-03-15T03:02:15+00:00",
                "descripcion": "Ráfaga de 401 seguida de 200 OK.",
                "evidencia": "25x HTTP 401 + 1x HTTP 200",
                "remediacion": "Bloquear IP y revocar sesión.",
            }
        ],
        "top_ips_sospechosas": [
            {
                "ip": "203.0.113.45",
                "eventos_sospechosos": 26,
                "severidad_maxima": "CRÍTICA",
                "tecnicas_mitre": ["T1110"],
            }
        ],
        "timeline_sospechoso_por_hora": {f"{h:02d}": 0 for h in range(24)},
    }

    html_file = generate_html_report(sample_report, tmp_path / "reporte_soc.html")
    assert html_file.exists()
    content = html_file.read_text(encoding="utf-8")
    assert "Reporte SOC de Incidentes de Seguridad" in content
    assert "T1110" in content
    assert "203.0.113.45" in content
    assert "SOC-001" in content
