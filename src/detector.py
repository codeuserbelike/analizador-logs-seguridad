"""Motor de parseo, carga en SQLite y detección de incidentes SOC.

Combina reglas basadas en firmas (expresiones regulares compiladas) y reglas
comportamentales (ventanas de tiempo y agregaciones SQL) mapeadas a técnicas
de alto nivel de MITRE ATT&CK.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

# Regex compilada para logs estilo Nginx/Apache Combined con host opcional
LOG_PATTERN = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+'
    r'\S+\s+'
    r'(?P<usuario>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<metodo>[A-Z]+)\s+(?P<ruta>\S+)\s+HTTP/[\d.]+"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<bytes>\d+)\s+'
    r'"(?P<user_agent>[^"]*)"'
    r'(?:\s+host=(?P<host>\S+))?'
)

# Firmas de SQL Injection (T1190)
SQLI_PATTERN = re.compile(
    r"(?i)(\bor\s+1\s*=\s*1\b|'[\s+]*or[\s+]*'1'[\s+]*=[\s+]*'1|\bunion\s+(?:all\s+)?select\b|\bdrop\s+table\b|--\s*$|;--)"
)

# Firmas de XSS y Path Traversal (T1190)
XSS_PATH_TRAVERSAL_PATTERN = re.compile(
    r"(?i)(<\s*script\b|javascript:|onerror\s*=|\.\./|\.\.\\|/etc/passwd|/etc/shadow)"
)

# Rutas sensibles buscadas habitualmente en escaneos de enumeración (T1595)
SENSITIVE_SCAN_PATHS = (
    "/.env",
    "/wp-admin",
    "/wp-login",
    "/phpmyadmin",
    "/actuator/env",
    "/.git/config",
    "/backup.sql",
    "/config.php",
)

SEVERITY_ORDER = {"CRÍTICA": 0, "ALTA": 1, "MEDIA": 2}


def parse_log_line(line: str) -> dict[str, Any] | None:
    """Parsea una línea de log HTTP en un diccionario estructurado."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    data = match.groupdict()
    try:
        dt = datetime.strptime(data["timestamp"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None

    return {
        "ip": data["ip"],
        "usuario": data["usuario"],
        "timestamp_dt": dt,
        "timestamp_iso": dt.isoformat(),
        "hora": dt.hour,
        "metodo": data["metodo"],
        "ruta": data["ruta"],
        "status": int(data["status"]),
        "bytes_enviados": int(data["bytes"]),
        "user_agent": data["user_agent"],
        "host": data.get("host") or "desconocido",
    }


def parse_log_file(log_path: Path | str) -> tuple[list[dict[str, Any]], int]:
    """Lee y parsea todas las líneas de un archivo de logs."""
    events: list[dict[str, Any]] = []
    invalid_lines = 0

    with Path(log_path).open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            parsed = parse_log_line(line)
            if parsed is None:
                invalid_lines += 1
            else:
                events.append(parsed)

    return events, invalid_lines


def load_events_to_sqlite(events: list[dict[str, Any]], db_path: Path | str) -> Path:
    """Crea la base de datos SQLite e inserta todos los eventos parseados."""
    out_db = Path(db_path)
    out_db.parent.mkdir(parents=True, exist_ok=True)
    if out_db.exists():
        out_db.unlink()

    conn = sqlite3.connect(out_db)
    try:
        conn.execute(
            """
            CREATE TABLE eventos_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                usuario TEXT NOT NULL,
                timestamp_iso TEXT NOT NULL,
                hora INTEGER NOT NULL,
                metodo TEXT NOT NULL,
                ruta TEXT NOT NULL,
                status INTEGER NOT NULL,
                bytes_enviados INTEGER NOT NULL,
                user_agent TEXT NOT NULL,
                host TEXT NOT NULL
            )
            """
        )
        conn.executemany(
            """
            INSERT INTO eventos_log (
                ip, usuario, timestamp_iso, hora, metodo, ruta,
                status, bytes_enviados, user_agent, host
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    e["ip"],
                    e["usuario"],
                    e["timestamp_iso"],
                    e["hora"],
                    e["metodo"],
                    e["ruta"],
                    e["status"],
                    e["bytes_enviados"],
                    e["user_agent"],
                    e["host"],
                )
                for e in events
            ],
        )
        conn.execute("CREATE INDEX idx_eventos_ip ON eventos_log(ip)")
        conn.execute("CREATE INDEX idx_eventos_status ON eventos_log(status)")
        conn.execute("CREATE INDEX idx_eventos_hora ON eventos_log(hora)")
        conn.commit()
    finally:
        conn.close()

    return out_db


def _detect_brute_force(
    events: list[dict[str, Any]],
    suspicious_by_hour: dict[int, int],
    suspicious_by_ip: dict[str, int],
) -> list[dict[str, Any]]:
    """Regla T1110: ráfaga de 401 en /api/auth/login (>=20 en 5 min) + correlación 200 OK."""
    alerts: list[dict[str, Any]] = []
    auth_401_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    auth_200_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for e in events:
        if e["ruta"].startswith("/api/auth/login"):
            if e["status"] == 401:
                auth_401_by_ip[e["ip"]].append(e)
            elif e["status"] == 200:
                auth_200_by_ip[e["ip"]].append(e)

    window = timedelta(minutes=5)
    for ip, fails in auth_401_by_ip.items():
        fails.sort(key=lambda x: x["timestamp_dt"])
        # Ventana deslizante para detectar el mayor pico en 5 minutos
        best_slice: list[dict[str, Any]] = []
        left = 0
        for right in range(len(fails)):
            while fails[right]["timestamp_dt"] - fails[left]["timestamp_dt"] > window:
                left += 1
            if (right - left + 1) > len(best_slice):
                best_slice = fails[left : right + 1]

        if len(best_slice) < 20:
            continue

        start_dt = best_slice[0]["timestamp_dt"]
        end_dt = best_slice[-1]["timestamp_dt"]

        # Correlación: ¿hubo un 200 OK desde la misma IP hasta 10 minutos después?
        compromised = [
            ok
            for ok in auth_200_by_ip.get(ip, [])
            if start_dt <= ok["timestamp_dt"] <= end_dt + timedelta(minutes=10)
        ]

        for ev in best_slice + compromised:
            suspicious_by_hour[ev["hora"]] += 1
            suspicious_by_ip[ip] += 1

        if compromised:
            compromised_user = compromised[0]["usuario"]
            alerts.append(
                {
                    "regla": "Fuerza Bruta con Posible Compromiso (401 -> 200)",
                    "severidad": "CRÍTICA",
                    "mitre_tecnica": "T1110",
                    "mitre_tactica": "Credential Access",
                    "mitre_nombre": "Brute Force",
                    "ip_origen": ip,
                    "eventos_relacionados": len(best_slice) + len(compromised),
                    "ventana_inicio": start_dt.isoformat(),
                    "ventana_fin": compromised[-1]["timestamp_iso"],
                    "descripcion": (
                        f"Se detectaron {len(best_slice)} respuestas 401 en /api/auth/login "
                        f"en menos de 5 minutos seguidas de un 200 OK para el usuario '{compromised_user}'."
                    ),
                    "evidencia": f"{len(best_slice)}x HTTP 401 + {len(compromised)}x HTTP 200 (usuario: {compromised_user})",
                    "remediacion": (
                        "Bloquear IP de inmediato en WAF/firewall, revocar tokens activos del usuario, "
                        "forzar restablecimiento de contraseña y verificar MFA."
                    ),
                }
            )
        else:
            alerts.append(
                {
                    "regla": "Ataque de Fuerza Bruta / Credential Stuffing",
                    "severidad": "ALTA",
                    "mitre_tecnica": "T1110",
                    "mitre_tactica": "Credential Access",
                    "mitre_nombre": "Brute Force",
                    "ip_origen": ip,
                    "eventos_relacionados": len(best_slice),
                    "ventana_inicio": start_dt.isoformat(),
                    "ventana_fin": end_dt.isoformat(),
                    "descripcion": (
                        f"Se detectaron {len(best_slice)} intentos fallidos (401) en /api/auth/login "
                        "en una ventana de 5 minutos sin autenticación exitosa posterior."
                    ),
                    "evidencia": f"{len(best_slice)}x HTTP 401 en /api/auth/login",
                    "remediacion": (
                        "Aplicar rate-limiting estricto en /api/auth/login, bloquear IP temporalmente "
                        "en WAF y monitorear reintentos distribuidos."
                    ),
                }
            )

    return alerts


def _detect_web_injections(
    events: list[dict[str, Any]],
    suspicious_by_hour: dict[int, int],
    suspicious_by_ip: dict[str, int],
) -> list[dict[str, Any]]:
    """Reglas T1190: firmas de SQL Injection y de XSS / Path Traversal."""
    alerts: list[dict[str, Any]] = []
    sqli_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    xss_pt_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for e in events:
        decoded_path = unquote(e["ruta"])
        if SQLI_PATTERN.search(decoded_path):
            sqli_by_ip[e["ip"]].append(e)
            suspicious_by_hour[e["hora"]] += 1
            suspicious_by_ip[e["ip"]] += 1
        elif XSS_PATH_TRAVERSAL_PATTERN.search(decoded_path):
            xss_pt_by_ip[e["ip"]].append(e)
            suspicious_by_hour[e["hora"]] += 1
            suspicious_by_ip[e["ip"]] += 1

    for ip, matches in sqli_by_ip.items():
        matches.sort(key=lambda x: x["timestamp_dt"])
        sample = unquote(matches[0]["ruta"])[:90]
        severity = "CRÍTICA" if len(matches) >= 5 else "ALTA"
        alerts.append(
            {
                "regla": "Intentos de SQL Injection en API",
                "severidad": severity,
                "mitre_tecnica": "T1190",
                "mitre_tactica": "Initial Access",
                "mitre_nombre": "Exploit Public-Facing Application",
                "ip_origen": ip,
                "eventos_relacionados": len(matches),
                "ventana_inicio": matches[0]["timestamp_iso"],
                "ventana_fin": matches[-1]["timestamp_iso"],
                "descripcion": (
                    f"Se detectaron {len(matches)} peticiones con patrones de inyección SQL "
                    "en parámetros de consulta."
                ),
                "evidencia": f"Ejemplo: {sample}",
                "remediacion": (
                    "Bloquear IP en WAF, verificar uso de consultas parametrizadas (prepared statements) "
                    "y auditar logs del motor de base de datos."
                ),
            }
        )

    for ip, matches in xss_pt_by_ip.items():
        matches.sort(key=lambda x: x["timestamp_dt"])
        sample = unquote(matches[0]["ruta"])[:90]
        alerts.append(
            {
                "regla": "Sondas de XSS / Path Traversal",
                "severidad": "ALTA",
                "mitre_tecnica": "T1190",
                "mitre_tactica": "Initial Access",
                "mitre_nombre": "Exploit Public-Facing Application",
                "ip_origen": ip,
                "eventos_relacionados": len(matches),
                "ventana_inicio": matches[0]["timestamp_iso"],
                "ventana_fin": matches[-1]["timestamp_iso"],
                "descripcion": (
                    f"Se detectaron {len(matches)} intentos de inyección XSS o recorrido de directorios "
                    "(Path Traversal) en parámetros URL."
                ),
                "evidencia": f"Ejemplo: {sample}",
                "remediacion": (
                    "Aplicar sanitización y políticas CSP contra XSS, restringir lectura de archivos "
                    "mediante listas blancas y activar reglas OWASP CRS en WAF."
                ),
            }
        )

    return alerts


def _detect_directory_scanning(
    events: list[dict[str, Any]],
    suspicious_by_hour: dict[int, int],
    suspicious_by_ip: dict[str, int],
) -> list[dict[str, Any]]:
    """Regla T1595: ráfaga de respuestas 404 y sondeo de rutas sensibles."""
    alerts: list[dict[str, Any]] = []
    not_found_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for e in events:
        if e["status"] == 404:
            not_found_by_ip[e["ip"]].append(e)

    window = timedelta(minutes=10)
    for ip, items in not_found_by_ip.items():
        items.sort(key=lambda x: x["timestamp_dt"])
        best_slice: list[dict[str, Any]] = []
        left = 0
        for right in range(len(items)):
            while items[right]["timestamp_dt"] - items[left]["timestamp_dt"] > window:
                left += 1
            if (right - left + 1) > len(best_slice):
                best_slice = items[left : right + 1]

        sensitive_hits = [
            ev
            for ev in items
            if any(ev["ruta"].lower().startswith(p) for p in SENSITIVE_SCAN_PATHS)
        ]

        if len(best_slice) < 25 and len(sensitive_hits) < 5:
            continue

        flagged = best_slice if len(best_slice) >= len(sensitive_hits) else sensitive_hits
        for ev in flagged:
            suspicious_by_hour[ev["hora"]] += 1
            suspicious_by_ip[ip] += 1

        sample_paths = sorted({ev["ruta"].split("?")[0] for ev in sensitive_hits})[:5]
        alerts.append(
            {
                "regla": "Enumeración de Directorios y Endpoints Sensibles",
                "severidad": "MEDIA",
                "mitre_tecnica": "T1595",
                "mitre_tactica": "Reconnaissance",
                "mitre_nombre": "Active Scanning",
                "ip_origen": ip,
                "eventos_relacionados": len(flagged),
                "ventana_inicio": flagged[0]["timestamp_iso"],
                "ventana_fin": flagged[-1]["timestamp_iso"],
                "descripcion": (
                    f"Se detectó una ráfaga de {len(best_slice)} respuestas HTTP 404 en 10 minutos "
                    f"({len(sensitive_hits)} dirigidas a rutas sensibles conocidas)."
                ),
                "evidencia": f"Rutas sondeadas: {', '.join(sample_paths) if sample_paths else 'múltiples 404'}",
                "remediacion": (
                    "Bloquear IP escáner en WAF/Nginx, deshabilitar listados de directorios "
                    "y confirmar que archivos de configuración no estén accesibles."
                ),
            }
        )

    return alerts


def _detect_data_exfiltration(
    events: list[dict[str, Any]],
    suspicious_by_hour: dict[int, int],
    suspicious_by_ip: dict[str, int],
) -> list[dict[str, Any]]:
    """Regla T1530: descarga anómala (>50 MB en 10 min) sobre /api/export."""
    alerts: list[dict[str, Any]] = []
    export_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for e in events:
        if e["ruta"].startswith("/api/export") and e["status"] == 200:
            export_by_ip[e["ip"]].append(e)

    threshold_bytes = 50 * 1024 * 1024  # 50 MB
    window = timedelta(minutes=10)

    for ip, items in export_by_ip.items():
        items.sort(key=lambda x: x["timestamp_dt"])
        best_slice: list[dict[str, Any]] = []
        best_bytes = 0
        running_bytes = 0
        left = 0

        for right in range(len(items)):
            running_bytes += items[right]["bytes_enviados"]
            while items[right]["timestamp_dt"] - items[left]["timestamp_dt"] > window:
                running_bytes -= items[left]["bytes_enviados"]
                left += 1
            if running_bytes > best_bytes:
                best_bytes = running_bytes
                best_slice = items[left : right + 1]

        if best_bytes <= threshold_bytes:
            continue

        for ev in best_slice:
            suspicious_by_hour[ev["hora"]] += 1
            suspicious_by_ip[ip] += 1

        total_mb = round(best_bytes / (1024 * 1024), 2)
        off_hours = any(ev["hora"] < 6 or ev["hora"] >= 22 for ev in best_slice)
        usuario = best_slice[0]["usuario"]
        horario_txt = "en horario no laboral" if off_hours else "en horario operativo"

        alerts.append(
            {
                "regla": "Exfiltración / Scraping de Alto Volumen en /api/export",
                "severidad": "CRÍTICA",
                "mitre_tecnica": "T1530",
                "mitre_tactica": "Collection",
                "mitre_nombre": "Data from Cloud Storage / Sensitive API",
                "ip_origen": ip,
                "eventos_relacionados": len(best_slice),
                "ventana_inicio": best_slice[0]["timestamp_iso"],
                "ventana_fin": best_slice[-1]["timestamp_iso"],
                "descripcion": (
                    f"La cuenta '{usuario}' descargó {total_mb} MB en {len(best_slice)} peticiones "
                    f"sobre endpoints /api/export en menos de 10 minutos ({horario_txt})."
                ),
                "evidencia": f"{total_mb} MB transferidos ({len(best_slice)}x HTTP 200 en /api/export)",
                "remediacion": (
                    "Revocar credenciales/token del usuario involucrado, aplicar cuotas y paginación "
                    "en /api/export e iniciar revisión de prevención de fuga de datos (DLP)."
                ),
            }
        )

    return alerts


def analyze_logs(
    log_path: Path | str,
    db_path: Path | str = Path("output/soc_logs.db"),
    report_path: Path | str = Path("reports/resumen_incidentes.json"),
) -> dict[str, Any]:
    """Ejecuta el pipeline completo: parseo, carga SQLite, detección y JSON."""
    events, invalid_lines = parse_log_file(log_path)
    load_events_to_sqlite(events, db_path)

    suspicious_by_hour: dict[int, int] = {h: 0 for h in range(24)}
    suspicious_by_ip: dict[str, int] = defaultdict(int)

    alerts: list[dict[str, Any]] = []
    alerts.extend(_detect_brute_force(events, suspicious_by_hour, suspicious_by_ip))
    alerts.extend(_detect_web_injections(events, suspicious_by_hour, suspicious_by_ip))
    alerts.extend(_detect_directory_scanning(events, suspicious_by_hour, suspicious_by_ip))
    alerts.extend(_detect_data_exfiltration(events, suspicious_by_hour, suspicious_by_ip))

    alerts.sort(key=lambda a: (SEVERITY_ORDER.get(a["severidad"], 99), -a["eventos_relacionados"]))
    for idx, alert in enumerate(alerts, start=1):
        alert["id_alerta"] = f"SOC-{idx:03d}"

    severity_counts = {"CRÍTICA": 0, "ALTA": 0, "MEDIA": 0}
    ip_max_severity: dict[str, str] = {}
    ip_techniques: dict[str, list[str]] = defaultdict(list)

    for alert in alerts:
        sev = alert["severidad"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        ip = alert["ip_origen"]
        ip_techniques[ip].append(alert["mitre_tecnica"])
        if ip not in ip_max_severity or SEVERITY_ORDER[sev] < SEVERITY_ORDER[ip_max_severity[ip]]:
            ip_max_severity[ip] = sev

    top_ips = [
        {
            "ip": ip,
            "eventos_sospechosos": count,
            "severidad_maxima": ip_max_severity.get(ip, "MEDIA"),
            "tecnicas_mitre": sorted(set(ip_techniques.get(ip, []))),
        }
        for ip, count in sorted(suspicious_by_ip.items(), key=lambda x: -x[1])
    ]

    report: dict[str, Any] = {
        "metadata": {
            "archivo_analizado": str(log_path),
            "fecha_analisis_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "host_monitoreado": events[0]["host"] if events else "desconocido",
            "total_eventos_validos": len(events),
            "lineas_descartadas": invalid_lines,
            "total_alertas": len(alerts),
            "conteo_severidad": severity_counts,
            "ips_atacantes_unicas": len(top_ips),
            "rango_inicio": events[0]["timestamp_iso"] if events else None,
            "rango_fin": events[-1]["timestamp_iso"] if events else None,
        },
        "alertas": alerts,
        "top_ips_sospechosas": top_ips,
        "timeline_sospechoso_por_hora": {f"{h:02d}": suspicious_by_hour[h] for h in range(24)},
    }

    out_report = Path(report_path)
    out_report.parent.mkdir(parents=True, exist_ok=True)
    with out_report.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)

    return report
