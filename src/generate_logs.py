"""Generador reproducible de logs HTTP y de autenticación 100% sintéticos.

Simula 24 horas de tráfico del API Gateway bancario ficticio
`api.caribedigital.local` utilizando exclusivamente rangos IP de documentación
RFC 5737 (192.0.2.0/24, 198.51.100.0/24 y 203.0.113.0/24).
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 42
HOST = "api.caribedigital.local"
BASE_DATE = datetime(2026, 3, 15, 0, 0, 0, tzinfo=timezone.utc)

# Rutas legítimas de tráfico bancario normal
NORMAL_ENDPOINTS = [
    ("GET", "/api/cuentas/saldo", 200, (420, 1850)),
    ("GET", "/api/cuentas/movimientos?limit=20", 200, (1200, 8400)),
    ("POST", "/api/transferencias/internas", 201, (510, 1300)),
    ("GET", "/api/tarjetas/estado", 200, (380, 1100)),
    ("POST", "/api/auth/login", 200, (640, 980)),
    ("POST", "/api/auth/refresh", 200, (450, 720)),
    ("GET", "/api/perfil/resumen", 200, (800, 2100)),
    ("GET", "/api/salud", 200, (120, 210)),
    ("GET", "/api/notificaciones", 200, (300, 1600)),
    ("POST", "/api/pagos/servicios", 200, (540, 1450)),
]

NORMAL_USER_AGENTS = [
    "CaribeDigitalApp/3.2 (Android 14)",
    "CaribeDigitalApp/3.2 (iOS 18.1)",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/125.0",
]


def _format_log_line(
    ip: str,
    user: str,
    ts: datetime,
    method: str,
    path: str,
    status: int,
    size_bytes: int,
    user_agent: str,
) -> tuple[datetime, str]:
    """Formatea un evento en estilo Nginx/Apache Combined con campo host."""
    ts_str = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    line = (
        f'{ip} - {user} [{ts_str}] "{method} {path} HTTP/1.1" '
        f'{status} {size_bytes} "{user_agent}" host={HOST}'
    )
    return ts, line


def _build_normal_traffic(rng: random.Random, total_events: int) -> list[tuple[datetime, str]]:
    """Genera tráfico legítimo realista con mayor actividad en horario laboral."""
    # Pools de IPs RFC 5737 reservadas para documentación
    normal_ips = [f"192.0.2.{i}" for i in range(10, 180)] + [
        f"198.51.100.{i}" for i in range(10, 120)
    ]
    users = [f"usr_{i}" for i in range(1001, 1350)]

    # Pesos horarios (menor actividad en madrugada, picos entre 09:00 y 18:00)
    hour_weights = [
        1, 1, 1, 1, 1, 2, 4, 7, 11, 14, 15, 16,
        14, 13, 15, 16, 15, 13, 10, 8, 6, 4, 3, 2,
    ]
    hours = list(range(24))

    events: list[tuple[datetime, str]] = []
    for _ in range(total_events):
        hour = rng.choices(hours, weights=hour_weights, k=1)[0]
        minute = rng.randint(0, 59)
        second = rng.randint(0, 59)
        ts = BASE_DATE + timedelta(hours=hour, minutes=minute, seconds=second)

        ip = rng.choice(normal_ips)
        user = rng.choice(users)
        method, path, status, (min_b, max_b) = rng.choice(NORMAL_ENDPOINTS)

        # Pequeña tasa normal de errores benignos (ej. sesión expirada o ruta mal escrita)
        roll = rng.random()
        if roll < 0.012:
            status = 401
            path = "/api/auth/login"
            method = "POST"
            size_bytes = rng.randint(240, 390)
        elif roll < 0.020:
            status = 404
            path = "/api/v1/recurso-no-encontrado"
            method = "GET"
            size_bytes = rng.randint(180, 320)
        elif roll < 0.024:
            status = 500
            size_bytes = rng.randint(280, 510)
        else:
            size_bytes = rng.randint(min_b, max_b)

        ua = rng.choice(NORMAL_USER_AGENTS)
        events.append(_format_log_line(ip, user, ts, method, path, status, size_bytes, ua))

    return events


def _inject_attack_scenarios(rng: random.Random) -> list[tuple[datetime, str]]:
    """Inyecta 5 escenarios sintéticos de ataque para pruebas de detección SOC."""
    events: list[tuple[datetime, str]] = []

    # 1. Fuerza Bruta / Credential Stuffing (T1110) con posible compromiso (401 -> 200)
    bf_ip_compromise = "203.0.113.45"
    bf_start = BASE_DATE + timedelta(hours=3, minutes=12, seconds=0)
    for i in range(65):
        ts = bf_start + timedelta(seconds=i * 3 + rng.randint(0, 1))
        events.append(
            _format_log_line(
                bf_ip_compromise,
                "-",
                ts,
                "POST",
                "/api/auth/login",
                401,
                rng.randint(260, 340),
                "python-requests/2.31.0",
            )
        )
    # Inicio de sesión exitoso sospechoso tras la ráfaga de 401
    compromise_ts = bf_start + timedelta(seconds=65 * 3 + 8)
    events.append(
        _format_log_line(
            bf_ip_compromise,
            "usr_admin_ops",
            compromise_ts,
            "POST",
            "/api/auth/login",
            200,
            912,
            "python-requests/2.31.0",
        )
    )

    # Segundo intento de fuerza bruta (T1110) sin éxito (solo 401)
    bf_ip_blocked = "203.0.113.78"
    bf2_start = BASE_DATE + timedelta(hours=14, minutes=20, seconds=0)
    for i in range(36):
        ts = bf2_start + timedelta(seconds=i * 5 + rng.randint(0, 2))
        events.append(
            _format_log_line(
                bf_ip_blocked,
                "-",
                ts,
                "POST",
                "/api/auth/login",
                401,
                rng.randint(255, 330),
                "curl/8.6.0",
            )
        )

    # 2. Intentos de SQL Injection (T1190)
    sqli_ip = "198.51.100.214"
    sqli_start = BASE_DATE + timedelta(hours=11, minutes=5, seconds=0)
    sqli_paths = [
        "/api/clientes/buscar?q=admin'%20OR%201=1--",
        "/api/cuentas/detalle?id=105%20UNION%20SELECT%20usuario,hash%20FROM%20usuarios--",
        "/api/clientes/buscar?q=test';%20DROP%20TABLE%20sesiones;--",
        "/api/transacciones?ref=1'%20OR%20'1'='1",
        "/api/cuentas/detalle?id=1%20UNION%20SELECT%20NULL,version()--",
        "/api/clientes/buscar?q=x'%20OR%201=1%20--",
    ]
    for i in range(18):
        ts = sqli_start + timedelta(seconds=i * 18 + rng.randint(1, 5))
        path = sqli_paths[i % len(sqli_paths)]
        events.append(
            _format_log_line(
                sqli_ip,
                "-",
                ts,
                "GET",
                path,
                rng.choice([400, 403, 500]),
                rng.randint(310, 620),
                "Mozilla/5.0 (compatible; SecAuditProbe/1.0)",
            )
        )

    # 3. Sondas de XSS y Path Traversal (T1190)
    xss_pt_ip = "198.51.100.229"
    xss_pt_start = BASE_DATE + timedelta(hours=16, minutes=40, seconds=0)
    xss_pt_paths = [
        "/api/soporte/ticket?asunto=<script>alert(1)</script>",
        "/api/documentos?archivo=../../../../etc/passwd",
        "/api/documentos?archivo=%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "/api/soporte/buscar?q=%3Cscript%3Edocument.cookie%3C/script%3E",
        "/api/plantillas?ruta=../../../etc/shadow",
    ]
    for i in range(15):
        ts = xss_pt_start + timedelta(seconds=i * 22 + rng.randint(1, 6))
        path = xss_pt_paths[i % len(xss_pt_paths)]
        events.append(
            _format_log_line(
                xss_pt_ip,
                "-",
                ts,
                "GET",
                path,
                rng.choice([400, 403, 404]),
                rng.randint(280, 540),
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ProbeClient/2.0",
            )
        )

    # 4. Enumeración de directorios / escaneo de endpoints (T1595)
    scan_ip = "203.0.113.91"
    scan_start = BASE_DATE + timedelta(hours=9, minutes=30, seconds=0)
    scan_paths = [
        "/.env",
        "/wp-admin",
        "/wp-login.php",
        "/phpmyadmin",
        "/actuator/env",
        "/actuator/health",
        "/.git/config",
        "/backup.sql",
        "/config.php.bak",
        "/admin/console",
        "/server-status",
        "/api/debug/vars",
    ]
    for i in range(88):
        ts = scan_start + timedelta(seconds=i * 2 + rng.randint(0, 1))
        path = scan_paths[i % len(scan_paths)]
        if i >= len(scan_paths):
            path = f"{path}?probe={i}"
        events.append(
            _format_log_line(
                scan_ip,
                "-",
                ts,
                "GET",
                path,
                404,
                rng.randint(190, 290),
                "Go-http-client/1.1",
            )
        )

    # 5. Exfiltración / Scraping anómalo de alto volumen en horario no laboral (T1530)
    exfil_ip = "203.0.113.112"
    exfil_start = BASE_DATE + timedelta(hours=2, minutes=30, seconds=0)
    exfil_paths = [
        "/api/export/movimientos?mes=2026-02&formato=csv",
        "/api/export/clientes?segmento=preferente&formato=json",
        "/api/export/tarjetas?estado=activas&formato=csv",
    ]
    for i in range(14):
        ts = exfil_start + timedelta(seconds=i * 35 + rng.randint(1, 5))
        path = exfil_paths[i % len(exfil_paths)]
        # ~5.5 MB por respuesta -> ~77 MB totales en < 9 minutos
        size_bytes = rng.randint(5_000_000, 6_400_000)
        events.append(
            _format_log_line(
                exfil_ip,
                "svc_reportes_ext",
                ts,
                "GET",
                path,
                200,
                size_bytes,
                "python-httpx/0.27.0",
            )
        )

    return events


def generate_logs(
    output_path: Path | str = Path("data/raw/api_caribedigital_access.log"),
    normal_events: int = 14_780,
    seed: int = SEED,
) -> Path:
    """Genera el archivo de logs sintéticos ordenado cronológicamente."""
    rng = random.Random(seed)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    all_events = _build_normal_traffic(rng, normal_events) + _inject_attack_scenarios(rng)
    all_events.sort(key=lambda item: item[0])

    with out.open("w", encoding="utf-8", newline="\n") as fh:
        for _, line in all_events:
            fh.write(f"{line}\n")

    return out


if __name__ == "__main__":
    generated = generate_logs()
    print(f"Logs sintéticos generados en: {generated}")
