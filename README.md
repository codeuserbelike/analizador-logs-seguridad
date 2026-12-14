# Analizador de Logs de Seguridad (SOC / Blue Team)

[![CI](https://github.com/codeuserbelike/analizador-logs-seguridad/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/analizador-logs-seguridad/actions/workflows/ci.yml)

Motor ligero de análisis de logs HTTP y de autenticación orientado a operaciones **SOC (Security Operations Center)** y defensa **Blue Team**. Parsea logs estilo Apache/Nginx, los indexa en **SQLite**, aplica reglas de detección basadas en **firmas** y **comportamiento en ventanas de tiempo**, mapea cada incidente a **MITRE ATT&CK** y genera un reporte ejecutivo en HTML y JSON junto con visualizaciones listas para triaje.

---

## Arquitectura del Pipeline SIEM Ligero

```mermaid
flowchart LR
    A["Logs HTTP / Auth\n(Sintéticos o --log-file)"] --> B["Parser Regex\n(src/detector.py)"]
    B --> C[("SQLite SOC DB\noutput/soc_logs.db")]
    C --> D["Consultas Threat Hunting\n(sql/consultas_soc.sql)"]
    B --> E["Motor de Reglas\nFirmas + Ventanas"]
    E --> F["Mapeo MITRE ATT&CK\ny Severidad"]
    F --> G["Reporte JSON\nreports/resumen_incidentes.json"]
    F --> H["Gráficos SOC PNG\ndocs/img/"]
    F --> I["Reporte HTML Oscuro\noutput/reporte_soc_incidentes.html"]
```

---

## Escenarios de Detección Implementados

El proyecto simula 24 horas de tráfico del API Gateway bancario ficticio **`api.caribedigital.local`** (~15,000 líneas de log) e inyecta 5 categorías de actividad maliciosa típicas de un entorno Blue Team:

1. **Fuerza Bruta / Credential Stuffing (`T1110`):** ráfagas de `401 Unauthorized` en `/api/auth/login` en ventanas de 5 minutos, correlacionadas con un `200 OK` posterior para escalar de `ALTA` a `CRÍTICA` por posible compromiso de cuenta.
2. **SQL Injection (`T1190`):** firmas regex sobre rutas y parámetros decodificados (`' OR 1=1`, `UNION SELECT`, `DROP TABLE`, `--`).
3. **XSS y Path Traversal (`T1190`):** detección de etiquetas `<script>`, `javascript:`, `../`, `%2e%2e%2f` y rutas como `/etc/passwd`.
4. **Enumeración de Directorios / Escaneo (`T1595`):** ráfagas de errores `404` sobre rutas sensibles (`.env`, `/wp-admin`, `/phpmyadmin`, `/actuator/env`, `/.git/config`).
5. **Exfiltración / Scraping de Alto Volumen (`T1530`):** descargas superiores a `50 MB` en 10 minutos sobre `/api/export`, destacando actividad en horario no laboral.

---

## Resultados Reales de Detección (Dataset Sintético `SEED=42`)

Tras analizar **15,017 eventos válidos** (0 líneas descartadas), el motor identificó **6 alertas** (`3 CRÍTICAS`, `2 ALTAS`, `1 MEDIA`) provenientes de **6 IPs únicas**:

| ID | Severidad | MITRE ATT&CK | Táctica | IP Origen (RFC 5737) | Regla Detectada | Evidencia |
| :--- | :---: | :---: | :--- | :--- | :--- | :--- |
| `SOC-001` | **CRÍTICA** | `T1110` | Credential Access | `203.0.113.45` | Fuerza Bruta con Posible Compromiso (`401 -> 200`) | 65x HTTP 401 + 1x HTTP 200 (`usr_admin_ops`) |
| `SOC-002` | **CRÍTICA** | `T1190` | Initial Access | `198.51.100.214` | Intentos de SQL Injection en API | 18 peticiones (`' OR 1=1--`, `UNION SELECT`, `DROP TABLE`) |
| `SOC-003` | **CRÍTICA** | `T1530` | Collection | `203.0.113.112` | Exfiltración / Scraping en `/api/export` | 77.83 MB transferidos en 14 peticiones (02:30 UTC) |
| `SOC-004` | **ALTA** | `T1110` | Credential Access | `203.0.113.78` | Ataque de Fuerza Bruta / Credential Stuffing | 36x HTTP 401 en `/api/auth/login` (sin éxito) |
| `SOC-005` | **ALTA** | `T1190` | Initial Access | `198.51.100.229` | Sondas de XSS / Path Traversal | 15 peticiones (`<script>`, `../../etc/passwd`) |
| `SOC-006` | **MEDIA** | `T1595` | Reconnaissance | `203.0.113.91` | Enumeración de Directorios y Endpoints | 88x HTTP 404 (`/.env`, `/.git/config`, `/actuator/env`) |

---

## Visualizaciones SOC

### 1. Incidentes por Técnica MITRE ATT&CK
![Alertas por técnica MITRE ATT&CK](docs/img/01_alertas_por_mitre.png)

### 2. Línea de Tiempo (24h) de Eventos Sospechosos
![Timeline de eventos sospechosos](docs/img/02_timeline_eventos_sospechosos.png)

### 3. Top IPs Atacantes (Rangos RFC 5737)
![Top IPs atacantes](docs/img/03_top_ips_atacantes.png)

---

## Estructura del Proyecto

```text
analizador-logs-seguridad/
├── .github/workflows/ci.yml      # Pipeline de CI con pytest en Python 3.14
├── docs/img/                     # Gráficos PNG generados por el analizador
├── reports/
│   └── resumen_incidentes.json   # Salida estructurada de alertas para SIEM/SOAR
├── sql/
│   └── consultas_soc.sql         # Consultas SQL reutilizables de Threat Hunting
├── src/
│   ├── generate_logs.py          # Generador reproducible de logs sintéticos (SEED=42)
│   ├── detector.py               # Parser regex, carga SQLite y motor de reglas MITRE
│   ├── charts.py                 # Visualizaciones PNG estilo consola SOC
│   └── html_report.py            # Reporte ejecutivo HTML autocontenido (modo oscuro)
├── tests/
│   └── test_detector.py          # 6 pruebas unitarias con pytest
├── main.py                       # Punto de entrada CLI (soporta --log-file)
├── GUIA_APRENDIZAJE.md           # Guía de estudio SOC / Blue Team y Q&A de entrevistas
├── requirements.txt
└── LICENSE
```

---

## Cómo Ejecutarlo

```bash
# 1. Crear y activar entorno virtual
python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

# 2. Instalar dependencias
pip install -r requirements.txt

# 3. Ejecutar el pipeline completo con logs sintéticos
python main.py

# 4. (Opcional) Analizar cualquier archivo de logs Apache/Nginx propio
python main.py --log-file ruta/a/tu_access.log

# 5. Ejecutar pruebas unitarias
python -m pytest -v
```

Al finalizar, abre `output/reporte_soc_incidentes.html` en tu navegador para explorar el tablero ejecutivo de incidentes y consulta `output/soc_logs.db` con las queries de [`sql/consultas_soc.sql`](sql/consultas_soc.sql).

---

## Aviso Ético y de Datos Sintéticos

Este proyecto tiene fines **estrictamente educativos y defensivos (Blue Team / SOC)**. Todos los registros generados son **100% sintéticos**, corresponden a un servicio ficticio (`api.caribedigital.local`) y emplean exclusivamente direcciones IP reservadas para documentación según el estándar **RFC 5737** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). No interactúa con sistemas reales ni contiene herramientas ofensivas.

---

**Autor:** Orlando Mo Chen — Ingeniería de Sistemas, Universidad de Cartagena.  
**Licencia:** [MIT](LICENSE)
