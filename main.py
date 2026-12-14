"""Punto de entrada único del Analizador de Logs de Seguridad (SOC / Blue Team).

Pipeline:
  1. Genera logs sintéticos (o lee un archivo personalizado mediante --log-file).
  2. Parsea eventos con regex y los carga en SQLite (`output/soc_logs.db`).
  3. Ejecuta reglas de detección mapeadas a MITRE ATT&CK y guarda JSON.
  4. Genera 3 gráficos PNG en `docs/img/`.
  5. Genera el reporte ejecutivo HTML en modo oscuro (`output/reporte_soc_incidentes.html`).
"""

from __future__ import annotations

import argparse
from pathlib import Path

from src.charts import generate_charts
from src.detector import analyze_logs
from src.generate_logs import generate_logs
from src.html_report import generate_html_report

DEFAULT_LOG_PATH = Path("data/raw/api_caribedigital_access.log")
DEFAULT_DB_PATH = Path("output/soc_logs.db")
DEFAULT_JSON_PATH = Path("reports/resumen_incidentes.json")
DEFAULT_CHARTS_DIR = Path("docs/img")
DEFAULT_HTML_PATH = Path("output/reporte_soc_incidentes.html")


def parse_args() -> argparse.Namespace:
    """Procesa argumentos de línea de comandos."""
    parser = argparse.ArgumentParser(
        description="Analizador de logs HTTP/Auth con detección SOC mapeada a MITRE ATT&CK."
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help="Ruta a un archivo de logs Apache/Nginx personalizado. Si se omite, genera logs sintéticos.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if args.log_file is not None:
        log_path = args.log_file
        if not log_path.exists():
            raise FileNotFoundError(f"No se encontró el archivo de logs: {log_path}")
        print(f"[1/5] Usando archivo de logs proporcionado: {log_path}")
    else:
        log_path = generate_logs(DEFAULT_LOG_PATH)
        print(f"[1/5] Logs sintéticos generados en: {log_path}")

    print("[2/5] Parseando eventos, cargando SQLite y ejecutando reglas SOC...")
    report = analyze_logs(
        log_path=log_path,
        db_path=DEFAULT_DB_PATH,
        report_path=DEFAULT_JSON_PATH,
    )
    print(f"[3/5] Base SQLite creada en: {DEFAULT_DB_PATH} | JSON en: {DEFAULT_JSON_PATH}")

    charts = generate_charts(report, output_dir=DEFAULT_CHARTS_DIR)
    print(f"[4/5] {len(charts)} gráficos generados en: {DEFAULT_CHARTS_DIR}")

    html_path = generate_html_report(report, output_path=DEFAULT_HTML_PATH)
    print(f"[5/5] Reporte SOC HTML generado en: {html_path}")

    meta = report["metadata"]
    sev = meta["conteo_severidad"]
    print("\n" + "=" * 72)
    print("RESUMEN EJECUTIVO SOC")
    print("=" * 72)
    print(f"Eventos válidos analizados : {meta['total_eventos_validos']:,}")
    print(f"Alertas detectadas         : {meta['total_alertas']} (CRÍTICA: {sev['CRÍTICA']}, ALTA: {sev['ALTA']}, MEDIA: {sev['MEDIA']})")
    print(f"IPs atacantes únicas       : {meta['ips_atacantes_unicas']}")
    print("-" * 72)
    for alert in report["alertas"]:
        print(
            f"[{alert['id_alerta']}] {alert['severidad']:<7} | {alert['mitre_tecnica']} | "
            f"{alert['ip_origen']:<15} | {alert['regla']} ({alert['eventos_relacionados']} eventos)"
        )
    print("=" * 72)


if __name__ == "__main__":
    main()
