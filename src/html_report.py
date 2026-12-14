"""Generador de reporte HTML autocontenido en modo oscuro para analistas SOC."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

SEVERITY_BADGE_CLASS = {
    "CRÍTICA": "badge-critica",
    "ALTA": "badge-alta",
    "MEDIA": "badge-media",
}


def generate_html_report(
    report: dict[str, Any],
    output_path: Path | str = Path("output/reporte_soc_incidentes.html"),
) -> Path:
    """Genera el reporte ejecutivo y técnico de incidentes SOC en HTML."""
    meta = report.get("metadata", {})
    alerts = report.get("alertas", [])
    top_ips = report.get("top_ips_sospechosas", [])
    sev_counts = meta.get("conteo_severidad", {})

    total_events = meta.get("total_eventos_validos", 0)
    total_alerts = meta.get("total_alertas", 0)
    criticas = sev_counts.get("CRÍTICA", 0)
    altas = sev_counts.get("ALTA", 0)
    medias = sev_counts.get("MEDIA", 0)
    unique_ips = meta.get("ips_atacantes_unicas", 0)

    alert_rows = []
    for a in alerts:
        sev = a["severidad"]
        badge_cls = SEVERITY_BADGE_CLASS.get(sev, "badge-media")
        alert_rows.append(
            f"""
            <tr>
              <td><code>{html.escape(a['id_alerta'])}</code></td>
              <td><span class="badge {badge_cls}">{html.escape(sev)}</span></td>
              <td><strong>{html.escape(a['mitre_tecnica'])}</strong><br><span class="muted">{html.escape(a['mitre_tactica'])}</span></td>
              <td><strong>{html.escape(a['regla'])}</strong><br><span class="muted">{html.escape(a['descripcion'])}</span></td>
              <td><code>{html.escape(a['ip_origen'])}</code><br><span class="muted">{a['eventos_relacionados']} eventos</span></td>
              <td><code>{html.escape(a['evidencia'])}</code></td>
              <td>{html.escape(a['remediacion'])}</td>
            </tr>
            """
        )

    ip_rows = []
    for item in top_ips:
        sev = item["severidad_maxima"]
        badge_cls = SEVERITY_BADGE_CLASS.get(sev, "badge-media")
        techs = ", ".join(item["tecnicas_mitre"])
        ip_rows.append(
            f"""
            <tr>
              <td><code>{html.escape(item['ip'])}</code></td>
              <td><span class="badge {badge_cls}">{html.escape(sev)}</span></td>
              <td>{item['eventos_sospechosos']}</td>
              <td><code>{html.escape(techs)}</code></td>
            </tr>
            """
        )

    pct_crit = round((criticas / total_alerts) * 100, 1) if total_alerts else 0
    pct_alta = round((altas / total_alerts) * 100, 1) if total_alerts else 0
    pct_media = round((medias / total_alerts) * 100, 1) if total_alerts else 0

    document = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Reporte SOC de Incidentes — {html.escape(str(meta.get('host_monitoreado', 'API Gateway')))}</title>
  <style>
    :root {{
      --bg: #0b1120;
      --surface: #111827;
      --surface-alt: #1e293b;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --critica: #ef4444;
      --alta: #f59e0b;
      --media: #38bdf8;
      --ok: #10b981;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 28px;
    }}
    .container {{ max-width: 1280px; margin: 0 auto; }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 16px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 18px;
      margin-bottom: 24px;
    }}
    h1 {{ margin: 0 0 6px 0; font-size: 1.7rem; }}
    h2 {{ margin: 28px 0 12px 0; font-size: 1.2rem; color: #f8fafc; }}
    .subtitle {{ color: var(--muted); font-size: 0.92rem; }}
    .pill {{
      background: rgba(56, 189, 248, 0.14);
      color: var(--media);
      border: 1px solid rgba(56, 189, 248, 0.35);
      border-radius: 999px;
      padding: 6px 14px;
      font-size: 0.82rem;
      font-weight: 600;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-value {{ font-size: 1.8rem; font-weight: 700; margin-top: 6px; }}
    .critica-txt {{ color: var(--critica); }}
    .alta-txt {{ color: var(--alta); }}
    .media-txt {{ color: var(--media); }}
    .sev-bar {{
      display: flex;
      height: 14px;
      border-radius: 8px;
      overflow: hidden;
      background: var(--surface-alt);
      margin-top: 10px;
    }}
    .sev-crit {{ background: var(--critica); width: {pct_crit}%; }}
    .sev-alta {{ background: var(--alta); width: {pct_alta}%; }}
    .sev-media {{ background: var(--media); width: {pct_media}%; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
      font-size: 0.88rem;
    }}
    th, td {{
      padding: 12px 14px;
      text-align: left;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{
      background: var(--surface-alt);
      color: #f8fafc;
      font-weight: 600;
      font-size: 0.8rem;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }}
    tr:last-child td {{ border-bottom: none; }}
    code {{
      background: rgba(148, 163, 184, 0.14);
      padding: 2px 6px;
      border-radius: 4px;
      font-family: Consolas, Monaco, monospace;
      font-size: 0.82rem;
      word-break: break-word;
    }}
    .muted {{ color: var(--muted); font-size: 0.82rem; }}
    .badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }}
    .badge-critica {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.45); }}
    .badge-alta {{ background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.45); }}
    .badge-media {{ background: rgba(56, 189, 248, 0.18); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.45); }}
    footer {{
      margin-top: 32px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-size: 0.82rem;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Reporte SOC de Incidentes de Seguridad</h1>
        <div class="subtitle">
          Host monitoreado: <strong>{html.escape(str(meta.get('host_monitoreado', 'N/A')))}</strong> ·
          Análisis ejecutado: {html.escape(str(meta.get('fecha_analisis_utc', 'N/A')))}
        </div>
      </div>
      <div class="pill">Entorno Blue Team · Datos 100% sintéticos (RFC 5737)</div>
    </header>

    <section class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Eventos Analizados</div>
        <div class="kpi-value">{total_events:,}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Alertas Detectadas</div>
        <div class="kpi-value">{total_alerts}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Severidad Crítica</div>
        <div class="kpi-value critica-txt">{criticas}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Severidad Alta</div>
        <div class="kpi-value alta-txt">{altas}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Severidad Media</div>
        <div class="kpi-value media-txt">{medias}</div>
      </div>
      <div class="card">
        <div class="kpi-label">IPs Atacantes Únicas</div>
        <div class="kpi-value">{unique_ips}</div>
      </div>
    </section>

    <section class="card">
      <div class="kpi-label">Distribución de Severidad ({criticas} Críticas · {altas} Altas · {medias} Medias)</div>
      <div class="sev-bar">
        <div class="sev-crit" title="Crítica: {pct_crit}%"></div>
        <div class="sev-alta" title="Alta: {pct_alta}%"></div>
        <div class="sev-media" title="Media: {pct_media}%"></div>
      </div>
    </section>

    <h2>Alertas Mapeadas a MITRE ATT&amp;CK</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Severidad</th>
          <th>MITRE ATT&amp;CK</th>
          <th>Regla y Descripción</th>
          <th>IP Origen</th>
          <th>Evidencia</th>
          <th>Remediación SOC Recomendada</th>
        </tr>
      </thead>
      <tbody>
        {''.join(alert_rows) if alert_rows else '<tr><td colspan="7">No se detectaron incidentes.</td></tr>'}
      </tbody>
    </table>

    <h2>Top IPs Sospechosas</h2>
    <table>
      <thead>
        <tr>
          <th>Dirección IP (RFC 5737)</th>
          <th>Severidad Máxima</th>
          <th>Eventos Sospechosos</th>
          <th>Técnicas MITRE Asociadas</th>
        </tr>
      </thead>
      <tbody>
        {''.join(ip_rows) if ip_rows else '<tr><td colspan="4">Sin IPs sospechosas registradas.</td></tr>'}
      </tbody>
    </table>

    <footer>
      <span>Analizador de Logs de Seguridad · Proyecto Portafolio SOC / Blue Team</span>
      <span>Archivo fuente: {html.escape(str(meta.get('archivo_analizado', 'N/A')))}</span>
    </footer>
  </div>
</body>
</html>
"""

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(document, encoding="utf-8")
    return out
