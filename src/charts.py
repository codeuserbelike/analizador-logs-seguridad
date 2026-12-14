"""Generación de visualizaciones SOC (PNG) para documentación y reportes."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Paleta de colores estilo consola SOC (modo oscuro)
BG_COLOR = "#0F172A"
PANEL_COLOR = "#1E293B"
TEXT_COLOR = "#E2E8F0"
MUTED_TEXT = "#94A3B8"
GRID_COLOR = "#334155"

SEVERITY_COLORS = {
    "CRÍTICA": "#EF4444",
    "ALTA": "#F59E0B",
    "MEDIA": "#38BDF8",
}

MITRE_LABELS = {
    "T1110": "T1110\nBrute Force\n(Credential Access)",
    "T1190": "T1190\nExploit Public App\n(Initial Access)",
    "T1595": "T1595\nActive Scanning\n(Reconnaissance)",
    "T1530": "T1530\nData Exfiltration\n(Collection)",
}


def _style_axes(ax: plt.Axes) -> None:
    """Aplica estilo consistente de tablero SOC al eje."""
    ax.set_facecolor(PANEL_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=9.5)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color(GRID_COLOR)
    ax.grid(axis="x", color=GRID_COLOR, linestyle="--", alpha=0.5, zorder=0)


def generate_charts(
    report: dict[str, Any],
    output_dir: Path | str = Path("docs/img"),
) -> list[Path]:
    """Genera los 3 gráficos PNG del análisis SOC."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    generated_files: list[Path] = []

    alerts = report.get("alertas", [])
    top_ips = report.get("top_ips_sospechosas", [])
    timeline = report.get("timeline_sospechoso_por_hora", {})

    # ------------------------------------------------------------------
    # 1. Alertas y eventos sospechosos agrupados por técnica MITRE ATT&CK
    # ------------------------------------------------------------------
    mitre_events: dict[str, int] = defaultdict(int)
    mitre_alerts: dict[str, int] = defaultdict(int)
    mitre_max_sev: dict[str, str] = {}
    sev_rank = {"CRÍTICA": 0, "ALTA": 1, "MEDIA": 2}

    for alert in alerts:
        tech = alert["mitre_tecnica"]
        mitre_events[tech] += alert["eventos_relacionados"]
        mitre_alerts[tech] += 1
        sev = alert["severidad"]
        if tech not in mitre_max_sev or sev_rank[sev] < sev_rank[mitre_max_sev[tech]]:
            mitre_max_sev[tech] = sev

    techs_sorted = sorted(mitre_events.keys(), key=lambda t: mitre_events[t])
    labels = [MITRE_LABELS.get(t, t) for t in techs_sorted]
    values = [mitre_events[t] for t in techs_sorted]
    colors = [SEVERITY_COLORS.get(mitre_max_sev[t], "#38BDF8") for t in techs_sorted]

    fig, ax = plt.subplots(figsize=(9.5, 4.8), facecolor=BG_COLOR)
    _style_axes(ax)
    bars = ax.barh(labels, values, color=colors, height=0.55, zorder=3)
    max_val = max(values) if values else 10
    ax.set_xlim(0, max_val * 1.50)
    ax.set_xlabel("Eventos sospechosos correlacionados", color=TEXT_COLOR, fontsize=10, labelpad=8)
    ax.set_title(
        "Incidentes Detectados por Técnica MITRE ATT&CK",
        color=TEXT_COLOR,
        fontsize=13,
        fontweight="bold",
        pad=14,
    )

    for bar, tech in zip(bars, techs_sorted):
        w = bar.get_width()
        n_alerts = mitre_alerts[tech]
        sev = mitre_max_sev[tech]
        lbl = f" {int(w)} eventos ({n_alerts} {'alerta' if n_alerts == 1 else 'alertas'} · {sev})"
        ax.text(
            w + max_val * 0.015,
            bar.get_y() + bar.get_height() / 2,
            lbl,
            va="center",
            ha="left",
            color=TEXT_COLOR,
            fontsize=9,
            fontweight="bold",
        )

    fig.tight_layout()
    chart1 = out_dir / "01_alertas_por_mitre.png"
    fig.savefig(chart1, dpi=150, facecolor=BG_COLOR)
    plt.close(fig)
    generated_files.append(chart1)

    # ------------------------------------------------------------------
    # 2. Timeline 24h de eventos sospechosos
    # ------------------------------------------------------------------
    hours = [f"{h:02d}h" for h in range(24)]
    counts = [timeline.get(f"{h:02d}", 0) for h in range(24)]

    fig, ax = plt.subplots(figsize=(10.5, 4.6), facecolor=BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=8.8)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color(GRID_COLOR)
    ax.grid(axis="y", color=GRID_COLOR, linestyle="--", alpha=0.5, zorder=0)

    bar_colors = ["#EF4444" if c >= 40 else ("#F59E0B" if c >= 10 else "#38BDF8") for c in counts]
    bars = ax.bar(hours, counts, color=bar_colors, width=0.68, zorder=3)
    max_c = max(counts) if counts else 10
    ax.set_ylim(0, max_c * 1.22)
    ax.set_xlabel("Hora del día (UTC)", color=TEXT_COLOR, fontsize=10, labelpad=8)
    ax.set_ylabel("Eventos sospechosos", color=TEXT_COLOR, fontsize=10)
    ax.set_title(
        "Línea de Tiempo (24h) de Eventos Sospechosos — api.caribedigital.local",
        color=TEXT_COLOR,
        fontsize=12.5,
        fontweight="bold",
        pad=14,
    )

    for bar, c in zip(bars, counts):
        if c > 0:
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                c + max_c * 0.025,
                str(c),
                ha="center",
                va="bottom",
                color=TEXT_COLOR,
                fontsize=8.5,
                fontweight="bold",
            )

    fig.tight_layout()
    chart2 = out_dir / "02_timeline_eventos_sospechosos.png"
    fig.savefig(chart2, dpi=150, facecolor=BG_COLOR)
    plt.close(fig)
    generated_files.append(chart2)

    # ------------------------------------------------------------------
    # 3. Top IPs atacantes (RFC 5737)
    # ------------------------------------------------------------------
    ips_sorted = sorted(top_ips[:10], key=lambda item: item["eventos_sospechosos"])
    ip_labels = [
        f"{item['ip']}\n({', '.join(item['tecnicas_mitre'])})" for item in ips_sorted
    ]
    ip_counts = [item["eventos_sospechosos"] for item in ips_sorted]
    ip_colors = [
        SEVERITY_COLORS.get(item["severidad_maxima"], "#38BDF8") for item in ips_sorted
    ]

    fig, ax = plt.subplots(figsize=(9.5, 4.8), facecolor=BG_COLOR)
    _style_axes(ax)
    bars = ax.barh(ip_labels, ip_counts, color=ip_colors, height=0.58, zorder=3)
    max_ip = max(ip_counts) if ip_counts else 10
    ax.set_xlim(0, max_ip * 1.25)
    ax.set_xlabel("Cantidad de eventos sospechosos", color=TEXT_COLOR, fontsize=10, labelpad=8)
    ax.set_title(
        "Top IPs Atacantes Detectadas (Rangos Sintéticos RFC 5737)",
        color=TEXT_COLOR,
        fontsize=12.5,
        fontweight="bold",
        pad=14,
    )

    for bar, item in zip(bars, ips_sorted):
        w = bar.get_width()
        sev = item["severidad_maxima"]
        ax.text(
            w + max_ip * 0.015,
            bar.get_y() + bar.get_height() / 2,
            f" {int(w)} eventos ({sev})",
            va="center",
            ha="left",
            color=TEXT_COLOR,
            fontsize=9,
            fontweight="bold",
        )

    fig.tight_layout()
    chart3 = out_dir / "03_top_ips_atacantes.png"
    fig.savefig(chart3, dpi=150, facecolor=BG_COLOR)
    plt.close(fig)
    generated_files.append(chart3)

    return generated_files
