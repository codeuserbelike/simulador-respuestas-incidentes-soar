"""Generación de gráficos ejecutivos en tema oscuro para el simulador SOAR."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

BG_COLOR = "#0B1220"
PANEL_COLOR = "#111A2E"
GRID_COLOR = "#22304D"
TEXT_COLOR = "#E6EDF7"
MUTED_TEXT = "#9FB0C7"
ACCENT_MANUAL = "#F97316"
ACCENT_SOAR = "#22D3EE"
ACCENT_GREEN = "#10B981"
ACCENT_AMBER = "#F59E0B"
ACCENT_PURPLE = "#A78BFA"
ACCENT_SLATE = "#64748B"


def _apply_dark_style(fig: plt.Figure, ax: plt.Axes) -> None:
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=10)
    ax.xaxis.label.set_color(TEXT_COLOR)
    ax.yaxis.label.set_color(TEXT_COLOR)
    ax.title.set_color(TEXT_COLOR)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color(GRID_COLOR)
    ax.grid(axis="y", color=GRID_COLOR, linestyle="--", linewidth=0.8, alpha=0.65)
    ax.set_axisbelow(True)


def generate_mttr_comparison_chart(summary: dict[str, Any], output_path: Path) -> Path:
    """Compara el MTTR manual frente al MTTR automatizado por playbook."""
    by_pb = summary["by_playbook"]
    pb_ids = list(by_pb.keys())
    manual_vals = [by_pb[k]["manual_mttr_minutes"] for k in pb_ids]
    soar_vals = [by_pb[k]["soar_mttr_minutes"] for k in pb_ids]
    reductions = [by_pb[k]["reduction_pct"] for k in pb_ids]
    labels = [f"{k}\n({by_pb[k]['mitre_technique']})" for k in pb_ids]

    x = np.arange(len(pb_ids))
    width = 0.36

    fig, ax = plt.subplots(figsize=(10.5, 6.2))
    _apply_dark_style(fig, ax)

    bars_manual = ax.bar(
        x - width / 2,
        manual_vals,
        width,
        label="MTTR Manual (línea base)",
        color=ACCENT_MANUAL,
        edgecolor="#0B1220",
        linewidth=0.6,
    )
    bars_soar = ax.bar(
        x + width / 2,
        soar_vals,
        width,
        label="MTTR SOAR Automatizado",
        color=ACCENT_SOAR,
        edgecolor="#0B1220",
        linewidth=0.6,
    )

    max_val = max(manual_vals + soar_vals) if (manual_vals + soar_vals) else 10.0
    ax.set_ylim(0, max_val * 1.30)

    for bar in bars_manual:
        h = bar.get_height()
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            h + max_val * 0.02,
            f"{h:.1f}m",
            ha="center",
            va="bottom",
            color=TEXT_COLOR,
            fontsize=9.5,
            fontweight="bold",
        )

    for bar in bars_soar:
        h = bar.get_height()
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            h + max_val * 0.02,
            f"{h:.1f}m",
            ha="center",
            va="bottom",
            color=ACCENT_SOAR,
            fontsize=9.5,
            fontweight="bold",
        )

    for idx, red in enumerate(reductions):
        top_y = max(manual_vals[idx], soar_vals[idx]) + max_val * 0.13
        ax.text(
            x[idx],
            top_y,
            f"−{red:.1f}%",
            ha="center",
            va="center",
            color="#0B1220",
            fontsize=9,
            fontweight="bold",
            bbox=dict(boxstyle="round,pad=0.3", facecolor=ACCENT_GREEN, edgecolor="none"),
        )

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9.8)
    ax.set_ylabel("Tiempo Medio de Respuesta — MTTR (minutos)", fontsize=10.5)
    fig.suptitle(
        "MTTR Manual vs. SOAR Automatizado por Playbook",
        fontsize=14.5,
        fontweight="bold",
        color=TEXT_COLOR,
        y=0.955,
    )
    fig.text(
        0.5,
        0.892,
        f"Banco Andino Digital · {summary['total_alerts']} alertas sintéticas · "
        f"Reducción global: −{summary['mttr_reduction_pct']:.1f}%",
        ha="center",
        va="center",
        color=MUTED_TEXT,
        fontsize=9.8,
    )
    ax.legend(
        loc="upper right",
        frameon=True,
        facecolor=BG_COLOR,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_COLOR,
        fontsize=9.5,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.subplots_adjust(top=0.82, bottom=0.14, left=0.09, right=0.96)
    fig.savefig(output_path, dpi=180, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_dispositions_chart(summary: dict[str, Any], output_path: Path) -> Path:
    """Muestra la distribución de disposiciones finales ejecutadas por los playbooks."""
    dispositions = summary["dispositions"]
    ordered_keys = [
        ("CONTAINED", "CONTAINED\n(Contención automática)", ACCENT_GREEN),
        ("ESCALATED_HITL", "ESCALATED_HITL\n(Revisión DPO / SOC)", ACCENT_AMBER),
        ("SUPPRESSED_ALLOWLIST", "SUPPRESSED_ALLOWLIST\n(Lista permitida / FP)", ACCENT_PURPLE),
        ("DRY_RUN_LOGGED", "DRY_RUN_LOGGED\n(Solo simulación)", ACCENT_SLATE),
    ]

    labels = [item[1] for item in ordered_keys]
    counts = [int(dispositions.get(item[0], 0)) for item in ordered_keys]
    colors = [item[2] for item in ordered_keys]
    total = max(int(summary["total_alerts"]), 1)

    fig, ax = plt.subplots(figsize=(10.5, 6.0))
    _apply_dark_style(fig, ax)
    ax.grid(axis="x", color=GRID_COLOR, linestyle="--", linewidth=0.8, alpha=0.65)
    ax.grid(axis="y", visible=False)

    y = np.arange(len(labels))
    bars = ax.barh(y, counts, height=0.58, color=colors, edgecolor=BG_COLOR, linewidth=0.8)
    ax.invert_yaxis()

    max_count = max(counts) if max(counts) > 0 else 10
    ax.set_xlim(0, max_count * 1.28)

    for bar, count in zip(bars, counts):
        pct = (count / total) * 100.0
        ax.text(
            bar.get_width() + max_count * 0.025,
            bar.get_y() + bar.get_height() / 2,
            f"{count} alertas ({pct:.1f}%)",
            va="center",
            ha="left",
            color=TEXT_COLOR,
            fontsize=10,
            fontweight="bold",
        )

    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=10)
    ax.set_xlabel("Cantidad de Alertas Procesadas", fontsize=10.5)
    fig.suptitle(
        "Resultados de Ejecución de Playbooks SOAR",
        fontsize=14.5,
        fontweight="bold",
        color=TEXT_COLOR,
        y=0.955,
    )
    fig.text(
        0.5,
        0.892,
        f"Modo: {summary['mode']} · Contenciones accidentales en hosts críticos: "
        f"{summary['false_containment_count']} · Acciones reversibles registradas: "
        f"{summary['rollback_actions_count']}",
        ha="center",
        va="center",
        color=MUTED_TEXT,
        fontsize=9.8,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.subplots_adjust(top=0.82, bottom=0.14, left=0.26, right=0.95)
    fig.savefig(output_path, dpi=180, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_sla_compliance_chart(summary: dict[str, Any], output_path: Path) -> Path:
    """Compara el cumplimiento de SLA antes y después de la automatización SOAR."""
    by_sev = summary["by_severity"]
    severities = [s for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if s in by_sev]
    manual_pct = [by_sev[s]["manual_sla_pct"] for s in severities]
    soar_pct = [by_sev[s]["soar_sla_pct"] for s in severities]
    labels = [
        f"{s}\n(SLA ≤ {int(by_sev[s]['sla_target_minutes'])} min)" for s in severities
    ]

    x = np.arange(len(severities))
    width = 0.36

    fig, ax = plt.subplots(figsize=(10.5, 6.0))
    _apply_dark_style(fig, ax)

    bars_manual = ax.bar(
        x - width / 2,
        manual_pct,
        width,
        label="Operación Manual",
        color=ACCENT_MANUAL,
        edgecolor=BG_COLOR,
        linewidth=0.6,
    )
    bars_soar = ax.bar(
        x + width / 2,
        soar_pct,
        width,
        label="SOAR Automatizado",
        color=ACCENT_GREEN,
        edgecolor=BG_COLOR,
        linewidth=0.6,
    )

    ax.set_ylim(0, 128)
    ax.axhline(100, color=MUTED_TEXT, linestyle=":", linewidth=1.0, alpha=0.6)

    for bar in bars_manual:
        h = bar.get_height()
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            h + 2.2,
            f"{h:.1f}%",
            ha="center",
            va="bottom",
            color=TEXT_COLOR,
            fontsize=9.5,
            fontweight="bold",
        )

    for bar in bars_soar:
        h = bar.get_height()
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            h + 2.2,
            f"{h:.1f}%",
            ha="center",
            va="bottom",
            color=ACCENT_GREEN,
            fontsize=9.5,
            fontweight="bold",
        )

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=10)
    ax.set_ylabel("Cumplimiento de SLA (%)", fontsize=10.5)
    fig.suptitle(
        "Cumplimiento de SLA por Nivel de Severidad (Antes vs. Después de SOAR)",
        fontsize=13.8,
        fontweight="bold",
        color=TEXT_COLOR,
        y=0.955,
    )
    fig.text(
        0.5,
        0.892,
        f"Global Manual: {summary['manual_sla_compliance_pct']:.1f}% → "
        f"Global SOAR: {summary['soar_sla_compliance_pct']:.1f}% · "
        f"SLA CRITICAL SOAR (< 5 min): {summary['critical_soar_sla_pct']:.1f}%",
        ha="center",
        va="center",
        color=MUTED_TEXT,
        fontsize=9.8,
    )
    ax.legend(
        loc="upper center",
        ncol=2,
        bbox_to_anchor=(0.5, 0.985),
        frameon=True,
        facecolor=BG_COLOR,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_COLOR,
        fontsize=9.5,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.subplots_adjust(top=0.82, bottom=0.14, left=0.09, right=0.96)
    fig.savefig(output_path, dpi=180, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_all_charts(summary: dict[str, Any], charts_dir: Path) -> list[Path]:
    """Genera los tres gráficos principales en `docs/img/`."""
    return [
        generate_mttr_comparison_chart(
            summary, charts_dir / "01_mttr_manual_vs_soar.png"
        ),
        generate_dispositions_chart(
            summary, charts_dir / "02_resultados_ejecucion_playbooks.png"
        ),
        generate_sla_compliance_chart(
            summary, charts_dir / "03_cumplimiento_sla_incidentes.png"
        ),
    ]
