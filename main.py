"""Punto de entrada CLI para el Simulador SOAR de Banco Andino Digital."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from src.charts import generate_all_charts
from src.data_generator import generate_synthetic_alerts
from src.html_report import render_html_report
from src.soar_engine import SoarEngine, load_playbooks

ROOT_DIR = Path(__file__).resolve().parent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Simulador de respuestas automatizadas a incidentes (SOAR)."
    )
    parser.add_argument(
        "--mode",
        choices=("enforce", "dry_run"),
        default="enforce",
        help="Modo de ejecución del motor SOAR (por defecto: enforce).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT_DIR / "reports",
        help="Directorio de salida para JSON y reporte HTML.",
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=ROOT_DIR / "docs" / "img",
        help="Directorio de salida para los gráficos PNG.",
    )
    parser.add_argument(
        "--alerts",
        type=int,
        default=120,
        help="Cantidad de alertas sintéticas a simular (por defecto: 120).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Semilla aleatoria determinista (por defecto: 42).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    playbooks = load_playbooks(ROOT_DIR / "playbooks")
    alerts = generate_synthetic_alerts(count=args.alerts, seed=args.seed)

    engine = SoarEngine(playbooks=playbooks, mode=args.mode)
    results, summary = engine.run_batch(alerts)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = args.output_dir / "resumen_soar.json"
    html_path = args.output_dir / "reporte_soar.html"

    summary_payload = dict(summary)
    summary_payload["sample_audit_log"] = [
        entry.to_dict() for entry in engine.audit_log[:12]
    ]
    summary_path.write_text(
        json.dumps(summary_payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    render_html_report(summary=summary, results=results, output_path=html_path)
    chart_paths = generate_all_charts(summary=summary, charts_dir=args.charts_dir)

    print("=== Simulador SOAR — Banco Andino Digital ===")
    print(f"Modo: {summary['mode']} | Alertas procesadas: {summary['total_alerts']}")
    print(f"Disposiciones: {summary['dispositions']}")
    print(
        f"MTTD promedio: {summary['avg_mttd_minutes']:.2f} min | "
        f"MTTR Manual: {summary['avg_manual_mttr_minutes']:.2f} min → "
        f"SOAR: {summary['avg_soar_mttr_minutes']:.2f} min "
        f"(−{summary['mttr_reduction_pct']:.2f}%)"
    )
    print(
        f"SLA Manual: {summary['manual_sla_compliance_pct']:.2f}% → "
        f"SLA SOAR: {summary['soar_sla_compliance_pct']:.2f}% | "
        f"CRITICAL (<5m): {summary['critical_soar_sla_pct']:.2f}%"
    )
    print(f"Contenciones accidentales: {summary['false_containment_count']}")
    print(f"Acciones reversibles con rollback ID: {summary['rollback_actions_count']}")
    print(f"Resumen JSON: {summary_path}")
    print(f"Reporte HTML: {html_path}")
    print(f"Gráficos generados: {len(chart_paths)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
