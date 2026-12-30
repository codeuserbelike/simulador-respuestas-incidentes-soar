"""Generador de reporte ejecutivo HTML autocontenido con escape estricto."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from src.soar_engine import PlaybookExecutionResult


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def render_html_report(
    summary: dict[str, Any],
    results: list[PlaybookExecutionResult],
    output_path: Path,
) -> Path:
    """Genera un reporte HTML estático y seguro con métricas y muestra de alertas."""
    playbook_rows: list[str] = []
    for pb_id, stats in summary["by_playbook"].items():
        playbook_rows.append(
            "<tr>"
            f"<td><strong>{_esc(pb_id)}</strong></td>"
            f"<td>{_esc(stats['mitre_technique'])}</td>"
            f"<td>{_esc(stats['alerts'])}</td>"
            f"<td>{_esc(f'{stats['manual_mttr_minutes']:.2f} min')}</td>"
            f"<td>{_esc(f'{stats['soar_mttr_minutes']:.2f} min')}</td>"
            f"<td><span class='badge ok'>−{_esc(f'{stats['reduction_pct']:.1f}%')}</span></td>"
            "</tr>"
        )

    severity_rows: list[str] = []
    for sev, stats in summary["by_severity"].items():
        severity_rows.append(
            "<tr>"
            f"<td><strong>{_esc(sev)}</strong></td>"
            f"<td>{_esc(stats['alerts'])}</td>"
            f"<td>{_esc(f'≤ {stats['sla_target_minutes']:.0f} min')}</td>"
            f"<td>{_esc(f'{stats['manual_sla_pct']:.1f}%')}</td>"
            f"<td><span class='badge ok'>{_esc(f'{stats['soar_sla_pct']:.1f}%')}</span></td>"
            "</tr>"
        )

    sample_rows: list[str] = []
    for item in results[:25]:
        rb_text = ", ".join(item.rollback_ids) if item.rollback_ids else "—"
        sample_rows.append(
            "<tr>"
            f"<td>{_esc(item.alert_id)}</td>"
            f"<td>{_esc(item.playbook_id)}</td>"
            f"<td>{_esc(item.severity)}</td>"
            f"<td>{_esc(item.host_id)}</td>"
            f"<td>{_esc(item.source_ip)}</td>"
            f"<td>{_esc(item.disposition)}</td>"
            f"<td>{_esc(f'{item.manual_mttr_minutes:.1f} → {item.soar_mttr_minutes:.1f}m')}</td>"
            f"<td>{_esc(rb_text)}</td>"
            "</tr>"
        )

    dispositions = summary["dispositions"]
    html_doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Reporte SOAR — {_esc(summary['organization'])}</title>
  <style>
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b1220;
      color: #e6edf7;
      line-height: 1.5;
    }}
    .container {{
      max-width: 1120px;
      margin: 0 auto;
      padding: 28px 20px 48px;
    }}
    header {{
      border-bottom: 1px solid #22304d;
      padding-bottom: 16px;
      margin-bottom: 24px;
    }}
    h1 {{ margin: 0 0 6px; font-size: 1.85rem; }}
    .subtitle {{ color: #9fb0c7; margin: 0; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px;
      margin-bottom: 26px;
    }}
    .card {{
      background: #111a2e;
      border: 1px solid #22304d;
      border-radius: 10px;
      padding: 16px;
    }}
    .card .label {{ color: #9fb0c7; font-size: 0.85rem; }}
    .card .value {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; color: #22d3ee; }}
    h2 {{ margin: 26px 0 10px; font-size: 1.2rem; color: #f8fafc; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: #111a2e;
      border: 1px solid #22304d;
      border-radius: 8px;
      overflow: hidden;
      font-size: 0.9rem;
    }}
    th, td {{
      padding: 10px 12px;
      border-bottom: 1px solid #1d2942;
      text-align: left;
    }}
    th {{ background: #16223b; color: #cbd5e1; font-weight: 600; }}
    tr:last-child td {{ border-bottom: none; }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-weight: 600;
      font-size: 0.82rem;
    }}
    .badge.ok {{ background: rgba(16, 185, 129, 0.2); color: #34d399; }}
    footer {{
      margin-top: 32px;
      color: #9fb0c7;
      font-size: 0.82rem;
      border-top: 1px solid #22304d;
      padding-top: 14px;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Reporte Ejecutivo SOAR — {_esc(summary['organization'])}</h1>
      <p class="subtitle">
        Marco: {_esc(summary['framework'])} · Modo: {_esc(summary['mode'])} ·
        Alertas sintéticas procesadas: {_esc(summary['total_alerts'])}
      </p>
    </header>

    <section class="grid">
      <div class="card">
        <div class="label">Reducción promedio de MTTR</div>
        <div class="value">−{_esc(f"{summary['mttr_reduction_pct']:.1f}%")}</div>
      </div>
      <div class="card">
        <div class="label">MTTR Manual → SOAR</div>
        <div class="value">{_esc(f"{summary['avg_manual_mttr_minutes']:.1f}m → {summary['avg_soar_mttr_minutes']:.2f}m")}</div>
      </div>
      <div class="card">
        <div class="label">Cumplimiento SLA Global SOAR</div>
        <div class="value">{_esc(f"{summary['soar_sla_compliance_pct']:.1f}%")}</div>
      </div>
      <div class="card">
        <div class="label">Contenciones accidentales</div>
        <div class="value">{_esc(summary['false_containment_count'])}</div>
      </div>
    </section>

    <h2>Disposiciones de Alertas</h2>
    <table>
      <thead>
        <tr>
          <th>CONTAINED</th>
          <th>ESCALATED_HITL</th>
          <th>SUPPRESSED_ALLOWLIST</th>
          <th>DRY_RUN_LOGGED</th>
          <th>Acciones Rollback</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td>{_esc(dispositions.get('CONTAINED', 0))}</td>
          <td>{_esc(dispositions.get('ESCALATED_HITL', 0))}</td>
          <td>{_esc(dispositions.get('SUPPRESSED_ALLOWLIST', 0))}</td>
          <td>{_esc(dispositions.get('DRY_RUN_LOGGED', 0))}</td>
          <td>{_esc(summary['rollback_actions_count'])}</td>
        </tr>
      </tbody>
    </table>

    <h2>Desempeño por Playbook</h2>
    <table>
      <thead>
        <tr>
          <th>Playbook</th>
          <th>MITRE</th>
          <th>Alertas</th>
          <th>MTTR Manual</th>
          <th>MTTR SOAR</th>
          <th>Reducción</th>
        </tr>
      </thead>
      <tbody>
        {"".join(playbook_rows)}
      </tbody>
    </table>

    <h2>Cumplimiento de SLA por Severidad</h2>
    <table>
      <thead>
        <tr>
          <th>Severidad</th>
          <th>Alertas</th>
          <th>Meta SLA</th>
          <th>SLA Manual</th>
          <th>SLA SOAR</th>
        </tr>
      </thead>
      <tbody>
        {"".join(severity_rows)}
      </tbody>
    </table>

    <h2>Muestra de Trazabilidad (primeras 25 alertas)</h2>
    <table>
      <thead>
        <tr>
          <th>Alerta</th>
          <th>Playbook</th>
          <th>Severidad</th>
          <th>Host</th>
          <th>IP Origen</th>
          <th>Disposición</th>
          <th>MTTR</th>
          <th>Rollback IDs</th>
        </tr>
      </thead>
      <tbody>
        {"".join(sample_rows)}
      </tbody>
    </table>

    <footer>
      Datos 100% sintéticos (RFC 5737 y dominios .example) generados para portafolio técnico.
    </footer>
  </div>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_doc, encoding="utf-8")
    return output_path
