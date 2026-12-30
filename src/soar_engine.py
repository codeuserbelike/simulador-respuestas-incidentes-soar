"""Motor declarativo SOAR alineado con NIST SP 800-61 Rev. 2.

Carga playbooks YAML de forma segura (`yaml.safe_load`), aplica reglas de
lista permitida para evitar contenciones accidentales en servidores críticos,
soporta modos `DRY_RUN` y `ENFORCE`, y genera un registro de auditoría
inmutable con identificadores de reversión (rollback).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
from typing import Any

import yaml

from src.data_generator import (
    ALLOWLISTED_DOMAINS,
    ALLOWLISTED_HOSTS,
    ALLOWLISTED_IPS,
    SEVERITY_SLA_MINUTES,
    SocAlert,
)

VALID_MODES: frozenset[str] = frozenset({"dry_run", "enforce"})
REQUIRED_PLAYBOOK_KEYS: frozenset[str] = frozenset(
    {
        "playbook_id",
        "name",
        "incident_type",
        "mitre_technique",
        "nist_phases",
        "steps",
    }
)


@dataclass(frozen=True)
class AuditActionRecord:
    """Registro inmutable de una acción ejecutada o simulada por el motor SOAR."""

    audit_id: str
    alert_id: str
    playbook_id: str
    step_id: str
    action: str
    target: str
    mode: str
    status: str
    rollback_id: str | None
    timestamp_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa el registro de auditoría a diccionario."""
        return asdict(self)


@dataclass(frozen=True)
class PlaybookExecutionResult:
    """Resultado consolidado de procesar una alerta con un playbook."""

    alert_id: str
    incident_type: str
    playbook_id: str
    mitre_technique: str
    severity: str
    host_id: str
    source_ip: str
    indicator_domain: str
    mode: str
    disposition: str
    allowlist_triggered: bool
    manual_mttr_minutes: float
    soar_mttr_minutes: float
    mttd_minutes: float
    sla_target_minutes: float
    manual_sla_met: bool
    soar_sla_met: bool
    executed_steps: tuple[str, ...]
    containment_actions: tuple[str, ...]
    rollback_ids: tuple[str, ...]
    evidence_digest: str
    notes: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa el resultado a un diccionario compatible con JSON."""
        data = asdict(self)
        data["executed_steps"] = list(self.executed_steps)
        data["containment_actions"] = list(self.containment_actions)
        data["rollback_ids"] = list(self.rollback_ids)
        return data


def load_playbooks(playbooks_dir: Path) -> dict[str, dict[str, Any]]:
    """Carga y valida todos los playbooks YAML desde un directorio usando ``safe_load``.

    Args:
        playbooks_dir: Ruta al directorio con archivos ``*.yml`` o ``*.yaml``.

    Returns:
        Diccionario indexado por ``incident_type``.
    """
    if not playbooks_dir.exists() or not playbooks_dir.is_dir():
        raise FileNotFoundError(f"No existe el directorio de playbooks: {playbooks_dir}")

    yaml_files = sorted(
        list(playbooks_dir.glob("*.yml")) + list(playbooks_dir.glob("*.yaml"))
    )
    if not yaml_files:
        raise ValueError(f"No se encontraron archivos YAML en {playbooks_dir}")

    playbooks: dict[str, dict[str, Any]] = {}
    for file_path in yaml_files:
        raw_text = file_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
        if not isinstance(data, dict):
            raise ValueError(f"El playbook {file_path.name} no contiene un mapeo YAML válido.")

        missing = REQUIRED_PLAYBOOK_KEYS - set(data.keys())
        if missing:
            raise ValueError(
                f"El playbook {file_path.name} no incluye claves obligatorias: {sorted(missing)}"
            )

        steps = data.get("steps")
        if not isinstance(steps, list) or not steps:
            raise ValueError(f"El playbook {file_path.name} debe definir al menos un paso.")

        for step in steps:
            if not isinstance(step, dict) or "step_id" not in step or "action" not in step:
                raise ValueError(f"Paso inválido en el playbook {file_path.name}.")

        incident_type = str(data["incident_type"])
        if incident_type in playbooks:
            raise ValueError(f"Playbook duplicado para incident_type={incident_type}")

        playbooks[incident_type] = data

    return playbooks


def _is_allowlisted(alert: SocAlert) -> tuple[bool, str]:
    """Evalúa si la alerta afecta activos críticos o indicadores en lista permitida."""
    reasons: list[str] = []
    if alert.host_id in ALLOWLISTED_HOSTS:
        reasons.append(f"host permitido ({alert.host_id})")
    if alert.indicator_domain in ALLOWLISTED_DOMAINS:
        reasons.append(f"dominio permitido ({alert.indicator_domain})")
    if alert.source_ip in ALLOWLISTED_IPS:
        reasons.append(f"IP permitida ({alert.source_ip})")

    if reasons:
        return True, "; ".join(reasons)
    return False, ""


def _compute_evidence_digest(alert: SocAlert, playbook_id: str, disposition: str) -> str:
    payload = (
        f"{alert.alert_id}|{alert.timestamp_utc}|{playbook_id}|"
        f"{alert.host_id}|{alert.source_ip}|{disposition}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


class SoarEngine:
    """Ejecutor de playbooks SOAR con modo simulación (`dry_run`) y ejecución (`enforce`)."""

    def __init__(
        self,
        playbooks: dict[str, dict[str, Any]],
        mode: str = "enforce",
    ) -> None:
        normalized_mode = mode.strip().lower()
        if normalized_mode not in VALID_MODES:
            raise ValueError(
                f"Modo inválido '{mode}'. Valores permitidos: {sorted(VALID_MODES)}"
            )
        if not playbooks:
            raise ValueError("El motor SOAR requiere al menos un playbook cargado.")

        self.playbooks = playbooks
        self.mode = normalized_mode
        self._audit_log: list[AuditActionRecord] = []
        self._audit_seq = 0
        self._rollback_seq = 0
        self.simulated_state: dict[str, set[str]] = {
            "blocked_domains": set(),
            "blocked_ips": set(),
            "isolated_hosts": set(),
            "revoked_sessions": set(),
            "suspended_accounts": set(),
            "quarantined_payloads": set(),
            "step_up_users": set(),
        }

    @property
    def audit_log(self) -> tuple[AuditActionRecord, ...]:
        """Expone el registro de auditoría como tupla inmutable."""
        return tuple(self._audit_log)

    def _record_audit(
        self,
        alert_id: str,
        playbook_id: str,
        step_id: str,
        action: str,
        target: str,
        status: str,
        reversible: bool,
    ) -> str | None:
        self._audit_seq += 1
        rollback_id: str | None = None
        if reversible and self.mode == "enforce" and status == "APPLIED":
            self._rollback_seq += 1
            rollback_id = f"RB-{self._rollback_seq:04d}"

        record = AuditActionRecord(
            audit_id=f"AUD-{self._audit_seq:05d}",
            alert_id=alert_id,
            playbook_id=playbook_id,
            step_id=step_id,
            action=action,
            target=target,
            mode=self.mode.upper(),
            status=status,
            rollback_id=rollback_id,
            timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        self._audit_log.append(record)
        return rollback_id

    def _apply_simulated_state(self, action: str, alert: SocAlert) -> str:
        """Aplica cambios de estado únicamente en memoria en modo `enforce`."""
        if action == "block_domain":
            self.simulated_state["blocked_domains"].add(alert.indicator_domain)
            return alert.indicator_domain
        if action == "block_ip":
            self.simulated_state["blocked_ips"].add(alert.source_ip)
            return alert.source_ip
        if action == "isolate_host":
            self.simulated_state["isolated_hosts"].add(alert.host_id)
            return alert.host_id
        if action == "revoke_session":
            self.simulated_state["revoked_sessions"].add(alert.user_id)
            return alert.user_id
        if action == "suspend_account":
            self.simulated_state["suspended_accounts"].add(alert.user_id)
            return alert.user_id
        if action == "quarantine_payload":
            self.simulated_state["quarantined_payloads"].add(alert.alert_id)
            return alert.alert_id
        if action == "require_step_up":
            self.simulated_state["step_up_users"].add(alert.user_id)
            return alert.user_id
        return alert.alert_id

    def process_alert(self, alert: SocAlert) -> PlaybookExecutionResult:
        """Procesa una alerta individual a través de su playbook correspondiente."""
        playbook = self.playbooks.get(alert.mapped_playbook_type)
        if playbook is None:
            raise ValueError(
                f"No hay playbook registrado para '{alert.mapped_playbook_type}' "
                f"(alerta {alert.alert_id})."
            )

        playbook_id = str(playbook["playbook_id"])
        mitre_technique = str(playbook["mitre_technique"])
        sla_target = float(
            playbook.get("sla_minutes", {}).get(
                alert.severity, SEVERITY_SLA_MINUTES.get(alert.severity, 30.0)
            )
        )

        is_allowed, allow_reason = _is_allowlisted(alert)
        executed_steps: list[str] = []
        containment_actions: list[str] = []
        rollback_ids: list[str] = []
        total_seconds = 0.0
        needs_hitl = False

        if is_allowed:
            executed_steps.extend(["enrich_indicator", "check_allowlist"])
            total_seconds = 28.0
            self._record_audit(
                alert_id=alert.alert_id,
                playbook_id=playbook_id,
                step_id="check_allowlist",
                action="suppress_false_positive",
                target=alert.host_id,
                status="SUPPRESSED",
                reversible=False,
            )
            disposition = "SUPPRESSED_ALLOWLIST"
            notes = f"Suprimida por lista permitida: {allow_reason}."
        else:
            for step in playbook["steps"]:
                step_id = str(step["step_id"])
                action = str(step["action"])
                if (
                    alert.severity == "CRITICAL"
                    and step.get("escalate_action_on_critical")
                ):
                    action = str(step["escalate_action_on_critical"])

                step_seconds = float(step.get("simulated_duration_sec", 15.0))
                reversible = bool(step.get("reversible", False))
                requires_hitl = bool(step.get("requires_hitl", False))
                if requires_hitl:
                    needs_hitl = True

                total_seconds += step_seconds
                executed_steps.append(step_id)

                if self.mode == "enforce":
                    target = self._apply_simulated_state(action, alert)
                    status = "APPLIED" if not requires_hitl else "ESCALATED_HITL"
                    rb_id = self._record_audit(
                        alert_id=alert.alert_id,
                        playbook_id=playbook_id,
                        step_id=step_id,
                        action=action,
                        target=target,
                        status=status,
                        reversible=reversible,
                    )
                    if reversible:
                        containment_actions.append(action)
                    if rb_id is not None:
                        rollback_ids.append(rb_id)
                else:
                    target = alert.host_id if action == "isolate_host" else alert.indicator_domain
                    self._record_audit(
                        alert_id=alert.alert_id,
                        playbook_id=playbook_id,
                        step_id=step_id,
                        action=action,
                        target=target,
                        status="SIMULATED_DRY_RUN",
                        reversible=False,
                    )

            if self.mode == "dry_run":
                disposition = "DRY_RUN_LOGGED"
                notes = "Ejecución simulada en modo DRY_RUN sin cambios de estado."
            elif needs_hitl:
                # Tiempo adicional de revisión humana (HITL) acotado para DPO/SOC
                total_seconds += 95.0
                disposition = "ESCALATED_HITL"
                notes = "Contención preventiva aplicada; escalado a revisión humana (DPO/SOC)."
            else:
                disposition = "CONTAINED"
                notes = f"Contención automatizada completada con {len(containment_actions)} acción(es) reversible(s)."

        soar_mttr_minutes = round(max(0.4, total_seconds / 60.0), 2)
        manual_sla_met = alert.manual_mttr_minutes <= sla_target
        soar_sla_met = soar_mttr_minutes <= sla_target
        evidence_digest = _compute_evidence_digest(alert, playbook_id, disposition)

        return PlaybookExecutionResult(
            alert_id=alert.alert_id,
            incident_type=alert.incident_type,
            playbook_id=playbook_id,
            mitre_technique=mitre_technique,
            severity=alert.severity,
            host_id=alert.host_id,
            source_ip=alert.source_ip,
            indicator_domain=alert.indicator_domain,
            mode=self.mode.upper(),
            disposition=disposition,
            allowlist_triggered=is_allowed,
            manual_mttr_minutes=alert.manual_mttr_minutes,
            soar_mttr_minutes=soar_mttr_minutes,
            mttd_minutes=alert.mttd_minutes,
            sla_target_minutes=sla_target,
            manual_sla_met=manual_sla_met,
            soar_sla_met=soar_sla_met,
            executed_steps=tuple(executed_steps),
            containment_actions=tuple(containment_actions),
            rollback_ids=tuple(rollback_ids),
            evidence_digest=evidence_digest,
            notes=notes,
        )

    def run_batch(self, alerts: list[SocAlert]) -> tuple[list[PlaybookExecutionResult], dict[str, Any]]:
        """Ejecuta un lote completo de alertas y calcula métricas ejecutivas."""
        results = [self.process_alert(alert) for alert in alerts]
        summary = build_summary_metrics(results, self.audit_log, self.mode)
        return results, summary


def build_summary_metrics(
    results: list[PlaybookExecutionResult],
    audit_log: tuple[AuditActionRecord, ...],
    mode: str,
) -> dict[str, Any]:
    """Construye un resumen estructurado con métricas de eficacia del motor SOAR."""
    if not results:
        raise ValueError("No existen resultados para calcular métricas.")

    total = len(results)
    dispositions: dict[str, int] = {
        "CONTAINED": 0,
        "ESCALATED_HITL": 0,
        "SUPPRESSED_ALLOWLIST": 0,
        "DRY_RUN_LOGGED": 0,
    }
    false_containment_count = 0

    for item in results:
        dispositions[item.disposition] = dispositions.get(item.disposition, 0) + 1
        if item.allowlist_triggered and item.containment_actions:
            false_containment_count += 1

    avg_mttd = round(sum(r.mttd_minutes for r in results) / total, 2)
    avg_manual_mttr = round(sum(r.manual_mttr_minutes for r in results) / total, 2)
    avg_soar_mttr = round(sum(r.soar_mttr_minutes for r in results) / total, 2)
    mttr_reduction_pct = round(
        ((avg_manual_mttr - avg_soar_mttr) / avg_manual_mttr) * 100.0, 2
    )

    manual_sla_pct = round(
        (sum(1 for r in results if r.manual_sla_met) / total) * 100.0, 2
    )
    soar_sla_pct = round(
        (sum(1 for r in results if r.soar_sla_met) / total) * 100.0, 2
    )

    critical_items = [r for r in results if r.severity == "CRITICAL"]
    critical_soar_sla_pct = (
        round((sum(1 for r in critical_items if r.soar_sla_met) / len(critical_items)) * 100.0, 2)
        if critical_items
        else 100.0
    )

    actionable_total = total - dispositions["SUPPRESSED_ALLOWLIST"]
    containment_rate_pct = (
        round(
            ((dispositions["CONTAINED"] + dispositions["ESCALATED_HITL"]) / actionable_total)
            * 100.0,
            2,
        )
        if actionable_total > 0 and mode == "enforce"
        else 0.0
    )

    rollback_count = sum(1 for entry in audit_log if entry.rollback_id is not None)

    by_playbook: dict[str, dict[str, Any]] = {}
    for pb_id in sorted({r.playbook_id for r in results}):
        subset = [r for r in results if r.playbook_id == pb_id]
        pb_manual = sum(r.manual_mttr_minutes for r in subset) / len(subset)
        pb_soar = sum(r.soar_mttr_minutes for r in subset) / len(subset)
        by_playbook[pb_id] = {
            "alerts": len(subset),
            "manual_mttr_minutes": round(pb_manual, 2),
            "soar_mttr_minutes": round(pb_soar, 2),
            "reduction_pct": round(((pb_manual - pb_soar) / pb_manual) * 100.0, 2),
            "mitre_technique": subset[0].mitre_technique,
        }

    by_severity: dict[str, dict[str, Any]] = {}
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        subset = [r for r in results if r.severity == sev]
        if not subset:
            continue
        by_severity[sev] = {
            "alerts": len(subset),
            "sla_target_minutes": SEVERITY_SLA_MINUTES[sev],
            "manual_sla_pct": round(
                (sum(1 for r in subset if r.manual_sla_met) / len(subset)) * 100.0, 2
            ),
            "soar_sla_pct": round(
                (sum(1 for r in subset if r.soar_sla_met) / len(subset)) * 100.0, 2
            ),
        }

    return {
        "organization": "Banco Andino Digital",
        "framework": "NIST SP 800-61 Rev. 2",
        "mode": mode.upper(),
        "total_alerts": total,
        "dispositions": dispositions,
        "auto_closed_false_positives": dispositions["SUPPRESSED_ALLOWLIST"],
        "false_containment_count": false_containment_count,
        "containment_rate_pct": containment_rate_pct,
        "avg_mttd_minutes": avg_mttd,
        "avg_manual_mttr_minutes": avg_manual_mttr,
        "avg_soar_mttr_minutes": avg_soar_mttr,
        "mttr_reduction_pct": mttr_reduction_pct,
        "manual_sla_compliance_pct": manual_sla_pct,
        "soar_sla_compliance_pct": soar_sla_pct,
        "critical_soar_sla_pct": critical_soar_sla_pct,
        "audit_records_count": len(audit_log),
        "rollback_actions_count": rollback_count,
        "by_playbook": by_playbook,
        "by_severity": by_severity,
    }
