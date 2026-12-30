"""Pruebas automatizadas del motor SOAR de Banco Andino Digital."""

from __future__ import annotations

import ast
from pathlib import Path

from src.data_generator import (
    ALLOWLISTED_HOSTS,
    SocAlert,
    generate_synthetic_alerts,
)
from src.html_report import render_html_report
from src.soar_engine import SoarEngine, load_playbooks

ROOT_DIR = Path(__file__).resolve().parent.parent
PLAYBOOKS_DIR = ROOT_DIR / "playbooks"


def test_load_all_four_playbooks_safely() -> None:
    playbooks = load_playbooks(PLAYBOOKS_DIR)
    expected_types = {
        "phishing_credential_capture": ("PB-PHISH-01", "T1566.002"),
        "impossible_travel_login": ("PB-TRAVEL-02", "T1078"),
        "c2_beaconing_alert": ("PB-C2-03", "T1071.001"),
        "pii_exfiltration_attempt": ("PB-DLP-04", "T1567"),
    }
    assert set(playbooks.keys()) == set(expected_types.keys())
    for inc_type, (pb_id, mitre_id) in expected_types.items():
        pb = playbooks[inc_type]
        assert pb["playbook_id"] == pb_id
        assert pb["mitre_technique"] == mitre_id
        assert len(pb["steps"]) >= 4


def test_synthetic_data_is_deterministic_and_rfc5737() -> None:
    batch_a = generate_synthetic_alerts(count=120, seed=42)
    batch_b = generate_synthetic_alerts(count=120, seed=42)
    assert batch_a == batch_b
    assert len(batch_a) == 120
    for alert in batch_a:
        assert alert.source_ip.startswith(("192.0.2.", "198.51.100.", "203.0.113."))
        assert alert.indicator_domain.endswith(".example")


def test_playbook_matching_and_step_execution() -> None:
    playbooks = load_playbooks(PLAYBOOKS_DIR)
    engine = SoarEngine(playbooks=playbooks, mode="enforce")
    sample_alert = SocAlert(
        alert_id="ALT-9001",
        timestamp_utc="2026-03-01T12:00:00Z",
        organization="Banco Andino Digital",
        incident_type="c2_beaconing_alert",
        mapped_playbook_type="c2_beaconing_alert",
        severity="CRITICAL",
        source_ip="203.0.113.88",
        indicator_domain="relay-check.example",
        host_id="WKS-AND-115",
        user_id="usr_1010",
        detection_source="NDR-Beacon-Sensor",
        mttd_minutes=1.0,
        manual_mttr_minutes=52.0,
        geo_anomaly="N/A",
        is_allowlisted_asset=False,
        is_false_positive_test=False,
    )
    result = engine.process_alert(sample_alert)
    assert result.playbook_id == "PB-C2-03"
    assert result.disposition == "CONTAINED"
    assert "isolate_endpoint_host" in result.executed_steps
    assert "isolate_host" in result.containment_actions
    assert "WKS-AND-115" in engine.simulated_state["isolated_hosts"]
    assert "203.0.113.88" in engine.simulated_state["blocked_ips"]


def test_dry_run_vs_enforce_behavior() -> None:
    playbooks = load_playbooks(PLAYBOOKS_DIR)
    alerts = generate_synthetic_alerts(count=120, seed=42)

    dry_engine = SoarEngine(playbooks=playbooks, mode="dry_run")
    _, dry_summary = dry_engine.run_batch(alerts)
    assert dry_summary["dispositions"]["DRY_RUN_LOGGED"] > 0
    assert dry_summary["dispositions"]["CONTAINED"] == 0
    assert dry_summary["rollback_actions_count"] == 0
    assert all(len(v) == 0 for v in dry_engine.simulated_state.values())

    enforce_engine = SoarEngine(playbooks=playbooks, mode="enforce")
    _, enforce_summary = enforce_engine.run_batch(alerts)
    assert enforce_summary["dispositions"]["CONTAINED"] > 0
    assert enforce_summary["dispositions"]["DRY_RUN_LOGGED"] == 0
    assert enforce_summary["rollback_actions_count"] > 0


def test_allowlist_protects_critical_hosts() -> None:
    playbooks = load_playbooks(PLAYBOOKS_DIR)
    engine = SoarEngine(playbooks=playbooks, mode="enforce")
    critical_alert = SocAlert(
        alert_id="ALT-9002",
        timestamp_utc="2026-03-01T12:05:00Z",
        organization="Banco Andino Digital",
        incident_type="c2_beaconing_alert",
        mapped_playbook_type="c2_beaconing_alert",
        severity="CRITICAL",
        source_ip="192.0.2.10",
        indicator_domain="monitoreo.banco-andino.example",
        host_id="SRV-CORE-01",
        user_id="usr_1001",
        detection_source="NDR-Beacon-Sensor",
        mttd_minutes=0.8,
        manual_mttr_minutes=45.0,
        geo_anomaly="N/A",
        is_allowlisted_asset=True,
        is_false_positive_test=True,
    )
    result = engine.process_alert(critical_alert)
    assert result.disposition == "SUPPRESSED_ALLOWLIST"
    assert result.allowlist_triggered is True
    assert result.containment_actions == ()
    assert "SRV-CORE-01" not in engine.simulated_state["isolated_hosts"]
    assert ALLOWLISTED_HOSTS.isdisjoint(engine.simulated_state["isolated_hosts"])


def test_rollback_audit_log_is_immutable_and_complete() -> None:
    playbooks = load_playbooks(PLAYBOOKS_DIR)
    alerts = generate_synthetic_alerts(count=40, seed=7)
    engine = SoarEngine(playbooks=playbooks, mode="enforce")
    results, _ = engine.run_batch(alerts)

    audit = engine.audit_log
    assert isinstance(audit, tuple)
    assert len(audit) >= len(results)
    rollback_ids_in_log = {entry.rollback_id for entry in audit if entry.rollback_id}
    rollback_ids_in_results = {rb for res in results for rb in res.rollback_ids}
    assert rollback_ids_in_log == rollback_ids_in_results
    assert len(rollback_ids_in_log) > 0


def test_mttr_reduction_and_sla_metrics() -> None:
    playbooks = load_playbooks(PLAYBOOKS_DIR)
    alerts = generate_synthetic_alerts(count=120, seed=42)
    engine = SoarEngine(playbooks=playbooks, mode="enforce")
    _, summary = engine.run_batch(alerts)

    assert summary["avg_soar_mttr_minutes"] < summary["avg_manual_mttr_minutes"]
    assert summary["mttr_reduction_pct"] > 80.0
    assert summary["false_containment_count"] == 0
    assert summary["soar_sla_compliance_pct"] >= summary["manual_sla_compliance_pct"]
    assert summary["critical_soar_sla_pct"] == 100.0


def test_html_report_escapes_dynamic_strings(tmp_path: Path) -> None:
    playbooks = load_playbooks(PLAYBOOKS_DIR)
    engine = SoarEngine(playbooks=playbooks, mode="enforce")
    xss_alert = SocAlert(
        alert_id="ALT-XSS-<script>alert(1)</script>",
        timestamp_utc="2026-03-01T12:10:00Z",
        organization="Banco Andino Digital",
        incident_type="phishing_credential_capture",
        mapped_playbook_type="phishing_credential_capture",
        severity="HIGH",
        source_ip="198.51.100.55",
        indicator_domain="evil.example",
        host_id="WKS-AND-101",
        user_id="usr_1002",
        detection_source="Email-Gateway-SEG",
        mttd_minutes=1.0,
        manual_mttr_minutes=30.0,
        geo_anomaly="N/A",
        is_allowlisted_asset=False,
        is_false_positive_test=False,
    )
    results, summary = engine.run_batch([xss_alert])
    report_path = tmp_path / "reporte_soar.html"
    render_html_report(summary=summary, results=results, output_path=report_path)
    content = report_path.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content


def test_zero_assert_statements_in_src_and_main() -> None:
    targets = list((ROOT_DIR / "src").glob("*.py")) + [ROOT_DIR / "main.py"]
    violations: list[str] = []
    for path in targets:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                violations.append(f"{path.name}:{node.lineno}")
    assert violations == [], f"Se encontraron sentencias assert: {violations}"
