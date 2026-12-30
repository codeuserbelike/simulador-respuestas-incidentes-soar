"""Generador determinista de alertas SOC sintéticas para Banco Andino Digital.

Todas las direcciones IP utilizan los bloques reservados RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) y dominios `.example`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import random
from typing import Any

ORGANIZATION_NAME = "Banco Andino Digital"

SEVERITY_SLA_MINUTES: dict[str, float] = {
    "CRITICAL": 5.0,
    "HIGH": 15.0,
    "MEDIUM": 30.0,
    "LOW": 60.0,
}

ALLOWLISTED_HOSTS: frozenset[str] = frozenset(
    {
        "SRV-CORE-01",
        "SRV-CORE-02",
        "SRV-PAYMENTS-01",
        "SRV-NTP-01",
        "SRV-MON-01",
        "SRV-SIEM-01",
    }
)

ALLOWLISTED_DOMAINS: frozenset[str] = frozenset(
    {
        "monitoreo.banco-andino.example",
        "ntp-interno.banco-andino.example",
        "respaldos-ok.banco-andino.example",
    }
)

ALLOWLISTED_IPS: frozenset[str] = frozenset(
    {
        "192.0.2.10",
        "192.0.2.11",
        "192.0.2.20",
        "192.0.2.30",
    }
)

INCIDENT_WEIGHTS: list[tuple[str, float]] = [
    ("phishing_credential_capture", 0.30),
    ("impossible_travel_login", 0.27),
    ("c2_beaconing_alert", 0.20),
    ("pii_exfiltration_attempt", 0.13),
    ("benign_allowlisted", 0.10),
]

SEVERITY_BY_TYPE: dict[str, list[tuple[str, float]]] = {
    "phishing_credential_capture": [("CRITICAL", 0.20), ("HIGH", 0.45), ("MEDIUM", 0.35)],
    "impossible_travel_login": [("CRITICAL", 0.22), ("HIGH", 0.38), ("MEDIUM", 0.28), ("LOW", 0.12)],
    "c2_beaconing_alert": [("CRITICAL", 0.45), ("HIGH", 0.55)],
    "pii_exfiltration_attempt": [("CRITICAL", 0.35), ("HIGH", 0.45), ("MEDIUM", 0.20)],
    "benign_allowlisted": [("HIGH", 0.25), ("MEDIUM", 0.45), ("LOW", 0.30)],
}

MANUAL_MTTR_RANGE_MINUTES: dict[str, tuple[float, float]] = {
    "phishing_credential_capture": (24.0, 52.0),
    "impossible_travel_login": (18.0, 44.0),
    "c2_beaconing_alert": (35.0, 78.0),
    "pii_exfiltration_attempt": (40.0, 88.0),
    "benign_allowlisted": (10.0, 26.0),
}

EXTERNAL_IP_PREFIXES: tuple[str, ...] = ("198.51.100", "203.0.113")

PHISH_DOMAINS: tuple[str, ...] = (
    "portal-verificacion.example",
    "acceso-seguro-bandino.example",
    "aviso-nomina-corp.example",
    "soporte-identidad-cloud.example",
)

C2_DOMAINS: tuple[str, ...] = (
    "telemetry-sync-edge.example",
    "cdn-metrics-relay.example",
    "updates-node-07.example",
    "broker-api-check.example",
)

DLP_DOMAINS: tuple[str, ...] = (
    "almacen-externo-sync.example",
    "transferencia-rapida.example",
    "carpeta-publica-cloud.example",
)

GEO_PAIRS: tuple[tuple[str, str], ...] = (
    ("Bogotá, CO", "Frankfurt, DE"),
    ("Medellín, CO", "Tokyo, JP"),
    ("Cali, CO", "Warsaw, PL"),
    ("Cartagena, CO", "Singapore, SG"),
    ("Barranquilla, CO", "Dublin, IE"),
)

ENDPOINTS: tuple[str, ...] = tuple(f"WKS-AND-{idx:03d}" for idx in range(101, 141))
USER_IDS: tuple[str, ...] = tuple(f"usr_{idx:04d}" for idx in range(1001, 1061))


@dataclass(frozen=True)
class SocAlert:
    """Representa una alerta de seguridad sintética recibida por el motor SOAR."""

    alert_id: str
    timestamp_utc: str
    organization: str
    incident_type: str
    mapped_playbook_type: str
    severity: str
    source_ip: str
    indicator_domain: str
    host_id: str
    user_id: str
    detection_source: str
    mttd_minutes: float
    manual_mttr_minutes: float
    geo_anomaly: str
    is_allowlisted_asset: bool
    is_false_positive_test: bool

    def to_dict(self) -> dict[str, Any]:
        """Convierte la alerta a un diccionario serializable en JSON."""
        return asdict(self)


def _weighted_choice(rng: random.Random, choices: list[tuple[str, float]]) -> str:
    labels = [item[0] for item in choices]
    weights = [item[1] for item in choices]
    return rng.choices(labels, weights=weights, k=1)[0]


def generate_synthetic_alerts(count: int = 120, seed: int = 42) -> list[SocAlert]:
    """Genera un lote determinista de alertas SOC sintéticas.

    Args:
        count: Cantidad total de alertas a generar.
        seed: Semilla del generador pseudoaleatorio para reproducibilidad.

    Returns:
        Lista de objetos ``SocAlert`` ordenados cronológicamente.
    """
    if count <= 0:
        raise ValueError("La cantidad de alertas debe ser un entero positivo.")

    rng = random.Random(seed)  # nosec B311 - datos 100% sintéticos para simulación
    base_time = datetime(2026, 3, 1, 8, 0, 0, tzinfo=timezone.utc)
    alerts: list[SocAlert] = []
    allowlisted_hosts_list = sorted(ALLOWLISTED_HOSTS)
    allowlisted_domains_list = sorted(ALLOWLISTED_DOMAINS)
    allowlisted_ips_list = sorted(ALLOWLISTED_IPS)
    non_benign_types = [
        "phishing_credential_capture",
        "impossible_travel_login",
        "c2_beaconing_alert",
        "pii_exfiltration_attempt",
    ]

    for idx in range(1, count + 1):
        incident_type = _weighted_choice(rng, INCIDENT_WEIGHTS)
        severity = _weighted_choice(rng, SEVERITY_BY_TYPE[incident_type])
        is_fp_test = incident_type == "benign_allowlisted"

        if is_fp_test:
            mapped_type = rng.choice(non_benign_types)
            host_id = rng.choice(allowlisted_hosts_list)
            indicator_domain = rng.choice(allowlisted_domains_list)
            source_ip = rng.choice(allowlisted_ips_list)
            is_allowlisted_asset = True
            detection_source = "SIEM-Correlation-Rule"
            geo_anomaly = "N/A (Tráfico interno autorizado)"
        else:
            mapped_type = incident_type
            host_id = rng.choice(ENDPOINTS)
            is_allowlisted_asset = False
            prefix = rng.choice(EXTERNAL_IP_PREFIXES)
            octet = rng.randint(10, 245)
            source_ip = f"{prefix}.{octet}"
            if incident_type == "phishing_credential_capture":
                indicator_domain = rng.choice(PHISH_DOMAINS)
                detection_source = "Email-Gateway-SEG"
                geo_anomaly = "N/A"
            elif incident_type == "impossible_travel_login":
                indicator_domain = "idp.banco-andino.example"
                detection_source = "IAM-Anomaly-Detector"
                origin, dest = rng.choice(GEO_PAIRS)
                geo_anomaly = f"{origin} -> {dest}"
            elif incident_type == "c2_beaconing_alert":
                indicator_domain = rng.choice(C2_DOMAINS)
                detection_source = "NDR-Beacon-Sensor"
                geo_anomaly = "N/A"
            else:
                indicator_domain = rng.choice(DLP_DOMAINS)
                detection_source = "DLP-Egress-Guard"
                geo_anomaly = "N/A"

        low_mttr, high_mttr = MANUAL_MTTR_RANGE_MINUTES[incident_type]
        manual_mttr = round(rng.uniform(low_mttr, high_mttr), 2)
        mttd = round(rng.uniform(0.4, 2.4), 2)
        event_time = base_time + timedelta(minutes=idx * rng.randint(6, 14))

        alerts.append(
            SocAlert(
                alert_id=f"ALT-{idx:04d}",
                timestamp_utc=event_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                organization=ORGANIZATION_NAME,
                incident_type=incident_type,
                mapped_playbook_type=mapped_type,
                severity=severity,
                source_ip=source_ip,
                indicator_domain=indicator_domain,
                host_id=host_id,
                user_id=rng.choice(USER_IDS),
                detection_source=detection_source,
                mttd_minutes=mttd,
                manual_mttr_minutes=manual_mttr,
                geo_anomaly=geo_anomaly,
                is_allowlisted_asset=is_allowlisted_asset,
                is_false_positive_test=is_fp_test,
            )
        )

    return alerts
