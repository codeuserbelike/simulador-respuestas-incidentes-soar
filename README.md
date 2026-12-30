# Simulador de Respuestas Automatizadas a Incidentes (SOAR)

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Framework](https://img.shields.io/badge/NIST%20SP%20800--61-Rev.%202-0EA5E9)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-4%20Playbooks-10B981)
![Security](https://img.shields.io/badge/Bandit-0%20Alerts-22C55E)
![Tests](https://img.shields.io/badge/pytest-9%20passed-16A34A)
![License](https://img.shields.io/badge/License-MIT-slate)

Motor declarativo **SOAR (Security Orchestration, Automation & Response)** en Python que simula la ejecución de **playbooks de respuesta a incidentes** alineados con **NIST SP 800-61 Rev. 2** y **MITRE ATT&CK** sobre **120 alertas sintéticas** (`seed=42`) del banco ficticio **Banco Andino Digital**.

> Todos los datos son 100% sintéticos: direcciones IP reservadas **RFC 5737** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), dominios `.example` y cero información personal o corporativa real.

---

## Playbooks Declarativos (`playbooks/*.yml`)

Todos los playbooks se cargan y validan de forma segura mediante `yaml.safe_load`:

| Playbook | Tipo de incidente | MITRE ATT&CK | Acciones principales |
| :--- | :--- | :--- | :--- |
| `PB-PHISH-01` | `phishing_credential_capture` | `T1566.002` | Enriquecer URL/dominio → Validar lista permitida → Bloquear dominio remitente → Revocar sesión activa → Exigir verificación reforzada → Abrir ticket SOC |
| `PB-TRAVEL-02` | `impossible_travel_login` | `T1078` | Enriquecer ASN/geo → Comparar línea base → Validar lista permitida → Desafío reforzado (o suspender cuenta si `CRITICAL`) → Notificar analista |
| `PB-C2-03` | `c2_beaconing_alert` | `T1071.001` | Enriquecer indicador → Validar lista permitida → Bloquear IP perimetral → Aislar host comprometido → Abrir incidente P1 |
| `PB-DLP-04` | `pii_exfiltration_attempt` | `T1567` | Inspeccionar clasificación DLP → Validar excepciones → Cuarentena del envío → Preservar captura forense → Notificar DPO/SOC (HITL) |

---

## Resultados Verificados (`ENFORCE`, `120` alertas, `seed=42`)

| Métrica | Valor verificado |
| :--- | :--- |
| Alertas sintéticas procesadas | **120** |
| `CONTAINED` (contención automática) | **96** (`80.0%`) |
| `ESCALATED_HITL` (revisión DPO / SOC) | **15** (`12.5%`) |
| `SUPPRESSED_ALLOWLIST` (falsos positivos suprimidos) | **9** (`7.5%`) |
| `DRY_RUN_LOGGED` (en modo `ENFORCE`) | **0** (`0.0%`) |
| Contenciones accidentales en hosts críticos | **0** |
| Registros inmutables de auditoría | **606** |
| Acciones reversibles con `rollback_id` | **221** |
| **MTTD** promedio | **1.37 min** |
| **MTTR Manual** promedio | **42.86 min** |
| **MTTR SOAR** promedio | **1.56 min** |
| **Reducción global de MTTR** | **−96.36%** |
| Cumplimiento SLA global (Manual → SOAR) | **18.33% → 100.00%** |
| Cumplimiento SLA `CRITICAL` (`≤ 5 min`) | **100.00%** |

### Desempeño por Playbook

| Playbook | MITRE | Alertas | MTTR Manual | MTTR SOAR | Reducción |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `PB-C2-03` | `T1071.001` | 28 | 54.29 min | 1.54 min | **−97.17%** |
| `PB-DLP-04` | `T1567` | 18 | 55.50 min | 2.68 min | **−95.17%** |
| `PB-PHISH-01` | `T1566.002` | 44 | 38.12 min | 1.41 min | **−96.31%** |
| `PB-TRAVEL-02` | `T1078` | 30 | 31.55 min | 1.15 min | **−96.35%** |

### Cumplimiento de SLA por Severidad

| Severidad | Alertas | Meta SLA | SLA Manual | SLA SOAR |
| :--- | :---: | :---: | :---: | :---: |
| `CRITICAL` | 31 | `≤ 5 min` | 0.0% | **100.0%** |
| `HIGH` | 45 | `≤ 15 min` | 0.0% | **100.0%** |
| `MEDIUM` | 33 | `≤ 30 min` | 33.3% | **100.0%** |
| `LOW` | 11 | `≤ 60 min` | 100.0% | **100.0%** |

---

## Visualizaciones

### 1. MTTR Manual vs. SOAR Automatizado por Playbook
![MTTR Manual vs SOAR](./docs/img/01_mttr_manual_vs_soar.png)

### 2. Resultados de Ejecución de Playbooks
![Resultados de Ejecución de Playbooks](./docs/img/02_resultados_ejecucion_playbooks.png)

### 3. Cumplimiento de SLA por Severidad
![Cumplimiento de SLA](./docs/img/03_cumplimiento_sla_incidentes.png)

---

## Características de Seguridad y Confiabilidad

- **Modo `DRY_RUN` vs. `ENFORCE`**: Permite probar playbooks sin modificar estado simulado ni emitir acciones de contención.
- **Protección por lista permitida (`allowlist`)**: Impide aislar servidores críticos bancarios (`SRV-CORE-01`, `SRV-CORE-02`, `SRV-PAYMENTS-01`), NTP (`SRV-NTP-01`) o monitoreo (`SRV-MON-01`, `SRV-SIEM-01`).
- **Auditoría inmutable con rollback**: Cada acción reversible ejecutada en `ENFORCE` genera un `rollback_id` único (`RB-0001`, …) dentro de una tupla inmutable de auditoría.
- **Seguridad por diseño**: Uso exclusivo de `yaml.safe_load`, escape estricto con `html.escape(..., quote=True)` en el reporte HTML y cero sentencias `assert` en código productivo (`src/` y `main.py`).

---

## Estructura del Proyecto

```text
simulador-respuestas-incidentes-soar/
├── .github/
│   ├── dependabot.yml
│   └── workflows/ci.yml
├── docs/img/
│   ├── 01_mttr_manual_vs_soar.png
│   ├── 02_resultados_ejecucion_playbooks.png
│   └── 03_cumplimiento_sla_incidentes.png
├── playbooks/
│   ├── pb_phish_01.yml
│   ├── pb_travel_02.yml
│   ├── pb_c2_03.yml
│   └── pb_dlp_04.yml
├── reports/
│   └── resumen_soar.json
├── src/
│   ├── __init__.py
│   ├── charts.py
│   ├── data_generator.py
│   ├── html_report.py
│   └── soar_engine.py
├── tests/
│   └── test_soar.py
├── GUIA_APRENDIZAJE.md
├── LICENSE
├── README.md
├── main.py
└── requirements.txt
```

---

## Uso Rápido

```bash
# Modo ENFORCE (genera JSON, HTML y gráficos)
python main.py --mode enforce --output-dir reports

# Modo DRY_RUN (solo simulación, sin cambios de estado)
python main.py --mode dry_run --output-dir reports

# Ejecutar suite de pruebas
python -m pytest -v
```

---

## Licencia

Distribuido bajo licencia MIT. Ver [LICENSE](./LICENSE).
