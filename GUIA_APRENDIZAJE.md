# Guía de Aprendizaje — SOAR y Respuesta Automatizada a Incidentes

Esta guía resume los conceptos clave implementados en el **Simulador SOAR de Banco Andino Digital** y prepara **6 preguntas técnicas de entrevista** basadas directamente en la arquitectura y métricas del proyecto.

---

## 1. Conceptos Fundamentales

### ¿Qué es SOAR?
**SOAR** (*Security Orchestration, Automation & Response*) combina tres capacidades en un SOC:
1. **Orquestación**: Conectar herramientas y pasos secuenciales (enriquecimiento, validación de lista permitida, contención, apertura de ticket) en un flujo único.
2. **Automatización**: Ejecutar tareas repetitivas sin intervención manual mediante *playbooks* declarativos en YAML.
3. **Respuesta**: Documentar acciones, evidencias (`evidence_digest` SHA-256), tiempos y mecanismos de reversión (`rollback_id`).

### Alineación con NIST SP 800-61 Rev. 2
Cada playbook del repositorio cubre explícitamente las fases operativas del ciclo de manejo de incidentes de **NIST SP 800-61 Rev. 2**:
- **Detection and Analysis**: Enriquecimiento de URL/IP/ASN, comparación contra línea base e inspección de clasificación DLP.
- **Containment, Eradication, and Recovery**: Bloqueo de dominio o IP, revocación de sesiones, aislamiento de host, cuarentena de envío y generación de `rollback_id` para recuperación controlada.
- **Post-Incident Activity**: Preservación de captura forense, apertura de tickets y registro de auditoría inmutable.

### MTTD vs. MTTR
- **MTTD** (*Mean Time To Detect*): Tiempo promedio entre el inicio del evento y su detección por un sensor (promedio en el simulador: **1.37 min**).
- **MTTR** (*Mean Time To Respond / Resolve*): Tiempo promedio desde la alerta hasta la contención o disposición final. En la simulación determinista (`120` alertas, `seed=42`), baja de **42.86 min** (manual) a **1.56 min** (SOAR), una reducción de **96.36%**.

### Human-in-the-Loop (HITL)
No todas las alertas deben cerrarse de forma totalmente autónoma. En **`PB-DLP-04` (`pii_exfiltration_attempt`)**, el motor aplica primero una contención preventiva (cuarentena + captura forense) y después escala a **`ESCALATED_HITL`** para decisión final del Oficial de Protección de Datos (DPO) y el líder SOC.

---

## 2. Seis Preguntas de Entrevista (con Respuestas Ancladas al Proyecto)

### P1. ¿Por qué usar playbooks declarativos en YAML en lugar de lógica fija en Python?
Separar la política (`playbooks/*.yml`) del motor de ejecución (`src/soar_engine.py`) permite que analistas SOC revisen, versionen y ajusten pasos, duraciones o metas de SLA sin modificar código productivo. Además, se valida cada archivo con `yaml.safe_load` para evitar deserialización insegura.

### P2. ¿Cómo evitas que una automatización aísle por error un servidor crítico de banca?
Antes de cualquier acción de contención, todos los playbooks ejecutan una verificación de **lista permitida (`allowlist`)** que protege hosts críticos (`SRV-CORE-01`, `SRV-CORE-02`, `SRV-PAYMENTS-01`), NTP (`SRV-NTP-01`) y monitoreo (`SRV-MON-01`, `SRV-SIEM-01`). En la simulación de 120 alertas, las **9** pruebas de falsos positivos fueron suprimidas (`SUPPRESSED_ALLOWLIST`) con **0 contenciones accidentales**.

### P3. ¿Cuál es la diferencia práctica entre `DRY_RUN` y `ENFORCE`?
- **`DRY_RUN`**: Registra cada paso como `SIMULATED_DRY_RUN`, emite disposición `DRY_RUN_LOGGED`, **no** altera `simulated_state` y genera **0** `rollback_id`. Es ideal para validar nuevos playbooks en producción antes de activarlos.
- **`ENFORCE`**: Ejecuta las acciones simuladas de contención, actualiza el estado y asigna un `rollback_id` único a cada acción reversible (**221** en la corrida de 120 alertas).

### P4. ¿Por qué registrar `rollback_id` y mantener el log de auditoría como tupla inmutable?
En un entorno bancario regulado, toda contención automática debe ser trazable y reversible si posteriormente se confirma que un bloqueo impacta un proceso legítimo. Al almacenar cada paso en un `AuditActionRecord` congelado (`@dataclass(frozen=True)`) y exponerlo como tupla (`tuple`), se garantiza integridad en memoria y capacidad de auditoría.

### P5. ¿Cómo impacta SOAR el cumplimiento de SLA en incidentes `CRITICAL`?
El SLA objetivo para alertas `CRITICAL` es `≤ 5 min`. En operación manual, el tiempo medio superaba el umbral (**0.0%** de cumplimiento en `CRITICAL`). Con playbooks automatizados, el tiempo medio bajó a **1.56 min** global (**100.0%** de cumplimiento en las **31** alertas `CRITICAL`).

### P6. ¿Qué controles de seguridad de código (AppSec) aplicaste al propio simulador?
- `yaml.safe_load` en lugar de `yaml.load`.
- Escape estricto con `html.escape(..., quote=True)` en todos los valores dinámicos de `reporte_soar.html`, validado con una prueba unitaria de inyección XSS.
- Cero sentencias `assert` en `src/` y `main.py`, verificado automáticamente mediante un análisis AST en `tests/test_soar.py`.
- Workflow de CI con permisos mínimos (`contents: read`), análisis estático con `bandit -r src main.py -ll` y ejecución de `pytest`.
