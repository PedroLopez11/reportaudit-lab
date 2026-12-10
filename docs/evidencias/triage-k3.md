## Paso K.3 — Tabla de triage

Fuente: `docs/evidencias/grype-antes.txt`

Evidencia revisada: `app/servicio.py` y `app/reporte_auditoria.py`. La columna «Directa / transitiva» sigue la anotación habitual de `pip-compile` (falta comprobarla en `requirements.txt`).

### Dependencias de ReportAudit (`requirements.txt`)

| Paquete | Versión | Directa / transitiva | CVE (GHSA) | Severidad | Corregida en | ¿Explotable en ReportAudit? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-34069 (GHSA-2g68-c3qc-8985) | High | 3.0.3 | No: el fallo está en el **depurador interactivo** de Werkzeug (RCE si el desarrollador visita un dominio del atacante e introduce el PIN). ReportAudit arranca con `app.run(..., debug=False)` (`app/servicio.py:64`): el depurador nunca se activa. | Actualizar con el PR de Dependabot (coste bajo) + **VEX** (`vulnerable_code_not_in_execute_path`). |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-49767 (GHSA-q34m-jh98-gwm2) | Medium | 3.0.6 | No: afecta al parseo de formularios `multipart/form-data`. ReportAudit solo expone endpoints `GET` que leen `request.args` (`app/servicio.py:41` y `:53`); no usa `request.form` ni `request.files`. | Actualizar con el PR de Dependabot. |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-49766 (GHSA-f9vj-2wh5-fj8j) | Medium | 3.0.6 | No: `safe_join()` solo falla con rutas UNC en **Windows con Python < 3.11**. ReportAudit corre en Ubuntu con Python 3.12. | Actualizar con el PR de Dependabot. |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2025-66221 (GHSA-hgf8-39gv-g3f2) | Medium | 3.1.4 | No: `safe_join()` / `send_from_directory` aceptan nombres de dispositivo de **Windows** (`CON`, `AUX`…) y la lectura se cuelga (DoS). Solo afecta en Windows; ReportAudit corre en Linux y no usa `send_from_directory` ni `safe_join` en `app/`. | Actualizar con el PR de Dependabot. |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-21860 (GHSA-87hc-h4r5-73f7) | Medium | 3.1.5 | No: misma familia que la anterior (nombres de dispositivo Windows con extensión compuesta, p. ej. `CON.txt.html`). Solo Windows. | Actualizar con el PR de Dependabot. |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-27199 (GHSA-29vq-49wr-vm6x) | Medium | 3.1.6 | No: misma familia (dispositivo Windows tras varios segmentos, p. ej. `ejemplo/NUL`). Solo Windows. | Actualizar con el PR de Dependabot. |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-102598 (GHSA-g6x2-hccm-hh4m) | Medium | 3.1.9 | No: misma familia (dispositivo Windows con marcador ADS vacío, p. ej. `NUL:`, en NTFS). Solo Windows. | Actualizar a werkzeug ≥ 3.1.9 (cierra los 7 avisos de werkzeug). |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-34064 (GHSA-h75v-3vvj-5mfj) | Medium | 3.1.4 | No: inyección de atributos HTML (XSS) con el filtro `xmlattr` cuando las **claves** vienen del usuario. ReportAudit no renderiza plantillas: responde con `jsonify` (`app/servicio.py`). | Actualizar con el PR de Dependabot (coste bajo). |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-22195 (GHSA-h5c8-rqwp-cp95) | Medium | 3.1.3 | No: mismo filtro `xmlattr` (claves con espacios). No se renderizan plantillas. | Actualizar con el PR de Dependabot. |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-56326 (GHSA-q2x7-8rv6-6q7h) | Medium | 3.1.5 | No: afecta al sandbox de plantillas de Jinja2. ReportAudit no renderiza plantillas: responde con `jsonify` (ver `app/servicio.py`). | Actualizar con el PR de Dependabot (coste bajo). |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-56201 (GHSA-gmj6-6f8f-6699) | Medium | 3.1.5 | No: requiere que el atacante controle **contenido y nombre de fichero** de una plantilla. ReportAudit no carga ni compila plantillas. | Actualizar con el PR de Dependabot. |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2025-27516 (GHSA-cpwx-vrp4-4pq7) | Medium | 3.1.6 | No: escape del sandbox mediante el filtro `\|attr`; requiere ejecutar plantillas no confiables. No hay plantillas. | Actualizar a jinja2 ≥ 3.1.6 (cierra los 5 avisos de jinja2). |
| flask | 3.0.0 | Directa (`# via -r requirements.in`) | CVE-2026-27205 (GHSA-68rp-wp8r-4726) | Low | 3.1.3 | No: exige acceder a `session` (p. ej. con `in`) detrás de un proxy caché. ReportAudit no importa ni usa `session` (`app/servicio.py:14` solo importa `Flask, jsonify, request`). | Actualizar a flask ≥ 3.1.3 (es directa: subir versión en `requirements.in` y recompilar). |


