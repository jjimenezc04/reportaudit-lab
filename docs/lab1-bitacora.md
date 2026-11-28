# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Jorge Jimenez Cano
- **Repositorio:** https://github.com/jjimenezc04/reportaudit-lab
- **Sistema operativo y versión de Python usados:**

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | buscar_reportes_cliente() | reporte_auditoria.py linea 37 | SQL Injection: cliente entra directamente en la consulta SQL | request.args.get("cliente", "") | cursor.execute(query) |
| 2 | convertir_a_pdf() | servicio.py linea 51 reporte linea 38 | Command Injection: el nombre de archivo controlado por URL se concatena directamente en un comando del sistema | request.args.get("archivo", "") | os.system(comando) |
| 3 | convertir_a_pdf() | servicio.py linea 51 reporte linea 38 | Salida derivada directamente de entrada controlada por cliente: el valor usado como nombre del PDF procede íntegramente del parámetro archivo | request.args.get("archivo", "") | return nombre_archivo + ".pdf" |
| 4 | Clave de API escrita en el código | reporte_auditoria.py linea 21 | Descuido de los programadores |  |  |
| 5 | Contraseña SMTP escrita en el código | reporte_auditoria.py linea 22 | Descuido de los programadores |  |  |


**Impacto en el negocio:**
1. SQL Injection: Un atacante podría manipular las consultas y acceder, modificar o eliminar información de los reportes de auditoría y los datos de los clientes.
2. Command Injection: Un atacante podría ejecutar comandos en el servidor, comprometiendo el sistema, los archivos de ReportAudit y potencialmente los datos de otros clientes.
3. Salida derivada de entrada no validada: Un usuario podría provocar que se generen o referencien archivos PDF con nombres manipulados, causando errores, acceso a archivos no autorizados o confusión entre reportes.
4. Clave de API escrita en el código: Si la clave se expone, un atacante podría utilizar la API de notificaciones en nombre de ReportAudit, suplantar comunicaciones o consumir el servicio sin autorización.
5. Contraseña SMTP escrita en el código: Un atacante podría acceder a la cuenta de correo corporativa y enviar mensajes fraudulentos, suplantar a ReportAudit o comprometer información de clientes.
---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✓ | ✗ | ✓ | ✓ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✗ | ✓ | ✓ | ✓ | ✗ |  | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✓ | ✗ | ✓ | ✗ | ✓ |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?
Ninguna herramienta encontró todas las vulnerabilidades, por lo que es imprescindible el uso de varias herramientas distintas para poder asegurarnos de que un código es verdaderemente seguro y no presenta ninguna vulnerabilidad.
---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2: Flask 3.0.0 y PyYAML 6.0.3 |
| Componentes Python en el SBOM | 9 |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX, versión 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| Flask | 3.0.0 | Directa (`requirements.in`) | GHSA-68rp-wp8r-4726 | Low | 3.1.3 |  | Actualizar y volver a escanear |
| Werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-2g68-c3qc-8985 | High | 3.0.3 |  | Actualizar y volver a escanear |
| Werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-q34m-jh98-gwm2 | Medium | 3.0.6 |  | Actualizar y volver a escanear |
| Werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-f9vj-2wh5-fj8j | Medium | 3.0.6 |  | Actualizar y volver a escanear |
| Werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-hgf8-39gv-g3f2 | Medium | 3.1.4 |  | Actualizar y volver a escanear |
| Werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-29vq-49wr-vm6x | Medium | 3.1.6 |  | Actualizar y volver a escanear |
| Werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-87hc-h4r5-73f7 | Medium | 3.1.5 |  | Actualizar y volver a escanear |
| Werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-g6x2-hccm-hh4m | Medium | 3.1.9 |  | Actualizar y volver a escanear |
| Jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-h5c8-rqwp-cp95 | Medium | 3.1.3 |  | Actualizar y volver a escanear |
| Jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-h75v-3vvj-5mfj | Medium | 3.1.4 |  | Actualizar y volver a escanear |
| Jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-q2x7-8rv6-6q7h | Medium | 3.1.5 |  | Actualizar y volver a escanear |
| Jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-cpwx-vrp4-4pq7 | Medium | 3.1.6 |  | Actualizar y volver a escanear |
| Jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-gmj6-6f8f-6699 | Medium | 3.1.5 |  | Actualizar y volver a escanear |

**Comparación con Dependabot** (Parte H): ¿las alertas coinciden con Grype? Explica
cualquier diferencia.
Si coinciden

### Documento VEX

[Consultar documento OpenVEX](evidencias/reportaudit.openvex.json)

La vulnerabilidad CVE-2024-56326 de Jinja2 se declara como no afectada porque ReportAudit no utiliza la funcionalidad vulnerable de ejecución de plantillas.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 | 0 |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4| 0 |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 | 0 |
| Security Hotspots por revisar en SonarQube Cloud | 6 | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 | 13 |
| Alertas abiertas de Dependabot | 13 | 0 |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. Windows aloja el sistema anfitrión y la terminal desde la que accedes a WSL2, Ubuntu contiene el repositorio, el entorno Python y las herramientas de análisis, mientras que GitHub aloja el repositorio remoto, las Pull Requests y los análisis de seguridad. Se trabaja en Ubuntu porque proporciona un entorno Linux reproducible y compatible con las herramientas del laboratorio.
2. Una dependencia directa es la que declara el proyecto explícitamente en requirements.in, mientras que una transitiva llega instalada porque otra dependencia la necesita. Por ejemplo, Flask es directa y Jinja2 es transitiva si aparece en requirements.txt con # via Flask, ambas quedan reflejadas en el SBOM.
3. Un source es el origen de un dato no confiable y un sink es el punto donde ese dato puede provocar una operación peligrosa. En ReportAudit, el nombre del cliente recibido por servicio.py puede llegar a buscar_reportes_cliente() en reporte_auditoria.py, donde se utiliza en la consulta SQL.
4. El apóstrofo cerraba prematuramente la cadena SQL construida por concatenación, alterando la sintaxis de la consulta. Esto demuestra que la entrada del usuario se interpretaba como parte del código SQL y no únicamente como un dato.
5. El hook de Semgrep analiza el código localmente y puede bloquear un commit si detecta patrones inseguros, proporcionando una comprobación rápida antes de subir los cambios. No basta por sí solo porque tiene un conjunto limitado de reglas y no sustituye el análisis de dependencias, el análisis avanzado de flujo de datos ni los controles de GitHub y SonarQube.
6. No, porque cada herramienta tiene un objetivo y unas reglas diferentes: Semgrep analiza patrones en el código, SonarQube y CodeQL buscan problemas de calidad y seguridad, y Trivy analiza vulnerabilidades de dependencias y secretos. La matriz de detección muestra que sus resultados son complementarios, no equivalentes.
7. Porque son alertas de naturaleza distinta: Dependabot identifica vulnerabilidades en dependencias y CodeQL analiza problemas en el código fuente. Corregir una categoría no resuelve automáticamente la otra, cada alerta necesita su propia corrección y verificación.
8. Borrar un secreto del código evita que siga apareciendo en el archivo actual, pero no invalida la credencial que pudo quedar expuesta ni elimina necesariamente su presencia en el historial Git. La corrección real exige revocar o rotar la credencial y evitar que vuelva a almacenarse en el repositorio.
9. Un VEX documenta si una vulnerabilidad afecta realmente a un producto y justifica técnicamente su estado, en lugar de limitarse a ocultar una alerta. En el caso de Jinja2 3.1.2 y CVE-2024-56326, justificaste not_affected porque ReportAudit no renderiza plantillas y utiliza jsonify para responder.
10. Comprueba la integridad del binario mediante la verificación de su hash SHA-256 frente al valor esperado. Sin embargo, esto no garantiza que el binario sea seguro o que su proceso de publicación no haya sido comprometido, como ilustra el caso de Trivy de 2026.
11. Gitleaks puede no encontrar secretos en los archivos actuales aunque estos se hayan introducido en commits anteriores, porque el historial conserva versiones antiguas. La medida que cierra realmente el riesgo es revocar y rotar las credenciales expuestas, además de limpiar el historial cuando corresponda.
12. El ratchet permite establecer una línea base de vulnerabilidades existentes y exigir progresivamente que no se incorporen nuevas, sin bloquear inicialmente todo el proyecto por problemas heredados. En ReportAudit, la idea es pasar de las vulnerabilidades iniciales a una política que impida introducir nuevas vulnerabilidades en las dependencias.
13. Dependabot genera alertas en GitHub cuando identifica dependencias vulnerables y puede proponer actualizaciones mediante Pull Requests. pip-audit es una comprobación automatizada de SCA que puede ejecutarse como requisito obligatorio del CI para impedir que se integren dependencias vulnerables.
14. La verificación demuestra que reportaudit-1.0.0.tar.gz está vinculado a una procedencia de construcción verificable, como el repositorio y el flujo de trabajo autorizado. No demuestra que el software esté libre de vulnerabilidades, SHA256SUMS permite comprobar integridad, pero por sí solo no acredita quién construyó el artefacto ni cómo.
15. El canal privado evita divulgar públicamente una vulnerabilidad antes de que exista una solución y reduce el riesgo de que sea explotada por terceros. SECURITY.md explica cómo comunicar vulnerabilidades de forma responsable y qué canal debe utilizar el investigador.
16. No necesariamente, indica que el proyecto no presenta suficientes señales de mantenimiento activo según los criterios de Scorecard, pero no demuestra por sí mismo que exista una vulnerabilidad. Enseña que las métricas deben interpretarse en su contexto y no como pruebas absolutas de seguridad.

---

## Bloque final — Publicar y demostrar (Partes O–T)

### O. Secretos en el historial (Gitleaks)

| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | | |
| Historial, reglas por defecto | `gitleaks git .` | | |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | | |
| Historial, tras .gitleaksignore | `gitleaks git . -c .gitleaks.toml` | | |

¿Por qué el código actual está limpio y el historial no? ¿Qué medida de la Parte M cierra el riesgo y cuál no lo cierra?

### P. Puertas obligatorias en main

| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | | |
| SAST - CodeQL | | |
| SCA - pip-audit | | |
| Secretos - Gitleaks | | |

### Q. Divulgación coordinada (simulacro)

- Informe recibido de (usuario de GitHub):
- Identificador del borrador de aviso (GHSA-…):
- Severidad y vector CVSS:
- CWE:
- Versiones afectadas / versión corregida:

### R. Versión 1.0.0 verificable

| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo …` | |
| SBOM atestado | `gh attestation verify … --predicate-type https://cyclonedx.org/bom` | |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo …` | |

### S. Madurez (OpenSSF Scorecard)

| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | | |
| | | |
| | | |
| | | |
| | | |
| | | |

### T. Expediente de evidencias

Ver `docs/cra/expediente-evidencias.md`.

Compara el expediente con tu respuesta B5 de la Práctica 2: ¿qué evidencia imaginaste que ahora existe de verdad, y cuál sigue sin existir?
