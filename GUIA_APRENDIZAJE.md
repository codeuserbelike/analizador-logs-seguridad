# Guía de Aprendizaje: Ciberseguridad Defensiva (SOC / Blue Team)

Esta guía resume los conceptos clave detrás de **Analizador de Logs de Seguridad** para que puedas estudiar, defender cada decisión de diseño y responder con solvencia en entrevistas técnicas de **SOC Analyst (Tier 1 / Junior)**, **Blue Team** o **Ingeniería de Seguridad**.

---

## 1. Blue Team vs. Red Team

| Enfoque | Objetivo principal | Actividades habituales |
| :--- | :--- | :--- |
| **Blue Team (Defensivo)** | Prevenir, detectar, contener y responder a incidentes. | Monitoreo SIEM, análisis de logs, creación de reglas de detección, hardening, respuesta a incidentes (IR) y Threat Hunting. |
| **Red Team (Ofensivo)** | Simular adversarios reales para evaluar controles de defensa. | Pruebas de intrusión (pentesting), simulación de adversarios, evaluación de superficie de ataque. |
| **Purple Team (Colaborativo)** | Alinear ataque y defensa para mejorar la visibilidad. | Validar si un ataque simulado genera la alerta esperada en el SIEM (similar a lo que hacemos aquí al inyectar escenarios sintéticos y probar `detector.py`). |

---

## 2. Fundamentos de un SIEM

Un **SIEM** (*Security Information and Event Management*) centraliza telemetría de servidores, firewalls, aplicaciones y bases de datos para detectar amenazas. Su ciclo básico tiene 4 etapas — exactamente las que implementa este proyecto a escala educativa:

1. **Ingesta:** recolección de logs crudos (`data/raw/api_caribedigital_access.log`).
2. **Normalización y almacenamiento:** parseo con regex a campos estructurados (`ip`, `usuario`, `timestamp`, `status`, `bytes`) y carga en base de datos (`output/soc_logs.db`).
3. **Correlación y detección:** reglas que identifican firmas conocidas o patrones anómalos en ventanas de tiempo (`src/detector.py`).
4. **Alertamiento y respuesta:** priorización por severidad, contexto de negocio y acción de remediación (`reports/resumen_incidentes.json` y `output/reporte_soc_incidentes.html`).

---

## 3. Marco MITRE ATT&CK

**MITRE ATT&CK** es una base de conocimiento estándar de la industria que clasifica cómo operan los adversarios:

- **Táctica (el *por qué*):** el objetivo del atacante (por ejemplo, *Credential Access*, *Initial Access*, *Reconnaissance*, *Collection*).
- **Técnica (el *cómo*):** el método empleado para lograr esa táctica.

En este proyecto mapeamos las detecciones a 4 técnicas de alto nivel:

- **`T1110` — Brute Force (*Credential Access*):** intentos repetidos de autenticación para obtener acceso a cuentas.
- **`T1190` — Exploit Public-Facing Application (*Initial Access*):** intentos de explotar vulnerabilidades en aplicaciones expuestas (SQLi, XSS, Path Traversal).
- **`T1595` — Active Scanning (*Reconnaissance*):** sondeo activo de rutas, paneles o archivos de configuración expuestos.
- **`T1530` — Data from Cloud Storage / Sensitive API (*Collection*):** extracción masiva o inusual de datos desde repositorios o endpoints de exportación.

---

## 4. Detección Basada en Firmas vs. Comportamiento

| Tipo | Cómo funciona | Ejemplo en el proyecto | Fortalezas y límites |
| :--- | :--- | :--- | :--- |
| **Basada en firmas** | Busca patrones literales o expresiones regulares conocidas. | `SQLI_PATTERN` (`UNION SELECT`, `' OR 1=1`) y `XSS_PATH_TRAVERSAL_PATTERN` (`<script>`, `../`). | Muy rápida y precisa para ataques conocidos; puede evadirse con ofuscación si no se normaliza la entrada (por eso usamos `urllib.parse.unquote`). |
| **Basada en comportamiento** | Evalúa frecuencia, volumen o secuencia temporal de eventos. | Ventana deslizante de 5 min con `>= 20` errores `401` seguidos de `200 OK`, o `> 50 MB` en 10 min en `/api/export`. | Detecta abuso de credenciales válidas o exfiltración sin necesidad de firmas; requiere calibrar umbrales para evitar ruido. |

---

## 5. Seguridad en Expresiones Regulares (Regex)

En herramientas de seguridad que procesan texto no confiable (como logs de Internet), las expresiones regulares mal diseñadas pueden provocar **ReDoS** (*Regular Expression Denial of Service*) por *catastrophic backtracking*.

Buenas prácticas aplicadas en `src/detector.py`:
- **Precompilar con `re.compile()`** al cargar el módulo en lugar de recompilar en cada línea.
- **Evitar cuantificadores anidados ambiguos** (como `(a+)+` o `.*.*`).
- **Anclar el inicio** (`^`) en `LOG_PATTERN` y usar clases de caracteres acotadas (`\S+`, `\d{3}`, `[^"]+`).
- **Escapar la salida HTML** con `html.escape()` en `src/html_report.py` para evitar que un payload malicioso en un log (como `<script>alert(1)</script>`) se ejecute al abrir el reporte SOC en el navegador (prevención de *Stored XSS* en el propio panel del analista).

---

## 6. Falsos Positivos y Triaje en un SOC

Un **falso positivo** ocurre cuando una regla dispara una alerta sobre actividad legítima (por ejemplo, un usuario que olvidó su contraseña 5 veces o un reporte mensual legítimo de contabilidad).

Cómo reducimos falsos positivos en este proyecto:
- **Umbrales razonables por ventana de tiempo:** un error `401` o `404` aislado es tráfico normal (el generador incluye ~2% de errores benignos); la alerta solo se dispara ante ráfagas sostenidas.
- **Correlación de contexto:** distinguir entre fuerza bruta fallida (`ALTA`) y fuerza bruta seguida de `200 OK` (`CRÍTICA`), o destacar descargas masivas en horario no laboral.
- **Consultas SQL de Threat Hunting (`sql/consultas_soc.sql`):** permiten al analista investigar rápidamente si una IP tuvo otra actividad antes o después de la alerta.

---

## 7. 9 Preguntas Frecuentes de Entrevista (SOC / Blue Team)

### 1. ¿Cuál es la diferencia entre un evento, una alerta y un incidente?
- **Evento:** cualquier registro observable en un sistema (una petición HTTP `200` o `401`).
- **Alerta:** notificación generada por una regla cuando uno o más eventos cumplen un criterio sospechoso.
- **Incidente:** alerta confirmada tras el triaje que representa una amenaza real o violación de políticas y requiere contención y remediación.

### 2. ¿Por qué correlacionar `401 Unauthorized` con un `200 OK` posterior es tan importante?
Porque una ráfaga de `401` por sí sola indica un intento bloqueado (`ALTA`), pero si la misma IP obtiene un `200 OK` minutos después, existe alta probabilidad de **compromiso de cuenta** (`CRÍTICA`), lo que exige acción inmediata (revocar sesión, bloquear IP, forzar cambio de clave).

### 3. ¿Por qué decodificaste las URLs con `urllib.parse.unquote` antes de evaluar las firmas de SQLi y Path Traversal?
Porque los atacantes suelen codificar caracteres especiales en formato URL (`%27` para `'`, `%2e%2e%2f` para `../`, `%3Cscript%3E` para `<script>`). Sin decodificación previa, una firma simple no detectaría intentos codificados.

### 4. ¿Cómo manejarías falsos positivos si la regla de exfiltración (`> 50 MB`) alertara sobre un proceso nocturno legítimo de BI?
Verificaría primero con el dueño del servicio la identidad (`usuario`), IP de origen y horario programado. Si es legítimo, crearía una **excepción controlada (allowlist)** específica para esa cuenta de servicio + IP + ventana horaria, manteniendo el monitoreo si cambia de IP o excede su línea base habitual.

### 5. ¿Por qué usar SQLite además de procesar los logs en memoria con Python?
SQLite permite persistir los eventos normalizados con índices (`ip`, `status`, `hora`) y ejecutar **consultas ad-hoc de Threat Hunting** (`sql/consultas_soc.sql`) sin reprocesar el archivo crudo cada vez, replicando cómo un analista consulta un SIEM con SQL/KQL/SPL.

### 6. ¿Qué limitaciones tiene analizar únicamente logs del API Gateway / servidor web?
Los logs HTTP muestran el perímetro (peticiones, códigos de respuesta y bytes), pero no dan visibilidad interna sobre ejecución de procesos en el servidor, consultas ejecutadas en la base de datos o movimiento lateral en la red. En producción se correlacionan con logs de autenticación, EDR, WAF y base de datos.

### 7. ¿Por qué usaste rangos IP RFC 5737 en el generador de logs?
Los bloques `192.0.2.0/24`, `198.51.100.0/24` y `203.0.113.0/24` están reservados por la IETF específicamente para documentación y pruebas. Garantizan que ninguna IP del proyecto pertenezca a personas u organizaciones reales.

### 8. ¿Qué riesgo de seguridad mitigaste al generar el reporte HTML del SOC?
El riesgo de **XSS en el propio reporte del analista**. Como el campo `evidencia` muestra rutas capturadas directamente de los logs (incluyendo payloads como `<script>alert(1)</script>`), escapamos todos los valores dinámicos con `html.escape()` antes de insertarlos en el HTML.

### 9. ¿Cómo escalarías este proyecto si pasaras de 15,000 líneas a millones de eventos por hora?
Pasaría de lectura en bloque a procesamiento en *streaming* (por ejemplo, Filebeat/Vector -> Kafka), almacenaría los eventos en un motor columnar o buscador distribuido (Elasticsearch/OpenSearch o ClickHouse) y expresaría las reglas en formato estándar como **Sigma** para portarlas a cualquier SIEM.
