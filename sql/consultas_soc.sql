-- ============================================================================
-- Consultas SQL reutilizables para Threat Hunting en SOC
-- Base de datos: output/soc_logs.db (tabla: eventos_log)
-- ============================================================================

-- 1. Top 10 IPs con mayor volumen de errores HTTP (4xx y 5xx)
SELECT
    ip,
    COUNT(*) AS total_errores,
    SUM(CASE WHEN status = 401 THEN 1 ELSE 0 END) AS errores_401,
    SUM(CASE WHEN status = 403 THEN 1 ELSE 0 END) AS errores_403,
    SUM(CASE WHEN status = 404 THEN 1 ELSE 0 END) AS errores_404,
    SUM(CASE WHEN status >= 500 THEN 1 ELSE 0 END) AS errores_5xx
FROM eventos_log
WHERE status >= 400
GROUP BY ip
ORDER BY total_errores DESC
LIMIT 10;

-- 2. Correlación de posible compromiso: IPs con múltiples 401 seguidos de 200 OK
--    en el endpoint de autenticación (/api/auth/login)
WITH fallos_auth AS (
    SELECT
        ip,
        COUNT(*) AS intentos_fallidos,
        MIN(timestamp_iso) AS primer_fallo,
        MAX(timestamp_iso) AS ultimo_fallo
    FROM eventos_log
    WHERE ruta LIKE '/api/auth/login%'
      AND status = 401
    GROUP BY ip
    HAVING COUNT(*) >= 20
),
exitos_auth AS (
    SELECT
        ip,
        usuario,
        MIN(timestamp_iso) AS primer_exito
    FROM eventos_log
    WHERE ruta LIKE '/api/auth/login%'
      AND status = 200
    GROUP BY ip, usuario
)
SELECT
    f.ip,
    f.intentos_fallidos,
    f.primer_fallo,
    f.ultimo_fallo,
    e.usuario AS usuario_comprometido,
    e.primer_exito
FROM fallos_auth f
LEFT JOIN exitos_auth e
    ON f.ip = e.ip
   AND e.primer_exito >= f.primer_fallo
ORDER BY f.intentos_fallidos DESC;

-- 3. Picos de errores 404 por IP (detección de escaneo / enumeración)
SELECT
    ip,
    COUNT(*) AS total_404,
    COUNT(DISTINCT ruta) AS rutas_unicas_404,
    MIN(timestamp_iso) AS inicio,
    MAX(timestamp_iso) AS fin
FROM eventos_log
WHERE status = 404
GROUP BY ip
HAVING COUNT(*) >= 20
ORDER BY total_404 DESC;

-- 4. Exfiltración potencial: transferencia acumulada en /api/export (en MB)
SELECT
    ip,
    usuario,
    COUNT(*) AS peticiones_export,
    ROUND(SUM(bytes_enviados) / 1048576.0, 2) AS total_mb,
    MIN(timestamp_iso) AS inicio,
    MAX(timestamp_iso) AS fin
FROM eventos_log
WHERE ruta LIKE '/api/export%'
  AND status = 200
GROUP BY ip, usuario
HAVING SUM(bytes_enviados) > 52428800
ORDER BY total_mb DESC;

-- 5. Distribución horaria de tráfico y tasa de error por hora
SELECT
    hora,
    COUNT(*) AS total_peticiones,
    SUM(CASE WHEN status >= 400 THEN 1 ELSE 0 END) AS peticiones_error,
    ROUND(100.0 * SUM(CASE WHEN status >= 400 THEN 1 ELSE 0 END) / COUNT(*), 2) AS porcentaje_error
FROM eventos_log
GROUP BY hora
ORDER BY hora ASC;
