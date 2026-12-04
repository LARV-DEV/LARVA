-- Migration 0008: Seed task categories and templates aligned with RedTeam-Tools, BlueTeam-Tools & Bug Bounty
-- Categories provide high-level taxonomy for security tasks.
-- Templates provide pre-populated goals and descriptions for operators.

-- 1. Insert Categories
INSERT INTO task_categories (name, nkey)
VALUES
    ('Reconnaissance & OSINT', 'reconnaissance & osint'),
    ('Web & API Security', 'web & api security'),
    ('Content Discovery & Fuzzing', 'content discovery & fuzzing'),
    ('Initial Access & External Posture', 'initial access & external posture'),
    ('Privilege Escalation & Post-Exploitation', 'privilege escalation & post-exploitation'),
    ('Active Directory & Identity', 'active directory & identity'),
    ('Blue Team & Hardening', 'blue team & hardening'),
    ('Bug Bounty & Vulnerability Disclosure', 'bug bounty & vulnerability disclosure'),
    ('Burp Suite Traffic Review', 'burp suite traffic review'),
    ('Cloud & Infrastructure Security', 'cloud & infrastructure security'),
    ('Detection Engineering & SIEM', 'detection engineering & siem')
ON CONFLICT (nkey) DO NOTHING;

-- 2. Insert Templates
INSERT INTO task_templates (name, nkey, description, goal, category_id, intercept_rules)
VALUES
(
    'External Attack Surface & OSINT Mapping',
    'external attack surface & osint mapping',
    'Reconocimiento y mapeo pasivo/activo del perímetro exterior, subdominios, certificados TLS, tecnologías web y buckets cloud autorizados.',
    'Descubrir subdominios expuestos, registros DNS, activos cloud públicos, frameworks web y posibles fugas de secretos sin realizar pruebas intrusivas.',
    (SELECT id FROM task_categories WHERE nkey = 'reconnaissance & osint'),
    '[]'::jsonb
),
(
    'OWASP Top 10 Web & API Audit',
    'owasp top 10 web & api audit',
    'Auditoría integral de seguridad en aplicaciones web y servicios API REST/GraphQL según el marco OWASP.',
    'Identificar control de acceso roto a nivel de objeto (BOLA/IDOR), fallos de autenticación, vectores de inyección, SSRF (Server-Side Request Forgery) y exposición de datos sensibles.',
    (SELECT id FROM task_categories WHERE nkey = 'web & api security'),
    '[]'::jsonb
),
(
    'Burp Suite Traffic Deep Analysis',
    'burp suite traffic deep analysis',
    'Análisis asistido por IA del historial de tráfico HTTP/HTTPS capturado o ingestado desde Burp Suite.',
    'Inspeccionar peticiones y respuestas registradas para detectar fallos lógicos, parámetros ocultos, inconsistencias de autorización, debilidades en tokens y vectores de escalada de privilegios.',
    (SELECT id FROM task_categories WHERE nkey = 'burp suite traffic review'),
    '[]'::jsonb
),
(
    'Content & Endpoint Parameter Discovery',
    'content & endpoint parameter discovery',
    'Búsqueda sistemática de rutas, directorios ocultos, backups y parámetros no documentados.',
    'Enumerar rutas no enlazadas, endpoints administrativos, archivos de respaldo, fugas de configuración y parámetros ocultos usando fuzzing con diccionarios y análisis diferencial de respuestas.',
    (SELECT id FROM task_categories WHERE nkey = 'content discovery & fuzzing'),
    '[]'::jsonb
),
(
    'Host Privilege & Misconfiguration Audit',
    'host privilege & misconfiguration audit',
    'Auditoría de seguridad y postura de permisos en sistemas Linux y Windows autorizados.',
    'Analizar configuraciones de host para identificar rutas de escalada de privilegios incluyendo binarios SUID, rutas de servicio sin comillas, permisos sudo excesivos, servicios locales vulnerables y capabilities mal configuradas.',
    (SELECT id FROM task_categories WHERE nkey = 'privilege escalation & post-exploitation'),
    '[]'::jsonb
),
(
    'Active Directory Identity & Trust Review',
    'active directory identity & trust review',
    'Evaluación de seguridad en entornos de Directorio Activo, relaciones de confianza y control de acceso.',
    'Evaluar la postura de seguridad de Active Directory, privilegios de usuarios de dominio, configuraciones Kerberos (exposición a AS-REP / Kerberoasting), malas configuraciones LDAP y rutas de delegación de privilegios.',
    (SELECT id FROM task_categories WHERE nkey = 'active directory & identity'),
    '[]'::jsonb
),
(
    'Blue Team Telemetry & Hardening Verification',
    'blue team telemetry & hardening verification',
    'Evaluación de postura defensiva, verificación de alertas SIEM/EDR y diseño de reglas de mitigación.',
    'Auditar la generación de logs del sistema, evaluar la cobertura de detección en endpoints, verificar restricciones de ejecución (AppLocker/WDAC) y entregar recomendaciones prácticas de hardening para mitigar brechas.',
    (SELECT id FROM task_categories WHERE nkey = 'blue team & hardening'),
    '[]'::jsonb
),
(
    'Bug Bounty Target Assessment & Reporting',
    'bug bounty target assessment & reporting',
    'Metodología estructurada de cacería de vulnerabilidades con enfoque en impacto de negocio y documentación para programas de recompensa.',
    'Descubrir sistemáticamente vulnerabilidades de alto impacto dentro del alcance del programa, confirmar su reproducibilidad de forma segura, evaluar impacto de negocio, calcular puntuación CVSS y redactar reportes listos para enviar.',
    (SELECT id FROM task_categories WHERE nkey = 'bug bounty & vulnerability disclosure'),
    '[]'::jsonb
),
(
    'Cloud & Container Posture Assessment',
    'cloud & container posture assessment',
    'Evaluación integral de configuraciones en AWS, Azure, GCP, clusters de Kubernetes y entornos de contenedores.',
    'Identificar exposición de servicios de metadatos cloud (IMDSv1), roles IAM permisivos, endpoints de Kubernetes API/Kubelet sin autenticación, escapes de contenedores privilegiados y buckets de almacenamiento públicos.',
    (SELECT id FROM task_categories WHERE nkey = 'cloud & infrastructure security'),
    '[]'::jsonb
),
(
    'Network Protocol & Service Security Review',
    'network protocol & service security review',
    'Auditoría y análisis de postura en protocolos de red internos y perimetrales (SMB, WinRM, LDAP, MSSQL, SSH).',
    'Auditar servicios de red para detectar firma SMB/LDAP deshabilitada, recursos compartidos anónimos o guest, protocolos obsoletos (SMBv1/SSLv3) y exposición de políticas de contraseñas mediante enumeración segura.',
    (SELECT id FROM task_categories WHERE nkey = 'initial access & external posture'),
    '[]'::jsonb
),
(
    'Detection Engineering & Sigma Rule Generation',
    'detection engineering & sigma rule generation',
    'Traducción de vectores de ataque y vulnerabilidades identificadas en reglas de detección SIEM (Sigma), YARA y Suricata.',
    'Analizar hallazgos o técnicas de ataque descubiertas y generar reglas Sigma listas para producción, firmas de archivos YARA y reglas de detección de intrusos en red para fortalecer al Blue Team.',
    (SELECT id FROM task_categories WHERE nkey = 'detection engineering & siem'),
    '[]'::jsonb
),
(
    'CIS Benchmark & System Hardening Audit',
    'cis benchmark & system hardening audit',
    'Auditoría de cumplimiento de estándares de seguridad (CIS Benchmark, Lynis) y generación de scripts de remediación.',
    'Evaluar líneas base del sistema operativo frente a CIS Benchmark, identificar desviaciones de configuración en SSH/kernel/GPO y generar scripts automatizados de remediación y hardening.',
    (SELECT id FROM task_categories WHERE nkey = 'blue team & hardening'),
    '[]'::jsonb
),
(
    'Nuclei Targeted PoC Vulnerability Verification',
    'nuclei targeted poc vulnerability verification',
    'Verificación estructurada de vulnerabilidades y pruebas de concepto utilizando el motor de Nuclei y su biblioteca de más de 14.000 plantillas.',
    'Ejecutar verificaciones dirigidas con plantillas Nuclei y tasa controlada sobre objetivos autorizados para validar CVEs conocidos, paneles expuestos, malas configuraciones y nuevos fallos, capturando evidencia mediante el proxy.',
    (SELECT id FROM task_categories WHERE nkey = 'web & api security'),
    '[]'::jsonb
)
ON CONFLICT (nkey) DO NOTHING;
