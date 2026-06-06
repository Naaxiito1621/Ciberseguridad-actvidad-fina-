# Actividad Final — Ciberseguridad

## Respuesta Técnica y Legal ante un Incidente de Seguridad en una Infraestructura Crítica Nacional

**Entidad:** IberAgua Digital — Gestión del ciclo del agua (noreste de España)  
**Fecha del incidente:** Domingo, 22:00 h  
**Autor del informe:** Jefe de Respuesta a Incidentes  

---

## Índice

1. [Bloque 1 — Gestión de Incidentes y Forense (UT 1 / UT 7)](#bloque-1--gestión-de-incidentes-y-forense-ut-1--ut-7)
2. [Bloque 2 — Fortificación Perimetral e Inalámbrica (UT 3 / UT 5)](#bloque-2--fortificación-perimetral-e-inalámbrica-ut-3--ut-5)
3. [Bloque 3 — Desarrollo Seguro y Criptografía (UT 6 / UT 2)](#bloque-3--desarrollo-seguro-y-criptografía-ut-6--ut-2)
4. [Bloque 4 — Continuidad y Resiliencia (UT 4)](#bloque-4--continuidad-y-resiliencia-ut-4)
5. [Conclusiones Generales](#conclusiones-generales)
6. [Referencias Normativas y Técnicas](#referencias-normativas-y-técnicas)

---

## Resumen Ejecutivo

El domingo a las 22:00 h, el SOC de IberAgua Digital detectó tres vectores de ataque simultáneos contra la infraestructura de gestión del agua en Zaragoza:

| Vector | Descripción | Severidad |
|--------|-------------|-----------|
| **Manipulación SCADA/PLC** | Datos erráticos en sensores de presión de la planta potabilizadora | **Crítica** |
| **Defacement del portal** | Mensaje hacktivista en el portal de clientes | **Alta** |
| **Exfiltración de datos** | 50 GB extraídos del servidor de facturación a IP extranjera | **Crítica** |

Este informe documenta la respuesta integral: contención forense, rediseño de red, corrección del código vulnerable y plan de recuperación ante desastres.

---

## Bloque 1 — Gestión de Incidentes y Forense (UT 1 / UT 7)

### 1.1. Análisis del Impacto en el Triángulo CIA

El triángulo CIA (Confidencialidad, Integridad y Disponibilidad) ha sido comprometido en sus tres dimensiones:

#### Confidencialidad — Impacto CRÍTICO

| Elemento afectado | Descripción del impacto |
|-------------------|------------------------|
| Datos de facturación | 50 GB exfiltrados a IP extranjera — incluyen nombres, direcciones, IBAN, historial de consumo de clientes |
| Datos personales (RGPD Art. 4.1) | Brecha de datos personales que requiere notificación a la AEPD en ≤ 72 h (Art. 33 RGPD) |
| Posible exposición de credenciales | Las credenciales de acceso VPN y del portal web pueden estar comprometidas |

**Clasificación CVSS v3.1 estimada del vector de exfiltración:** 9.1 (Crítico)  
- Vector de ataque: Red (AV:N)  
- Complejidad: Baja (AC:L)  
- Privilegios requeridos: Ninguno (PR:N)  
- Impacto en confidencialidad: Alto (C:H)

#### Integridad — Impacto CRÍTICO

| Elemento afectado | Descripción del impacto |
|-------------------|------------------------|
| Sensores de presión (PLC) | Datos erráticos → posible manipulación de firmware o inyección de comandos Modbus/TCP en el PLC |
| Portal de clientes | Defacement: contenido legítimo reemplazado por mensaje hacktivista |
| Registros de auditoría | Posible manipulación de logs para ocultar la cadena de ataque |

**Riesgo operativo:** Si los datos de presión son manipulados sin detección, podrían producirse sobrepresiones que dañen la infraestructura física o comprometan la calidad del agua potable → **impacto directo en salud pública**.

#### Disponibilidad — Impacto ALTO

| Elemento afectado | Descripción del impacto |
|-------------------|------------------------|
| Portal de clientes | Fuera de servicio (defacement); los clientes no pueden realizar gestiones |
| Sistema SCADA | Datos no fiables → los operadores no pueden tomar decisiones basadas en telemetría |
| Servidor de facturación | Debe aislarse para análisis forense → parada de facturación |

**Impacto en servicio esencial:** IberAgua Digital es operador de servicio esencial bajo la **Directiva NIS (Directiva 2016/1148)** y el **Real Decreto-ley 12/2018** (transposición española), lo que obliga a notificar al **CSIRT de referencia (CCN-CERT / INCIBE-CERT)** de forma inmediata.

---

### 1.2. Protocolo Forense — Fases de Identificación y Preservación

Se aplica el estándar **ISO/IEC 27037:2012** (Directrices para la identificación, recopilación, adquisición y preservación de evidencia digital).

#### Fase 1 — Identificación de Evidencias

**Objetivo:** Catalogar todas las fuentes de evidencia digital sin alterar su estado.

**Inventario de fuentes de evidencia:**

| ID | Fuente | Tipo | Ubicación | Volatilidad | Prioridad |
|----|--------|------|-----------|-------------|-----------|
| E-01 | Memoria RAM del servidor SCADA | Volátil | Sala de control, rack A3 | Muy alta | **1 — Inmediata** |
| E-02 | Memoria RAM del servidor de facturación | Volátil | CPD principal, rack B1 | Muy alta | **1 — Inmediata** |
| E-03 | Memoria RAM del servidor web (portal) | Volátil | CPD principal, rack B2 | Muy alta | **1 — Inmediata** |
| E-04 | Logs del firewall perimetral | Semi-volátil | Appliance FW-01 | Media | **2 — Alta** |
| E-05 | Logs del concentrador VPN | Semi-volátil | Appliance VPN-01 | Media | **2 — Alta** |
| E-06 | Disco duro del servidor web | No volátil | CPD principal, rack B2 | Baja | **3 — Media** |
| E-07 | Disco duro del servidor de facturación | No volátil | CPD principal, rack B1 | Baja | **3 — Media** |
| E-08 | Firmware/configuración del PLC | No volátil | Planta potabilizadora, armario PLC | Baja | **3 — Media** |
| E-09 | Registros de flujo NetFlow/sFlow | Semi-volátil | Switch core | Media | **2 — Alta** |
| E-10 | Logs del SIEM / sistema de monitorización | Semi-volátil | Servidor SIEM | Media | **2 — Alta** |
| E-11 | Registros DNS internos | Semi-volátil | Servidor DNS | Media | **2 — Alta** |
| E-12 | Capturas de tráfico de red (PCAP) | Volátil (si no se capturan) | TAP de red / port mirroring | Muy alta | **1 — Inmediata** |

> **Orden de adquisición (RFC 3227):** Se sigue el principio de volatilidad — primero la evidencia más volátil (RAM, tráfico de red en curso), después logs, y finalmente medios de almacenamiento persistente.

#### Fase 2 — Preservación y Adquisición

**Procedimiento de adquisición de memoria volátil (E-01, E-02, E-03):**

```
1. Conectar dispositivo USB forense (bloqueador de escritura hardware)
2. Ejecutar herramienta de volcado de RAM:
   - Windows: winpmem_mini_x64.exe → volcado completo a imagen .raw
   - Linux: LiME (Linux Memory Extractor) → volcado a fichero .lime
3. Calcular hash SHA-256 del volcado inmediatamente después de la adquisición
4. Registrar en el acta de cadena de custodia: hora, técnico, hash, herramienta
```

**Procedimiento de adquisición de discos (E-06, E-07):**

```
1. Si el sistema puede mantenerse encendido: adquisición en vivo con FTK Imager
   o dc3dd (copia bit-a-bit) → generar imagen forense .E01 (formato Expert Witness)
2. Si el sistema debe apagarse: extracción física del disco →
   conexión mediante bloqueador de escritura hardware →
   adquisición con dd / dc3dd / FTK Imager
3. Generar doble hash (MD5 + SHA-256) de cada imagen
4. Almacenar la imagen original y una copia verificada en soportes independientes
```

**Procedimiento de captura de tráfico de red (E-12):**

```
1. Activar port mirroring / SPAN en el switch core hacia puerto de captura
2. Iniciar captura con tcpdump o Wireshark en modo promiscuo:
   tcpdump -i eth0 -w /evidencias/captura_$(date +%Y%m%d_%H%M%S).pcap -s 0
3. Filtrar y preservar el tráfico hacia/desde la IP de exfiltración identificada
4. Calcular hash SHA-256 de cada fichero PCAP generado
```

**Procedimiento de adquisición de firmware PLC (E-08):**

```
1. NO reiniciar ni reprogramar el PLC antes de la adquisición
2. Conectar estación de ingeniería al PLC vía cable serie/Ethernet dedicado
3. Realizar lectura completa del programa lógico y configuración (ladder/FBD)
4. Exportar configuración y compararla con la línea base (Golden Image) documentada
5. Calcular hash SHA-256 del volcado y registrar diferencias
```

---

### 1.3. Cadena de Custodia

La cadena de custodia garantiza la **admisibilidad de la evidencia** en un procedimiento judicial conforme al **Art. 588 bis a) de la LECrim** y la doctrina del Tribunal Supremo sobre prueba digital.

#### Modelo de Acta de Cadena de Custodia

```
╔══════════════════════════════════════════════════════════════════════════╗
║                    ACTA DE CADENA DE CUSTODIA                          ║
║                 Caso: INC-2026-0606-IBERAGUA                           ║
╠══════════════════════════════════════════════════════════════════════════╣
║ Evidencia ID:        E-02                                              ║
║ Descripción:         Volcado de memoria RAM — Servidor facturación     ║
║ Tipo:                Imagen forense (.raw)                             ║
║ Tamaño:              64 GB                                             ║
║ Hash SHA-256:        a7f3c9...[valor completo del hash]                ║
║ Hash MD5:            3e4b1a...[valor completo del hash]                ║
║                                                                        ║
║ REGISTRO DE CUSTODIA:                                                  ║
║ ┌────────┬──────────┬───────────────┬─────────────┬──────────────────┐ ║
║ │ Fecha  │ Hora     │ Entregado por │ Recibido por│ Motivo           │ ║
║ ├────────┼──────────┼───────────────┼─────────────┼──────────────────┤ ║
║ │06/06/26│ 22:35    │ Téc. Forense  │ Jefe CSIRT  │ Adquisición      │ ║
║ │06/06/26│ 23:10    │ Jefe CSIRT    │ Analista F. │ Análisis         │ ║
║ │07/06/26│ 08:00    │ Analista F.   │ Custodia    │ Almacenamiento   │ ║
║ └────────┴──────────┴───────────────┴─────────────┴──────────────────┘ ║
║                                                                        ║
║ Herramienta:         winpmem_mini_x64 v3.3                             ║
║ Bloqueador escritura: Tableau T35689iu (S/N: WB-2024-1892)            ║
║ Ubicación custodia:  Cámara acorazada CPD secundario, armario F-03    ║
║                                                                        ║
║ Firma del técnico forense: ________________________                   ║
║ Firma del responsable:     ________________________                   ║
╚══════════════════════════════════════════════════════════════════════════╝
```

#### Principios Aplicados

| Principio | Implementación |
|-----------|---------------|
| **Integridad** | Doble hash (SHA-256 + MD5) calculado en el momento de adquisición y verificado en cada transferencia |
| **Autenticidad** | Acta firmada por el técnico forense habilitado y un testigo; sellado con marca temporal de TSA (RFC 3161) |
| **Trazabilidad** | Registro continuo de cada persona que accede o transporta la evidencia, con hora y motivo |
| **Mínima intervención** | Uso de bloqueadores de escritura hardware; las herramientas forenses se ejecutan desde medios de solo lectura |
| **Documentación fotográfica** | Fotografías del estado físico de los equipos antes de cualquier manipulación, con metadatos EXIF verificados |

#### Obligaciones Legales Activadas

| Obligación | Norma | Plazo | Destinatario |
|------------|-------|-------|--------------|
| Notificación de brecha de datos personales | Art. 33 RGPD / Art. 73 LOPDGDD | ≤ 72 horas | AEPD |
| Notificación a los interesados | Art. 34 RGPD | Sin dilación indebida (alto riesgo) | Clientes afectados |
| Notificación de incidente en servicio esencial | RD-ley 12/2018, Art. 19 | Inmediata | CSIRT de referencia (CCN-CERT) |
| Denuncia penal por acceso ilícito | Art. 197 bis CP + Art. 264 CP (daños informáticos) | Cuanto antes | Fiscalía / Policía Nacional (BIT) |
| Comunicación a la autoridad sectorial | Ley de Aguas (RDL 1/2001) | Según protocolo | Confederación Hidrográfica del Ebro |

---

## Bloque 2 — Fortificación Perimetral e Inalámbrica (UT 3 / UT 5)

### 2.1. Rediseño de Segmentación de Red — Modelo Purdue (IEC 62443)

El modelo Purdue define niveles jerárquicos para separar los entornos de TI (Tecnologías de la Información) y OT (Tecnologías de Operación). Aplicado a IberAgua Digital:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         MODELO PURDUE — IBERAGUA DIGITAL               │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  NIVEL 5 — RED EMPRESARIAL (Enterprise Network)                        │
│  ┌───────────────────────────────────────────────────────────────┐     │
│  │  • ERP / SAP                                                   │     │
│  │  • Portal de clientes (servidor web)                           │     │
│  │  • Servidor de facturación                                     │     │
│  │  • Correo electrónico corporativo                              │     │
│  │  • Estaciones de trabajo administrativas                       │     │
│  └───────────────────────────────────────────────────────────────┘     │
│                          │                                              │
│              ════════════╧════════════                                  │
│              ║   FIREWALL TI/DMZ    ║                                  │
│              ════════════╤════════════                                  │
│                          │                                              │
│  NIVEL 4 — DMZ EMPRESARIAL                                             │
│  ┌───────────────────────────────────────────────────────────────┐     │
│  │  • Servidor web público (reverse proxy / WAF)                  │     │
│  │  • Servidor DNS público                                        │     │
│  │  • Pasarela de correo (MTA relay)                              │     │
│  │  • Servidor de actualizaciones (WSUS/repo)                     │     │
│  └───────────────────────────────────────────────────────────────┘     │
│                          │                                              │
│              ════════════╧════════════                                  │
│              ║  FIREWALL DMZ / IDMZ  ║                                 │
│              ════════════╤════════════                                  │
│                          │                                              │
│  NIVEL 3.5 — IDMZ (Industrial DMZ) ← ZONA CRÍTICA DE SEPARACIÓN      │
│  ┌───────────────────────────────────────────────────────────────┐     │
│  │  • Historian replicado (solo lectura desde OT)                 │     │
│  │  • Servidor de salto (Jump Server) para acceso remoto OT      │     │
│  │  • Data diode / gateway unidireccional (OT → TI)              │     │
│  │  • Antimalware / endpoint OT actualizado                       │     │
│  └───────────────────────────────────────────────────────────────┘     │
│                          │                                              │
│              ════════════╧════════════                                  │
│              ║   FIREWALL OT (L3)    ║                                 │
│              ════════════╤════════════                                  │
│                          │                                              │
│  NIVEL 3 — OPERACIONES DEL SITIO (Site Operations)                     │
│  ┌───────────────────────────────────────────────────────────────┐     │
│  │  • Servidor SCADA / HMI principal                              │     │
│  │  • Historian local (base de datos de proceso)                  │     │
│  │  • Estación de ingeniería                                      │     │
│  └───────────────────────────────────────────────────────────────┘     │
│                          │                                              │
│              ════════════╧════════════                                  │
│              ║  FIREWALL OT (L2/L1)  ║                                 │
│              ════════════╤════════════                                  │
│                          │                                              │
│  NIVEL 2 — CONTROL DE ÁREA                                             │
│  ┌───────────────────────────────────────────────────────────────┐     │
│  │  • Controladores de supervisión (RTU)                          │     │
│  │  • Pantallas HMI locales                                       │     │
│  └───────────────────────────────────────────────────────────────┘     │
│                          │                                              │
│  NIVEL 1 — CONTROL BÁSICO                                              │
│  ┌───────────────────────────────────────────────────────────────┐     │
│  │  • PLCs de presión (los afectados en el incidente)             │     │
│  │  • PLCs de caudal, cloración, pH                               │     │
│  │  • Variadores de frecuencia (bombas)                           │     │
│  └───────────────────────────────────────────────────────────────┘     │
│                          │                                              │
│  NIVEL 0 — PROCESO FÍSICO                                              │
│  ┌───────────────────────────────────────────────────────────────┐     │
│  │  • Sensores de presión, caudal, turbidez, pH, cloro           │     │
│  │  • Actuadores: válvulas, bombas, dosificadores                 │     │
│  └───────────────────────────────────────────────────────────────┘     │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

#### Reglas de Segmentación Clave

| Regla | Implementación |
|-------|---------------|
| **Separación TI/OT** | Firewall de nueva generación (NGFW) con inspección profunda de protocolos industriales (Modbus TCP, OPC UA, DNP3) entre Nivel 4 y Nivel 3.5 |
| **IDMZ obligatoria** | Todo el tráfico entre TI y OT pasa por la IDMZ (Nivel 3.5); **nunca** se permite tráfico directo TI→OT |
| **Data Diode** | Gateway unidireccional desde OT hacia TI para datos del Historian → el tráfico solo puede fluir en una dirección (OT→TI), impidiendo que un atacante en TI alcance la red OT |
| **Microsegmentación OT** | Cada celda de proceso (potabilización, distribución, depuración) en su propia VLAN con ACLs estrictas entre ellas |
| **Restricción de protocolos** | En niveles 0-2 solo se permite tráfico Modbus/TCP, OPC UA y protocolos de instrumentación; todo lo demás se bloquea |
| **Monitorización pasiva OT** | Sonda IDS industrial (ej. Claroty, Nozomi) en modo pasivo (TAP) en los segmentos de nivel 1-2, sin introducir latencia |

#### Corrección de la Vulnerabilidad Detectada

**Hallazgo:** El atacante accedió a la red OT porque no existía separación efectiva entre la red corporativa (donde reside el portal web comprometido) y la red SCADA/PLC. Un diseño plano permitió el movimiento lateral.

**Corrección inmediata:**
1. Aislar físicamente la red OT del segmento TI comprometido (desconexión de cables/puertos del switch core si es necesario como medida de emergencia).
2. Implementar la IDMZ con firewall dedicado ICS (ej. Fortinet FortiGate Rugged, Palo Alto PA-220R).
3. Configurar reglas de firewall de tipo *default deny* — solo se permiten los flujos explícitamente autorizados.

---

### 2.2. Arquitectura de Acceso Remoto Seguro para Técnicos de Mantenimiento

Los técnicos de mantenimiento necesitan acceso remoto a los sistemas OT para tareas de calibración y actualización de firmware, pero el acceso VPN actual carece de protección robusta (probable vector de entrada del atacante).

#### Arquitectura Propuesta

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐     ┌────────────┐
│  Técnico     │     │  Concentrador│     │  Jump Server │     │  PLC /     │
│  remoto      │────▶│  VPN IPsec   │────▶│  (IDMZ)      │────▶│  SCADA     │
│  (portátil   │     │  IKEv2       │     │  Sesión       │     │  (Nivel    │
│   corporativo│     │              │     │  grabada      │     │   1-2)     │
│   con MDM)   │     │              │     │  (PAM)        │     │            │
└──────────────┘     └──────────────┘     └──────────────┘     └────────────┘
       │                    │                     │
       ▼                    ▼                     ▼
  Certificado X.509    Autenticación          Acceso limitado
  + MFA (TOTP/FIDO2)  RADIUS → AD            por ventana horaria
  + verificación       con políticas          y rol del técnico
    de postura (NAC)   802.1X EAP-TLS
```

#### Componentes de Autenticación Empresarial

| Componente | Tecnología | Función |
|------------|-----------|---------|
| **Autenticación primaria** | Certificados X.509 cliente (PKI corporativa) | Identidad fuerte del técnico — el certificado se almacena en token hardware (YubiKey) o TPM del portátil |
| **Segundo factor (MFA)** | FIDO2/WebAuthn o TOTP (RFC 6238) | Protección contra robo de credenciales; FIDO2 preferido por ser resistente a phishing |
| **Protocolo de autenticación** | EAP-TLS (IEEE 802.1X) | Autenticación mutua: tanto el servidor VPN como el técnico presentan certificado |
| **Servidor RADIUS** | FreeRADIUS o Microsoft NPS | Backend de autenticación centralizado vinculado a Active Directory |
| **NAC (Network Access Control)** | Cisco ISE o FortiNAC | Verificación de postura del dispositivo: antivirus actualizado, parches al día, cifrado de disco activo, MDM activo |
| **PAM (Privileged Access Mgmt)** | CyberArk o Wallix | Gestión de sesiones privilegiadas: grabación de sesión, credenciales rotadas, acceso just-in-time |
| **MDM (Mobile Device Mgmt)** | Microsoft Intune o VMware Workspace ONE | Control del dispositivo del técnico: cifrado obligatorio (BitLocker/FileVault), borrado remoto, restricción de apps |

#### Políticas de Acceso Remoto

| Política | Descripción |
|----------|-------------|
| **Ventana horaria** | Acceso solo durante horas de mantenimiento programado (ej. L-V 08:00-20:00), salvo emergencias aprobadas por el jefe de planta |
| **Principio de mínimo privilegio** | Cada técnico solo accede a los PLCs/sistemas de su área de competencia (ej. técnico de cloración no accede a PLCs de presión) |
| **Duración máxima de sesión** | 4 horas; reconexión requiere nueva autenticación MFA |
| **Grabación completa** | Toda sesión remota se graba (vídeo + keylog) y se almacena 12 meses para auditoría |
| **Aprobación dual** | Accesos fuera de horario requieren aprobación del jefe de planta Y del responsable de seguridad |
| **Kill switch** | Capacidad de cortar todas las sesiones remotas en < 30 segundos desde la consola SOC |

#### Protocolo WPA3-Enterprise para Red Inalámbrica de Planta

Para los técnicos que requieren conectividad Wi-Fi en planta (tabletas de mantenimiento, dispositivos IoT industriales):

| Parámetro | Configuración |
|-----------|--------------|
| **Estándar** | IEEE 802.11ac/ax (Wi-Fi 5/6) |
| **Autenticación** | WPA3-Enterprise (192-bit mode / CNSA suite) |
| **Protocolo EAP** | EAP-TLS con certificados de cliente (PKI corporativa) |
| **Servidor RADIUS** | Mismo servidor que la VPN — autenticación centralizada |
| **Segmentación** | VLAN dedicada para tráfico inalámbrico OT, aislada de la VLAN Wi-Fi corporativa |
| **SSID** | Oculto (no broadcast); conexión por perfil MDM preconfigurado |
| **Protección de tramas de gestión** | PMF (Protected Management Frames) obligatorio — previene ataques de deauthenticación |
| **Cifrado** | AES-256-GCMP (modo 192-bit de WPA3) |
| **Detección de AP falsos** | WIDS/WIPS integrado en los APs (ej. Aruba / Cisco) |

---

## Bloque 3 — Desarrollo Seguro y Criptografía (UT 6 / UT 2)

### 3.1. Identificación de la Vulnerabilidad OWASP

#### Diagnóstico

El portal de clientes de IberAgua Digital fue comprometido mediante **Inyección SQL (SQLi)**, clasificada como **A03:2021 – Injection** en el OWASP Top 10 (2021).

**Evidencia:** El defacement y la exfiltración de 50 GB del servidor de facturación indican que el atacante:

1. Inyectó código SQL malicioso a través de un campo de entrada del portal web (probablemente el formulario de login o de consulta de facturas).
2. Escaló privilegios dentro de la base de datos hasta obtener acceso de lectura a las tablas de facturación y datos personales.
3. Utilizó técnicas de exfiltración basada en SQL (ej. `INTO OUTFILE`, `LOAD_FILE()`, o exfiltración fuera de banda vía DNS) para extraer los 50 GB.
4. Modificó el contenido de la tabla que renderiza la página principal del portal para insertar el mensaje hacktivista (defacement persistente vía base de datos).

#### Análisis Técnico de la Vulnerabilidad

**Código vulnerable (ejemplo representativo PHP):**

```php
// ❌ VULNERABLE — Concatenación directa de entrada del usuario en la consulta SQL
$usuario = $_POST['usuario'];
$password = $_POST['password'];

$query = "SELECT * FROM clientes WHERE usuario = '" . $usuario . 
         "' AND password = '" . $password . "'";
$result = mysqli_query($conexion, $query);
```

**Vector de ataque:**

```
Campo usuario: ' OR '1'='1' --
Campo password: [cualquier valor]

Consulta resultante:
SELECT * FROM clientes WHERE usuario = '' OR '1'='1' --' AND password = '...'
→ Devuelve TODOS los registros de la tabla clientes
```

**Ataques avanzados posibles con esta vulnerabilidad:**

| Técnica | Resultado |
|---------|-----------|
| `UNION SELECT` | Lectura de tablas arbitrarias (facturación, datos personales) |
| `INTO OUTFILE` | Escritura de archivos en el servidor (webshell) |
| `LOAD_FILE()` | Lectura de archivos del sistema operativo (`/etc/passwd`, configuración) |
| Blind SQLi + DNS exfiltration | Exfiltración de datos sin necesidad de ver la respuesta HTTP |
| Stacked queries | Ejecución de `INSERT/UPDATE/DELETE` → defacement de la BBDD |

**Clasificación OWASP:**

| Atributo | Valor |
|----------|-------|
| **OWASP Top 10** | A03:2021 – Injection |
| **CWE** | CWE-89: Improper Neutralization of Special Elements used in an SQL Command |
| **CVSS v3.1** | 9.8 (Crítico) — AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| **ASVS Nivel** | L1, Req. 5.3.4 — Verificar que la aplicación utiliza consultas parametrizadas |

---

### 3.2. Solución Técnica — Consultas Parametrizadas

**Código corregido (PHP con MySQLi — Prepared Statements):**

```php
// ✅ SEGURO — Consultas parametrizadas con prepared statements
$usuario = $_POST['usuario'];
$password = $_POST['password'];

// 1. Preparar la consulta con placeholders (?)
$stmt = $conexion->prepare(
    "SELECT id, usuario, nombre, email FROM clientes WHERE usuario = ? AND password_hash = ?"
);

// 2. Vincular parámetros con tipo (s = string, i = integer, d = double, b = blob)
$password_hash = password_verify($password, $stored_hash); // verificación con bcrypt
$stmt->bind_param("ss", $usuario, $password_hash_value);

// 3. Ejecutar la consulta — la entrada del usuario NUNCA se interpreta como SQL
$stmt->execute();

// 4. Obtener resultados de forma segura
$result = $stmt->get_result();
```

**¿Por qué funciona?** Los prepared statements separan el **código SQL** de los **datos**. El motor de base de datos compila primero la estructura de la consulta y después inserta los parámetros como datos literales — por tanto, caracteres como `'`, `--`, `;` se tratan como texto, nunca como sintaxis SQL.

#### Medidas Complementarias de Desarrollo Seguro (Defensa en Profundidad)

| Capa | Medida | Implementación |
|------|--------|---------------|
| **Validación de entrada** | Whitelist de caracteres permitidos | Expresiones regulares: `/^[a-zA-Z0-9_]{3,30}$/` para usuario |
| **Codificación de salida** | Escapado contextual (HTML, JS, URL) | `htmlspecialchars($dato, ENT_QUOTES, 'UTF-8')` para prevenir XSS |
| **ORM / Query Builder** | Abstracción de acceso a datos | Uso de PDO o frameworks con ORM (Doctrine, Eloquent) que parametrizan por defecto |
| **Principio de mínimo privilegio en BBDD** | Usuario de aplicación con permisos limitados | `GRANT SELECT, INSERT, UPDATE ON facturacion.* TO 'app_web'@'localhost'` — sin `FILE`, `DROP`, `GRANT` |
| **WAF (Web Application Firewall)** | Filtrado a nivel HTTP | ModSecurity con CRS (Core Rule Set) de OWASP — detección de patrones SQLi conocidos |
| **SAST en CI/CD** | Análisis estático del código fuente | SonarQube, Semgrep o Checkmarx integrado en el pipeline — detecta concatenaciones SQL en cada commit |
| **DAST periódico** | Escaneo dinámico en entorno pre-producción | OWASP ZAP o Burp Suite en modo automatizado, programado semanalmente |
| **Gestión de contraseñas** | Hash robusto, nunca texto plano | bcrypt (cost factor ≥ 12) o Argon2id; **nunca** MD5/SHA-1 |

#### Integración en el S-SDLC (Secure Software Development Lifecycle)

```
┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐
│REQUISITOS│──▶│  DISEÑO  │──▶│DESARROLLO│──▶│ PRUEBAS  │──▶│DESPLIEGUE│
│          │   │          │   │          │   │          │   │          │
│• Req. de │   │• Modelo  │   │• Prepared│   │• SAST    │   │• WAF     │
│  seguridad   │  amenazas│   │  Statmts │   │• DAST    │   │• Monit.  │
│• ASVS L2 │   │  (STRIDE)│   │• Code    │   │• Pentest │   │• SIEM    │
│• Casos de│   │• Cripto  │   │  review  │   │• SCA     │   │• Parches │
│  abuso   │   │  diseño  │   │• Linter  │   │          │   │  auto    │
└──────────┘   └──────────┘   └──────────┘   └──────────┘   └──────────┘
                                    ▲
                                    │
                            "Shift Left"
                    (detectar vulnerabilidades 
                     lo antes posible)
```

---

### 3.3. Blindaje Criptográfico de Datos Sensibles

#### Cifrado de Datos en Reposo (Data at Rest)

| Dato | Algoritmo | Implementación |
|------|-----------|---------------|
| **Base de datos de facturación** | AES-256-GCM (cifrado autenticado) | TDE (Transparent Data Encryption) a nivel de motor de BBDD (MySQL Enterprise / MariaDB cifrado de tablespace) |
| **Datos personales en campos individuales** | AES-256-GCM | Cifrado a nivel de aplicación (column-level encryption) para campos PII: nombre, dirección, IBAN |
| **Contraseñas de usuarios** | Argon2id (función de derivación de clave) | Hash con sal aleatoria de 16 bytes, factor de memoria ≥ 64 MB, iteraciones ≥ 3 |
| **Backups** | AES-256-CBC + HMAC-SHA-256 (Encrypt-then-MAC) | Cifrado de backups antes de su transferencia al sitio remoto |
| **Discos del servidor** | AES-256-XTS | LUKS (Linux) o BitLocker (Windows) — cifrado completo de disco |

#### Cifrado de Datos en Tránsito (Data in Transit)

| Comunicación | Protocolo | Configuración |
|-------------|-----------|---------------|
| Portal web ↔ Cliente | TLS 1.3 | Cipher suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256; certificado EV firmado por CA pública; HSTS activado |
| Servidor web ↔ BBDD | TLS 1.2/1.3 | Certificados mutuos (mTLS) entre la aplicación y el motor de BBDD |
| VPN técnicos | IPsec IKEv2 | Cifrado: AES-256-GCM; Integridad: SHA-384; DH Group: 20 (NIST P-384) o 21 (NIST P-521) |
| Replicación BBDD | TLS 1.3 | Canal cifrado entre el servidor primario y las réplicas |
| Comunicación SCADA (futura) | OPC UA con Security Mode: SignAndEncrypt | Certificados X.509 para cada endpoint OPC UA; política Basic256Sha256 mínimo |

#### Gestión de Claves (PKI)

```
┌─────────────────────────────────────────────────────┐
│              PKI CORPORATIVA IBERAGUA                │
├─────────────────────────────────────────────────────┤
│                                                     │
│  Root CA (Offline)                                  │
│  ├── Algoritmo: RSA 4096 bits (o ECDSA P-384)      │
│  ├── Validez: 20 años                              │
│  ├── Almacenamiento: HSM (Hardware Security Module) │
│  ├── Ubicación: Cámara acorazada (air-gapped)      │
│  │                                                  │
│  ├── Subordinate CA — Servidores                    │
│  │   ├── Validez: 5 años                           │
│  │   ├── Emite: certificados TLS para servidores   │
│  │   └── CRL/OCSP: actualización cada 24h          │
│  │                                                  │
│  ├── Subordinate CA — Usuarios/VPN                  │
│  │   ├── Validez: 5 años                           │
│  │   ├── Emite: certificados cliente (EAP-TLS)     │
│  │   └── Revocación: inmediata ante baja/incidente │
│  │                                                  │
│  └── Subordinate CA — Dispositivos OT               │
│      ├── Validez: 5 años                           │
│      ├── Emite: certificados para OPC UA endpoints │
│      └── Rotación: automatizada vía EST (RFC 7030) │
│                                                     │
└─────────────────────────────────────────────────────┘
```

#### Firma Digital e Integridad

| Uso | Algoritmo | Propósito |
|-----|-----------|-----------|
| Firma de logs de auditoría | ECDSA P-256 + SHA-256 | Garantizar no repudio e integridad de los registros de auditoría |
| Firma de firmware PLC | RSA-2048 + SHA-256 | Verificar que solo firmware autorizado se carga en los PLCs (Secure Boot) |
| Firma de backups | ECDSA P-384 + SHA-384 | Verificar integridad de los backups antes de restaurar |
| Sellado temporal (TSA) | RFC 3161 con SHA-256 | Marca temporal confiable para evidencias forenses y logs |

---

## Bloque 4 — Continuidad y Resiliencia (UT 4)

### 4.1. Definición de Métricas RTO y RPO — Sistema de Control de Presión

#### Análisis de Impacto en el Negocio (BIA) — Sistema de Presión

| Parámetro | Valor | Justificación |
|-----------|-------|---------------|
| **Proceso** | Control de presión en la red de distribución de agua potable |
| **Clasificación** | **Misión crítica** — afecta directamente a la salud pública y al suministro |
| **Impacto de parada > 1 h** | Riesgo de sobrepresión → rotura de tuberías; o caída de presión → desabastecimiento de zonas elevadas; posible contaminación por retrosifón |
| **Impacto de parada > 6 h** | Corte de suministro a la ciudad; activación del plan municipal de emergencia; responsabilidad administrativa y posible sanción |
| **Impacto de pérdida de datos > 15 min** | Pérdida de telemetría → decisiones manuales de los operadores sin datos fiables; riesgo de error humano |
| **Coste estimado por hora de inactividad** | Alto (penalizaciones regulatorias + daño reputacional + riesgo sanitario) |

#### Métricas Definidas

```
┌─────────────────────────────────────────────────────────────────────┐
│                                                                     │
│   RTO (Recovery Time Objective) = 2 HORAS                          │
│   ════════════════════════════════════════                          │
│   Tiempo máximo tolerable desde que el sistema de control de        │
│   presión falla hasta que se restaura la operación normal.          │
│                                                                     │
│   Justificación:                                                    │
│   • La red de distribución tiene capacidad de inercia hidráulica   │
│     de ~2-3 h antes de que la presión caiga por debajo del mínimo  │
│     regulatorio (1.5 bar en acometida).                            │
│   • 2 h permiten activar el plan de contingencia sin necesidad     │
│     de alertar a la población.                                      │
│   • Alineado con el objetivo del caso: restaurar antes del         │
│     amanecer (~8 h disponibles desde las 22:00).                   │
│                                                                     │
│   RPO (Recovery Point Objective) = 5 MINUTOS                       │
│   ═══════════════════════════════════════════                       │
│   Cantidad máxima de datos de telemetría que se puede perder.       │
│                                                                     │
│   Justificación:                                                    │
│   • Los PLCs envían lecturas cada 1-5 segundos.                    │
│   • Una pérdida de > 5 min de datos implica un vacío operativo     │
│     inaceptable para los algoritmos de control PID de presión.      │
│   • 5 min es alcanzable con replicación síncrona del Historian     │
│     a un sitio secundario.                                          │
│                                                                     │
│   MTPD (Maximum Tolerable Period of Disruption) = 6 HORAS         │
│   ══════════════════════════════════════════════════════════         │
│   Si el sistema no se restaura en 6 h, se activa el protocolo      │
│   de emergencia municipal y la gestión manual del suministro.       │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

#### Métricas para Otros Sistemas Afectados (Comparativa)

| Sistema | RTO | RPO | Prioridad de recuperación |
|---------|-----|-----|--------------------------|
| Control de presión (SCADA/PLC) | **2 h** | **5 min** | **1 — Crítica** |
| Sistema SCADA completo (HMI, Historian) | 4 h | 15 min | **2 — Alta** |
| Servidor de facturación | 24 h | 4 h | 3 — Media |
| Portal de clientes | 12 h | 1 h | 3 — Media |
| Correo electrónico corporativo | 48 h | 24 h | 4 — Baja |

---

### 4.2. Estrategia de Backup 3-2-1 para Fallo Total del CPD

La regla **3-2-1** establece:
- **3** copias de cada dato (1 original + 2 backups)
- **2** tipos de soporte/medio diferentes
- **1** copia fuera del sitio principal (offsite)

#### Diseño de la Estrategia

```
┌─────────────────────────────────────────────────────────────────────────┐
│                  ESTRATEGIA DE BACKUP 3-2-1 — IBERAGUA DIGITAL        │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  COPIA 1 — PRODUCCIÓN (CPD Principal, Zaragoza)                        │
│  ┌───────────────────────────────────────────────────────────────┐     │
│  │  • Almacenamiento: SAN con RAID 6 (doble paridad)             │     │
│  │  • Historian SCADA: base de datos en tiempo real               │     │
│  │  • Servidor de facturación: MySQL con replicación síncrona     │     │
│  │  • Portal web: archivos + BBDD                                 │     │
│  │  • Snapshots de VM: cada 4 horas (VMware/Hyper-V)              │     │
│  │  • Cifrado: AES-256-XTS (cifrado de disco completo)            │     │
│  └───────────────────────────────────────────────────────────────┘     │
│         │                                          │                    │
│         ▼ Replicación síncrona (< 5 min RPO)       ▼ Backup incremental│
│                                                      diario             │
│  COPIA 2 — CPD SECUNDARIO (Huesca, ~75 km)         COPIA 2-BIS        │
│  ┌─────────────────────────────────────────┐  ┌─────────────────────┐  │
│  │  Medio: SAN independiente (RAID 6)       │  │  Medio: NAS local   │  │
│  │  (diferente tipo de controladora/vendor) │  │  con discos SATA    │  │
│  │                                          │  │  enterprise         │  │
│  │  • Réplica síncrona del Historian         │  │                     │  │
│  │  • Réplica MySQL (semi-síncrona)          │  │  • Backup full      │  │
│  │  • VM réplicas en standby (failover)      │  │    semanal          │  │
│  │  • Conectividad: enlace dedicado MPLS     │  │  • Incrementales    │  │
│  │    redundante (2x 10 Gbps)                │  │    diarios          │  │
│  │  • Cifrado: AES-256-XTS                   │  │  • Retención: 90 d  │  │
│  │  • Capacidad de asumir operación           │  │  • Cifrado AES-256 │  │
│  │    completa en < 2 h (RTO)                │  │                     │  │
│  └─────────────────────────────────────────┘  └─────────────────────┘  │
│         │                                                               │
│         ▼ Backup asíncrono cifrado (cada 6 h)                          │
│                                                                         │
│  COPIA 3 — OFFSITE (Cloud privado / proveedor de custodia)             │
│  ┌───────────────────────────────────────────────────────────────┐     │
│  │  Medio: Object Storage en cloud soberano (ej. OVHcloud ES,    │     │
│  │         Telefónica Cloud, o servicio con CPD en territorio     │     │
│  │         español/UE — cumplimiento RGPD Art. 44+)              │     │
│  │                                                                │     │
│  │  • Backup cifrado (AES-256-GCM, clave gestionada por          │     │
│  │    IberAgua, nunca por el proveedor)                           │     │
│  │  • Frecuencia: cada 6 horas (datos SCADA/Historian)           │     │
│  │                  diario (facturación, portal)                  │     │
│  │  • Retención: 365 días                                         │     │
│  │  • Inmutabilidad: Object Lock / WORM (Write Once Read Many)   │     │
│  │    → protección contra ransomware                              │     │
│  │  • Verificación: restauración de prueba mensual automatizada   │     │
│  │  • Transferencia: canal VPN IPsec dedicado                     │     │
│  └───────────────────────────────────────────────────────────────┘     │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

#### Cumplimiento de la Regla 3-2-1

| Requisito | Implementación |
|-----------|---------------|
| **3 copias** | Copia 1 (CPD Zaragoza) + Copia 2 (CPD Huesca) + Copia 3 (Cloud soberano) |
| **2 tipos de medio** | SAN fibra (Copia 1-2) + Object Storage cloud (Copia 3) + NAS SATA (Copia 2-bis) |
| **1 offsite** | Copia 3 en cloud soberano (mínimo 200 km del CPD principal) + Copia 2 en CPD Huesca (75 km) |

#### Plan de Recuperación ante Fallo Total del CPD Principal

**Escenario:** Destrucción completa del CPD de Zaragoza (incendio, inundación, ataque físico).

| Fase | Tiempo | Acción |
|------|--------|--------|
| **T+0** | 0 min | Detección automática de fallo por heartbeat perdido → alerta al equipo de guardia |
| **T+5 min** | 5 min | Activación del plan DRP (Disaster Recovery Plan); convocatoria del comité de crisis |
| **T+15 min** | 15 min | Failover automático del Historian SCADA al CPD Huesca (replicación síncrona → pérdida = 0 datos de proceso) |
| **T+30 min** | 30 min | Arranque de las VMs réplica del sistema SCADA/HMI en CPD Huesca; reconexión de PLCs de campo vía enlace WAN redundante |
| **T+60 min** | 1 h | Verificación de la operación SCADA desde CPD Huesca: lecturas de presión, caudal, calidad del agua |
| **T+90 min** | 1.5 h | Failover de la BBDD de facturación (MySQL semi-síncrono → pérdida máxima = última transacción no confirmada) |
| **T+120 min** | **2 h = RTO** | Sistema de control de presión operativo al 100% desde CPD Huesca |
| **T+4 h** | 4 h | Portal de clientes restaurado desde backup en CPD Huesca + CDN |
| **T+24 h** | 24 h | Evaluación de daños en CPD Zaragoza; inicio de reconstrucción o migración definitiva |

#### Pruebas de Recuperación

| Prueba | Frecuencia | Descripción |
|--------|------------|-------------|
| **Restauración de backup** | Mensual | Restaurar un backup aleatorio del cloud soberano en entorno de pruebas y verificar integridad (hash) |
| **Failover SCADA** | Trimestral | Simular caída del Historian primario → verificar conmutación automática al CPD Huesca en < 15 min |
| **DR completo (tabletop)** | Semestral | Ejercicio de simulación del comité de crisis: fallo total del CPD → seguir el runbook paso a paso |
| **DR completo (real)** | Anual | Ejecutar failover real de todos los sistemas al CPD Huesca durante ventana de mantenimiento; medir tiempos reales vs. RTO/RPO |
| **Verificación de inmutabilidad** | Mensual | Intentar eliminar/modificar un backup con Object Lock → verificar que el sistema lo impide |

---

## Conclusiones Generales

### Lecciones Aprendidas del Incidente

| Hallazgo | Causa Raíz | Acción Correctiva |
|----------|------------|-------------------|
| Exfiltración de 50 GB | Inyección SQL en el portal web (A03:2021) | Implementar consultas parametrizadas + WAF + SAST en CI/CD |
| Acceso a red OT desde TI | Ausencia de segmentación TI/OT (red plana) | Implementar modelo Purdue con IDMZ y data diode |
| Acceso VPN sin MFA | VPN con usuario/contraseña simples | Migrar a IPsec IKEv2 con EAP-TLS + FIDO2 como segundo factor |
| Manipulación de PLCs | PLCs accesibles desde red corporativa sin autenticación | Aislar en Nivel 1 Purdue; implementar autenticación OPC UA; firmware firmado |
| Sin plan de DR documentado | Falta de inversión en continuidad de negocio | Implementar estrategia 3-2-1 con CPD secundario y cloud soberano; ejercicios periódicos |

### Cumplimiento Normativo Post-Incidente

| Acción | Norma | Responsable | Plazo |
|--------|-------|-------------|-------|
| Notificación a AEPD | Art. 33 RGPD | DPO de IberAgua | ≤ 72 h desde detección |
| Notificación a clientes afectados | Art. 34 RGPD | DPO + Comunicación | Sin dilación indebida |
| Notificación a CCN-CERT | RD-ley 12/2018 | CISO | Inmediata |
| Denuncia penal | Art. 197 bis / 264 CP | Dirección Legal | Lo antes posible |
| Registro interno del incidente | Art. 33.5 RGPD | CISO | Continuo |
| Auditoría de seguridad post-incidente | ENS (RD 311/2022) | Auditor externo | 30 días |

---

## Referencias Normativas y Técnicas

### Normativa Legal

- **RGPD** — Reglamento (UE) 2016/679 del Parlamento Europeo y del Consejo, relativo a la protección de datos personales.
- **LOPDGDD** — Ley Orgánica 3/2018, de Protección de Datos Personales y garantía de los derechos digitales.
- **Directiva NIS** — Directiva (UE) 2016/1148 sobre seguridad de las redes y sistemas de información.
- **RD-ley 12/2018** — Transposición de la Directiva NIS al ordenamiento jurídico español.
- **ENS** — Esquema Nacional de Seguridad (Real Decreto 311/2022).
- **Ley de Enjuiciamiento Criminal (LECrim)** — Art. 588 bis a) y ss. sobre investigación tecnológica.
- **Código Penal** — Art. 197 bis (acceso ilícito a sistemas) y Art. 264 (daños informáticos).

### Estándares Técnicos

- **ISO/IEC 27037:2012** — Directrices para la identificación, recopilación, adquisición y preservación de evidencia digital.
- **ISO/IEC 27001:2022** — Sistema de gestión de seguridad de la información.
- **IEC 62443** — Seguridad en sistemas de automatización industrial y control (serie completa).
- **NIST SP 800-82** — Guide to Industrial Control Systems (ICS) Security.
- **NIST SP 800-61 Rev. 2** — Computer Security Incident Handling Guide.
- **OWASP Top 10 (2021)** — A03:2021 Injection.
- **OWASP ASVS v4.0** — Application Security Verification Standard.
- **RFC 3227** — Guidelines for Evidence Collection and Archiving.
- **RFC 3161** — Internet X.509 Public Key Infrastructure Time-Stamp Protocol.
- **MITRE ATT&CK for ICS** — Framework de tácticas y técnicas para sistemas de control industrial.

### Herramientas Referenciadas

| Categoría | Herramientas |
|-----------|-------------|
| Forense memoria | winpmem, LiME, Volatility 3 |
| Forense disco | FTK Imager, dc3dd, Autopsy |
| Captura de red | tcpdump, Wireshark, NetworkMiner |
| SAST | SonarQube, Semgrep, Checkmarx |
| DAST | OWASP ZAP, Burp Suite Pro |
| IDS/IPS industrial | Claroty, Nozomi Networks, Dragos |
| SIEM | Splunk, IBM QRadar, Elastic SIEM |
| WAF | ModSecurity (CRS), Cloudflare WAF, AWS WAF |
| PAM | CyberArk, Wallix, BeyondTrust |
| Backup | Veeam, Commvault, Acronis |

---

*Documento elaborado conforme a las Unidades Temáticas UT1-UT7 del módulo de Ciberseguridad.*  
*IberAgua Digital — Equipo de Respuesta a Incidentes*
