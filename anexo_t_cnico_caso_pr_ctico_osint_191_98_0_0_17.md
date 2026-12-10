# Anexo Técnico de Laboratorio: Análisis OSINT sobre el Bloque `191.98.0.0/17`

**Complemento práctico del póster:** *Geolocalización y Análisis de Direcciones IP mediante OSINT*

**Autores:** María José Arcila Cano, Mariana Montoya Sepúlveda, Sebastián López Osorno

**Fecha de recolección de datos:** 10 de diciembre de 2026

## 1. Propósito de este anexo

Este documento presenta la evidencia empírica y el paso a paso técnico ejecutado para validar la metodología propuesta en el póster. Se tomó como caso de estudio el bloque de red real **`191.98.0.0/17`** (32 768 direcciones IPv4) asignado en Colombia, contrastando la información administrativa de registro frente al comportamiento real y la distribución geográfica de sus *hosts* activos.

## 2. Ejecución por fases de la metodología

### Fase 1: Registro y Enrutamiento (WHOIS LACNIC y BGP)

* **Comando ejecutado:** `whois -h whois.lacnic.net 191.98.0.0`

* **Cruce de enrutamiento:** Hurricane Electric BGP Toolkit (`bgp.he.net/net/191.98.0.0/17`)

**Datos extraídos:**

* **Prefijo CIDR:** `191.98.0.0/17` (Estado: `allocated`)

* **Sistema Autónomo (ASN):** `AS13489`

* **Titular del bloque:** UNE EPM TELECOMUNICACIONES S.A. (`CO-EPME1-LACNIC`)

* **Domicilio registrado:** Carrera 48 # 20-45, Rivana Business Park, Medellín, Antioquia (`CO`)

![Consulta WHOIS en LACNIC para el bloque 191.98.0.0/17](images/evidencia_1a_whois_lacnic.png)
*Figura A1. Salida en terminal de la consulta WHOIS en `whois.lacnic.net`, evidenciando la titularidad de UNE EPM Telecomunicaciones S.A. y su sede administrativa en Medellín.*

![Validación de enrutamiento BGP en Hurricane Electric](images/evidencia_1b_bgp_he.png)
*Figura A2. Validación de enrutamiento BGP en Hurricane Electric (`AS13489`) confirmando la delegación oficial del prefijo `191.98.0.0/17` en Colombia.*

**Hallazgo técnico:**

El domicilio administrativo en Medellín corresponde exclusivamente a la sede corporativa del proveedor de servicios de internet (ISP), no a la ubicación geográfica de los usuarios finales conectados dentro de este rango.

### Fase 2: Geolocalización y Resolución Inversa (IPinfo y rDNS)

* **Herramienta consultada:** IPinfo (`191.98.0.0/17`) y registros PTR (rDNS)

**Datos extraídos:**

* **Densidad de uso:** 19 554 direcciones IP activas en los últimos 90 días (distribuidas en 127 de las 128 subredes `/24`).

* **Subdivisión geográfica real:** Al inspeccionar direcciones individuales del bloque, los registros rDNS y las bases GeoIP ubican los *hosts* en múltiples ciudades del país, destacando:

  * **Pereira (Risaralda):** `191.98.8.41` y `191.98.73.5` (rDNS: `pei-191-98-...une.net.co`).

  * **Ibagué (Tolima):** `191.98.16.44` y `191.98.16.129` (rDNS: `pei-191-98-xvi-...une.net.co`).

![Resumen de actividad y prefijo en IPinfo](images/evidencia_2_ipinfo.png)
*Figura A3. Perfil de actividad del rango `191.98.0.0/17` en IPinfo mostrando la densidad de direcciones activas por subred `/24`.*

**Hallazgo técnico:**

Un mismo bloque CIDR registrado en Medellín se enruta dinámicamente hacia nodos regionales en distintas ciudades. El rDNS aporta pistas sobre la cabecera regional del operador (`pei-`), pero confirma que la geolocalización comercial ofrece únicamente un área probable.

### Fase 3: Contexto de Servicios y Reputación (Shodan y GreyNoise)

#### A. Superficie expuesta en Shodan (`net:191.98.0.0/17`)

* **Total de dispositivos indexados:** 589 *hosts* activos.

* **Puertos predominantes:**

  * Puerto `7547` (325 resultados): Protocolo **TR-069 (CWMP)** utilizado por operadores para la gestión remota de módems/routers domésticos (CPE).

  * Puertos `80` (67), `554` RTSP (61) y `37777` (41): Interfaces web y transmisión de video asociadas a grabadores DVR Dahua y cámaras IP Hikvision.

![Resultados de dispositivos y puertos expuestos en Shodan](images/evidencia_3_shodan.png)
*Figura A4. Búsqueda en Shodan sobre el bloque `191.98.0.0/17`, evidenciando equipos ubicados en Pereira e Ibagué y la exposición predominante del puerto `7547` (TR-069).*

#### B. Inteligencia de amenazas en GreyNoise (`191.98.0.0/17`)

* **Actividad detectada:** 8 direcciones IP del bloque observadas realizando escaneos hacia destinos en Estados Unidos, España, Panamá, Israel y Países Bajos.

* **Análisis individual de la IP `191.98.73.5` (Pereira):**

  * **Clasificación:** `SUSPICIOUS` (10 sesiones registradas entre el 1 y el 10 de diciembre de 2026).

  * **Huella de dispositivo (*Fingerprint*):** `Matches fingerprint for Smart TV`.

  * **Indicadores de anonimización:** `VPN: False` | `Tor: False`.

![Listado de IPs escáner detectadas en GreyNoise](images/evidencia_4a_greynoise_lista.png)
*Figura A5. Detección de direcciones IP con actividad de escaneo dentro del bloque `191.98.0.0/17` en GreyNoise.*

![Detalle técnico de la IP 191.98.73.5 en GreyNoise](images/evidencia_4b_greynoise_detalle.png)
*Figura A6. Análisis individual de `191.98.73.5` (Pereira, Risaralda) mostrando clasificación sospechosa, huella de Smart TV y ausencia de VPN o Tor.*

**Hallazgo técnico:**

El análisis de contexto evita falsas atribuciones. Aunque `191.98.73.5` genera tráfico sospechoso hacia el exterior sin usar VPN ni Tor, su firma corresponde a un televisor inteligente (*Smart TV*) en una red residencial (`AS13489`). Esto sugiere un dispositivo IoT comprometido dentro de una red doméstica, más que un atacante operando directamente desde esa ubicación.

### Fase 4: Síntesis Probatoria y Alcance Legal

1. **Alcance OSINT alcanzado:** Se determinó con certeza el operador (`AS13489`), la región probable (`Pereira` / `Ibagué`), el tipo de servicio (residencial/IoT) y el vector técnico (`TR-069` / `Smart TV`).

2. **Límite de individualización:** Ninguna fuente abierta entrega el nombre, cédula o dirección postal del suscriptor del servicio en la fecha `2026-12-09`. Conforme a la **Ley 1581 de 2012** (Colombia), dicha correlación exige los registros internos de asignación (DHCP/CGNAT) del ISP solicitados mediante orden de autoridad competente.