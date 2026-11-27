# HoneyWatch: herramientas, servicios y puertos

Honeypot educativo **de baja interacción**, escrito desde cero en Python. Imita servicios de red
reales para atraer atacantes, registra cada intento y lo muestra en un dashboard en tiempo real.

Acepta **una credencial señuelo** (`admin` / `HoneyWatch2026!`) para poder demostrar la cadena de
ataque completa. Detrás no hay ningún servicio real: el riesgo no cambia.

---

## 1. Herramientas y tecnologías utilizadas

### Lenguaje y librerías

| Herramienta | Tipo | Para qué se usa en el proyecto |
|---|---|---|
| **Python 3** | Lenguaje | Todo el proyecto |
| **socket** | Librería estándar | Abrir los puertos TCP y "conversar" con el atacante (servidores falsos) |
| **threading** | Librería estándar | Un hilo por servicio y un hilo por conexión, con tope de 200 conexiones simultáneas |
| **sqlite3** | Librería estándar | Base de datos donde se guarda cada intento (`data/honeywatch.db`), en modo WAL |
| **struct** | Librería estándar | Construir los paquetes binarios del protocolo MySQL |
| **hashlib** | Librería estándar | Recalcular el hash de la contraseña señuelo para validarla en MySQL |
| **urllib** | Librería estándar | Consultar la geolocalización (ip-api.com) y enviar alertas a Telegram |
| **ipaddress** | Librería estándar | Distinguir IPs privadas (red local) de IPs públicas |
| **argparse** | Librería estándar | Opciones de línea de comandos (`--alt-ports`, `--clear`, etc.) |
| **queue** | Librería estándar | Cola de IPs pendientes de geolocalizar en segundo plano |
| **Flask** (3.1.3, fijada) | Librería externa | Servidor web del dashboard y la API (`/api/stats`, `/api/attempts`) |

> **Flask** es la única dependencia externa (`requirements.txt`, versión fija). Todo lo demás viene
> incluido en Python.

### Frontend (dashboard)

| Herramienta | Para qué se usa |
|---|---|
| **HTML + CSS** | Interfaz del dashboard (`dashboard/templates/index.html`, `dashboard/static/style.css`) |
| **JavaScript (fetch)** | Consulta la API cada **2 segundos** para actualizar los datos en tiempo real |
| **Chart.js 4.4.1** | Gráficas de intentos por servicio y en el tiempo |

### Servicios externos (gratuitos)

| Servicio | Para qué se usa | ¿Obligatorio? |
|---|---|---|
| **ip-api.com** | Obtener país, ciudad, coordenadas e ISP de las IPs públicas (máx. 45 consultas/min) | No (las IPs locales se muestran como "Red local") |
| **Telegram Bot API** | Enviar alertas al celular cuando se detecta fuerza bruta | No (se activa con `HW_TELEGRAM_TOKEN` y `HW_TELEGRAM_CHAT`) |

### Herramientas para atacar en la fase roja

| Herramienta | Uso |
|---|---|
| **Nmap** | Escanear los puertos y ver cómo identifica los servicios falsos (`nmap -sV`) |
| **Hydra** | Fuerza bruta contra SSH, FTP y `wp-login.php` con diccionario |
| **WPScan** | Enumerar versión, plugins y usuarios de WordPress |
| **tcpdump** | Demostrar que FTP viaja en texto plano |
| **Cliente SSH** | `ssh admin@IP` |
| **Cliente FTP** | `ftp IP` |
| **Cliente MySQL** | `mysql -h IP -P 3307 -u admin -p` |
| **Navegador web** | Abrir `http://IP` (phpMyAdmin) o `http://IP/wp-login.php` (WordPress) |
| **`tools/simular_ataque.py`** | Script propio de respaldo: simula un bot contra las 5 trampas (incluye `xmlrpc.php` con 10 contraseñas en una sola petición) |

Los comandos completos de la fase roja están en [`ATAQUE.md`](ATAQUE.md).

---

## 2. Servicios simulados y puertos

| Servicio | Puerto real | Puerto alterno (`--alt-ports`) | Se hace pasar por | Qué captura | Respuesta al atacante |
|---|---|---|---|---|---|
| **SSH** | 22 | 2222 | `OpenSSH_8.2p1 Ubuntu-4ubuntu0.5` | Banner del cliente, clasificado por herramienta (libssh2, Paramiko, Go, PuTTY, OpenSSH), e inicio del intercambio de claves | Cierra la conexión (no hay autenticación) |
| **FTP** | 21 | 2121 | `vsFTPd 3.0.3` | Usuario y contraseña **en texto plano** y los comandos enviados | `530 Login incorrect.` / `230 Login successful.` con el señuelo |
| **HTTP** | 80 | 8888 | **phpMyAdmin 5.2.1** sobre `Apache/2.4.41 (Ubuntu)` y `PHP/7.4.3` (rutas `/`, `/phpmyadmin`, `/admin`...) | Ruta pedida, User-Agent, petición completa y usuario y contraseña del formulario | `#1045 - Acceso denegado` / panel de servidor falso con el señuelo |
| **WordPress** | 80 | 8888 | **WordPress 6.x** en español, en el mismo Apache (`/wp-login.php`, `/wp-admin`, `/xmlrpc.php`) | Usuario y contraseña del login y **todas** las contraseñas de un ataque masivo por `xmlrpc.php` (`system.multicall`) | Error de contraseña / XML-RPC `403` / Escritorio falso con el señuelo |
| **MySQL** | 3306 | 3307 | `MySQL 5.7.33-0ubuntu0.18.04.1` | Usuario y **hash** de la contraseña (MySQL no la envía en texto plano) | `Access denied` (error 1045); el señuelo se valida recalculando el hash |
| **Dashboard** | 5000 | 5000 | (servicio propio, no es trampa) | — | Panel web de monitoreo |

> **WordPress** comparte el puerto 80 con phpMyAdmin, como en un servidor real donde varias aplicaciones
> viven en el mismo Apache. La trampa decide cuál mostrar según la ruta pedida. Se eligió porque WordPress
> es el CMS más usado del mundo (~40 % de las webs) y por eso el más atacado por bots y herramientas como **WPScan**.
> `/wp-admin` redirige a `/wp-login.php` igual que el WordPress real.
>
> Si alguien se conecta y no envía datos, el intento se registra como **"posible escaneo de puertos"**.
>
> `nmap -sS` (SYN scan) **no** se detecta porque no completa la conexión TCP. Sí se detectan `-sV` y `-sT`.

### Credencial señuelo

Un honeypot que rechaza siempre no permite mostrar qué ocurre tras un login correcto, así que no se
puede demostrar la cadena completa de ataque. Por eso la combinación `admin` / `HoneyWatch2026!` se
acepta y devuelve una sesión falsa: Escritorio en WordPress, `230 Login successful` en FTP, página de
servidor en phpMyAdmin y validación por hash en MySQL.

Sigue sin haber servicio real detrás: la sesión no existe y ningún comando se ejecuta. El dashboard
marca esas filas en verde y las cuenta en el KPI de **credenciales válidas**.

En MySQL la comprobación es real: el cliente envía `SHA1(pass) XOR SHA1(salt + SHA1(SHA1(pass)))`, y
con el salt que el servidor envió se recalcula el mismo valor para el señuelo. Si coincide, se marca.

---

## 3. Arquitectura del proyecto
HoneyWatch/
├── main.py Arranca las 5 trampas + el dashboard
├── requirements.txt Dependencias (Flask, versión fija)
├── honeypot/
│ ├── base_trap.py Clase base: abre el socket, hilo por conexión, tope de 200, señuelo
│ ├── ssh_trap.py SSH falso
│ ├── ftp_trap.py FTP falso
│ ├── http_trap.py phpMyAdmin + WordPress falsos (puerto 80)
│ ├── mysql_trap.py MySQL falso (handshake binario real)
│ ├── logger.py SQLite en WAL + geolocalización + detección de fuerza bruta
│ ├── alerts.py Alertas por Telegram
│ └── mitigation.py Blocklist, reglas de firewall e informe desde la base
├── dashboard/
│ ├── app.py Flask: rutas /, /api/stats, /api/attempts, /api/health, Basic Auth opcional
│ ├── templates/index.html Interfaz del dashboard
│ └── static/style.css Estilos
├── data/
│ └── honeywatch.db Base de datos con los intentos (ignorada por git)
├── tools/
│ └── simular_ataque.py Atacante de prueba para la demo
└── evidencia/ Salidas de la fase roja (nmap, hydra, wpscan)

### Flujo de un ataque
Atacante ──► Puerto (22/21/80/3306) ──► Trap (servicio falso)
│
▼
logger.py → SQLite
│ │
ip-api.com ◄───┘ └───► ¿5+ intentos en 1 min? ──► Telegram
│
▼
Dashboard Flask (se actualiza cada 2 s)
│
▼
mitigation.py → blocklist + reglas nftables + informe

---

## 4. Base de datos (tabla `attempts`)

| Campo | Descripción |
|---|---|
| `id` | Identificador del intento |
| `timestamp` | Fecha y hora |
| `ip` / `src_port` | IP y puerto de origen del atacante |
| `dst_port` / `service` | Puerto y servicio atacado |
| `payload` | Lo que envió el atacante (máx. 4000 caracteres) |
| `username` / `password` | Credenciales capturadas |
| `valida` | `1` si la credencial coincidió con el señuelo |
| `country`, `country_code`, `city`, `lat`, `lon`, `isp` | Geolocalización (solo IPs públicas) |

La base se abre en **modo WAL** (`journal_mode=WAL`), que permite leer mientras se escribe: el
dashboard refresca cada 2 segundos y no se bloquea durante un ataque.

---

## 5. Detección de fuerza bruta

| Parámetro | Valor |
|---|---|
| Umbral | **5 intentos** desde la misma IP |
| Ventana | **1 minuto** |
| Enfriamiento | Máximo 1 alerta cada **5 minutos** por IP |

El control de enfriamiento va protegido con un cerrojo, para que dos intentos simultáneos no
disparen dos alertas.

---

## 6. Comandos de uso

```bash
pip install -r requirements.txt

python main.py                          # puertos reales (22, 21, 80, 3306)
python main.py --alt-ports              # puertos alternos (2222, 2121, 8888, 3307)
python main.py --clear                  # borra los registros anteriores

# Dashboard accesible desde otra PC, con autenticación
set HW_DASH_USER=admin
set HW_DASH_PASS=una_clave_larga
python main.py --alt-ports --dashboard-host 0.0.0.0

python tools/simular_ataque.py              # simular ataques contra esta PC
python tools/simular_ataque.py 192.168.1.50 # contra otra PC de la red

# Mitigación a partir de lo capturado
python -m honeypot.mitigation --blocklist   # IPs a bloquear
python -m honeypot.mitigation --nftables    # reglas nftables
python -m honeypot.mitigation --iptables    # reglas iptables
python -m honeypot.mitigation --informe     # informe Markdown con mapeo MITRE

Dashboard: http://127.0.0.1:5000

Sin HW_DASH_USER y HW_DASH_PASS el panel queda abierto. Conviene definirlas en cuanto se publique
fuera de 127.0.0.1.

## 7. Límites conocidos
nmap -sS no se detecta: no completa la conexión TCP.
SSH no entrega la contraseña: viaja cifrada tras el intercambio de claves.
MySQL solo entrega el hash, nunca la contraseña.
El honeypot nunca ejecuta comandos; no hay post-explotación ni alta interacción.
La geolocalización depende de un servicio externo y gratuito, limitado a 45 consultas por minuto.
El bloqueo generado por mitigation.py no se aplica solo: hay que cargarlo en el firewall.
8. Aviso ético
Proyecto con fines educativos. Solo debe usarse en una red propia o con autorización. Los
servicios son falsos: nunca ejecutan comandos ni dan acceso real a ningún sistema. Los ataques de la
fase roja se lanzan únicamente contra máquinas propias en red local.

