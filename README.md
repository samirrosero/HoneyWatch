# HoneyWatch

Laboratorio de seguridad en tres fases sobre un honeypot de baja interacción escrito en Python:
**atacar, detectar y mitigar**. Imita SSH, FTP, phpMyAdmin, WordPress y MySQL, registra cada intento
en tiempo real y convierte lo capturado en medidas de bloqueo.

Proyecto académico. Todos los ataques se lanzan contra máquinas propias en red local.

---

## Las tres fases

| Fase | Qué hace | Dónde |
|---|---|---|
| **Roja** | nmap, Hydra, WPScan y cliente MySQL contra un objetivo vulnerable | [`ATAQUE.md`](ATAQUE.md) |
| **Azul** | HoneyWatch captura, geolocaliza, alerta y muestra en el dashboard | este repositorio |
| **Verde** | fail2ban, TLS, allowlist, `xmlrpc.php` deshabilitado, `mitigation.py` | [`MITIGACION.md`](MITIGACION.md) |

El resultado se mide con un delta: mismos ataques antes y después de aplicar los controles.

## Qué demuestra

- Que un honeypot de baja interacción identifica herramienta, credenciales y rutas rastreadas sin
  riesgo de compromiso.
- Que las credenciales capturadas alimentan un bloqueo real y verificable.
- Que los controles aplicados reducen los intentos útiles y eliminan las credenciales válidas.

## Servicios simulados

| Servicio | Puerto real | Alterno | Se hace pasar por |
|---|---|---|---|
| SSH | 22 | 2222 | OpenSSH 8.2p1 Ubuntu, clasifica el cliente por herramienta |
| FTP | 21 | 2121 | vsFTPd 3.0.3, captura credenciales en claro |
| HTTP | 80 | 8888 | phpMyAdmin 5.2.1 sobre Apache y PHP |
| WordPress | 80 | 8888 | WordPress 6.x, incluido `xmlrpc.php` con `system.multicall` |
| MySQL | 3306 | 3307 | MySQL 5.7.33, handshake binario real |

Detalle completo en [`HERRAMIENTAS.md`](HERRAMIENTAS.md).

## Credencial señuelo

Un honeypot que rechaza siempre no permite demostrar la cadena completa de ataque. Por eso se acepta
una única combinación:

```
admin / HoneyWatch2026!
```

Devuelve una sesión falsa (Escritorio en WordPress, `230` en FTP, página de servidor en phpMyAdmin,
validación por hash en MySQL). Detrás no hay servicio real: ningún comando se ejecuta. El dashboard
marca esas filas en verde.

## Inicio rápido

```bash
pip install -r requirements.txt
python main.py --alt-ports
```

Dashboard: **http://127.0.0.1:5000**

Para publicarlo con autenticación:

```powershell
$env:HW_DASH_USER = "admin"
$env:HW_DASH_PASS = "una_clave_larga"
python main.py --alt-ports --dashboard-host 0.0.0.0
```

Alertas al móvil, opcionales:

```powershell
$env:HW_TELEGRAM_TOKEN = "..."
$env:HW_TELEGRAM_CHAT = "..."
```

## Mitigación

```bash
python -m honeypot.mitigation --informe     # informe Markdown con mapeo MITRE
python -m honeypot.mitigation --blocklist   # IPs a bloquear
python -m honeypot.mitigation --nftables    # reglas nftables
```

Opciones: `--min-intentos N` (umbral, 5 por defecto), `--excluir IP ...`, `--db RUTA`.

## Arquitectura

```
Atacante ──► puerto ──► trampa falsa ──► logger ──► SQLite (WAL)
                                            │            │
                              ip-api.com ◄──┘            ▼
                          ¿5+ intentos en 1 min? ──► Telegram
                                            │
                                            ▼
                                    dashboard Flask
                                            │
                                            ▼
                            mitigation.py ──► blocklist / firewall
```

## Estructura

```
main.py                  arranque de trampas y dashboard
honeypot/                trampas, registro, alertas, mitigación
dashboard/               panel web y API
tools/                   atacante de prueba y verificación MySQL
evidencia/               salidas de la fase roja
```

## Documentación

- [`ATAQUE.md`](ATAQUE.md) — fase roja, comandos y evidencia
- [`MITIGACION.md`](MITIGACION.md) — controles y verificación
- [`DOCUMENTACION.md`](DOCUMENTACION.md) — recorrido del código
- [`HERRAMIENTAS.md`](HERRAMIENTAS.md) — servicios, puertos y dependencias

## Límites

- `nmap -sS` no se detecta: no completa la conexión TCP.
- SSH y MySQL no entregan la contraseña en claro; SSH la cifra, MySQL envía un hash.
- No hay post-explotación: ninguna trampa ejecuta comandos.
- El FTP negocia el canal de control pero no abre el de datos.
- El bloqueo generado es local; no protege otros equipos de la red.
- La geolocalización depende de un servicio externo gratuito limitado a 45 consultas por minuto.

## Aviso ético

Fines educativos. Solo debe usarse en red propia o con autorización. Los servicios son falsos: nunca
dan acceso real a ningún sistema.