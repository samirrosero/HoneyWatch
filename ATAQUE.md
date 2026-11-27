# Fase roja: ataque controlado

Documento de la fase ofensiva del laboratorio. Todos los ataques se lanzan contra
máquinas propias, en red local, sin exposición a internet.

## 0. Alcance y autorización

| Elemento | Valor |
|---|---|
| Objetivo vulnerable | VM Ubuntu `192.168.0.149` (propia, snapshot previo) |
| Objetivo de detección | HoneyWatch en la máquina Windows, puertos alternos |
| Autorización | Red propia del hogar, sin servicios de terceros |
| Ventana | Sesión única, documentada con hora de inicio y fin |

Antes de empezar: snapshot de la VM. Si algo se rompe, se restaura y se repite.

## 1. Preparación del objetivo

En la VM Ubuntu, servicios reales y deliberadamente débiles:

```bash
sudo apt update && sudo apt install -y openssh-server vsftpd apache2 php mysql-server
# WordPress con xmlrpc habilitado y credenciales flojas
```

`/etc/ssh/sshd_config`: `PermitRootLogin yes`, `PasswordAuthentication yes`.
`/etc/vsftpd.conf`: `anonymous_enable=YES`, `local_enable=YES`.

Usuario de prueba: `admin`, contraseña `HoneyWatch2026!` (la misma del señuelo,
para poder comparar ambas fases).

## 2. Reconocimiento

```bash
nmap -sV -p- 192.168.0.149 -oN evidencia/01-nmap.txt
nmap -sV -p 2222,2121,8888,3307 <IP_WINDOWS> -oN evidencia/01b-nmap-honeypot.txt
```

**Qué demuestra:** identificación de servicios y versiones. Contra la VM obtienes
los servicios reales; contra HoneyWatch obtienes los banners falsos con el mismo
aspecto. Comparar ambos archivos es la primera evidencia de que el engaño funciona.

**Qué registra HoneyWatch:** una fila por puerto, con payload
`(conexion sin datos - posible escaneo de puertos)`.

## 3. Fuerza bruta de credenciales

Diccionario de 50 claves de uso real, con la buena en medio:

```bash
printf '%s\n' 123456 password 12345678 qwerty 12345 123456789 admin root toor \
  letmein 1234 monkey dragon baseball iloveyou trustno1 sunshine master welcome \
  shadow princess football charlie aa123456 donald password1 qwerty123 zxcvbnm \
  raspberry oracle postgres test guest user pi docker kubernetes jenkins \
  HoneyWatch2026! changeme default pass 000000 111111 abc123 \
  > evidencia/dicc.txt
```

**SSH:**

```bash
hydra -l admin -P evidencia/dicc.txt -t 4 ssh://192.168.0.149 -o evidencia/02-ssh.txt
hydra -l admin -P evidencia/dicc.txt -t 4 -s 2222 ssh://<IP_WINDOWS> -o evidencia/02b-ssh-honeypot.txt
```

**FTP:**

```bash
hydra -l admin -P evidencia/dicc.txt -t 4 ftp://192.168.0.149 -o evidencia/03-ftp.txt
hydra -l admin -P evidencia/dicc.txt -t 4 -s 2121 ftp://<IP_WINDOWS> -o evidencia/03b-ftp-honeypot.txt
```

**Qué demuestra:** el mismo diccionario encuentra la clave en el servicio real
(Hydra reporta `password: HoneyWatch2026!`) y en el honeypot también, porque el
señuelo está en la lista.

## 4. Aplicación web

**Enumeración de WordPress:**

```bash
wpscan --url http://192.168.0.149/ --enumerate u,vp --output evidencia/04-wpscan.txt
```

Si no tienes wpscan (es Ruby), usa el ataque XML-RPC propio:

```bash
python tools/simular_ataque.py <IP_WINDOWS> --alt-ports --rondas 1
```

**Login:**

```bash
hydra -l admin -P evidencia/dicc.txt -s 8888 <IP_WINDOWS> http-post-form \
  "/wp-login.php:log=^USER^&pwd=^PASS^:S=Escritorio" -o evidencia/05-wp.txt
```

**Qué demuestra:** WPScan revela versión, plugins y usuarios en la VM. Contra el
honeypot, el multicall prueba las 50 claves en **una sola petición** y el login
normal confirma la buena.

## 5. Base de datos

```bash
mysql -h 192.168.0.149 -u admin -p          # clave: HoneyWatch2026!
mysql -h <IP_WINDOWS> -P 3307 -u admin -p   # el servidor es falso: niega igual
```

**Qué demuestra:** MySQL expuesto sin restricción de host. En el honeypot el
acceso también se niega, pero el hash enviado por el cliente coincide con el
esperado y la fila queda marcada como válida.

## 6. Registro de evidencia

```
evidencia/
├── 01-nmap.txt              01b-nmap-honeypot.txt
├── 02-ssh.txt               02b-ssh-honeypot.txt
├── 03-ftp.txt               03b-ftp-honeypot.txt
├── 04-wpscan.txt            05-wp.txt
└── dicc.txt
```

Captura de pantalla del dashboard con las filas en verde. Hora de inicio y fin
en el informe.

## 7. Mapa de la fase

| Ataque | Herramienta | Trampa | Técnica MITRE |
|---|---|---|---|
| Barrido de puertos | nmap | las cinco | T1595.001 |
| Fuerza bruta SSH | hydra | SSH | T1110.001 |
| Credenciales en claro | hydra + tcpdump | FTP | T1040 |
| Enumeración de CMS | wpscan | WordPress | T1592.002 |
| Fuerza bruta por API | xmlrpc multicall | WordPress | T1110.003 |
| Acceso directo a BD | mysql client | MySQL | T1190 |

## 8. Límites conocidos

- `nmap -sS` no se detecta: no completa la conexión TCP.
- SSH no entrega la contraseña, viaja cifrada.
- El honeypot nunca ejecuta comandos; no hay post-explotación.
- El tráfico no sale a internet: no hay botnets reales.