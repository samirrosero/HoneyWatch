# Fase verde: mitigación

Documento de la fase de corrección. Cada ataque de [`ATAQUE.md`](ATAQUE.md) tiene aquí su control y
su forma de verificación. La mitigación se demuestra con el **delta**: mismo ataque, antes y después.

## 1. Método

1. Correr la fase roja completa y guardar la evidencia en `evidencia/`.
2. Generar la línea base con `python -m honeypot.mitigation --informe > evidencia/informe-antes.md`.
3. Aplicar los controles de la sección 3.
4. Repetir **exactamente** los mismos comandos de la fase roja.
5. Generar `evidencia/informe-despues.md` y comparar.

Mismos comandos, misma duración, mismo diccionario. Si cambia algo, la comparación no vale.

## 2. Qué se mide

| Métrica | Antes | Después |
|---|---|---|
| Intentos registrados | | |
| Credenciales válidas capturadas | | |
| IPs bloqueadas por el firewall | 0 | |
| Tiempo hasta cortar la fuerza bruta | | |
| Puertos expuestos en el `nmap` | | |

El resultado esperado no es "cero ataques" —los ataques siguen llegando—, sino **menos intentos
útiles y ninguna credencial válida**.

## 3. Controles por servicio

### SSH

```bash
sudo apt install -y fail2ban
sudo tee /etc/fail2ban/jail.d/sshd.local >/dev/null <<'EOF'
[sshd]
enabled = true
maxretry = 3
findtime = 10m
bantime = 1h
EOF
sudo systemctl restart fail2ban
```

En `/etc/ssh/sshd_config`:

```
PasswordAuthentication no
PermitRootLogin prohibit-password
MaxAuthTries 3
AllowUsers admin
LoginGraceTime 20
```

**Verificación:** repetir `hydra`. Debe cortar a los 3 intentos, la IP queda en `fail2ban-client
status sshd` y `ssh admin@IP` pide clave, no contraseña.

**Caso real:** regreSSHion, CVE-2024-6387, RCE como root en OpenSSH anterior a 9.8. Mitigación:
actualizar a 9.8p1 y `LoginGraceTime 0` como paliativo.

### FTP

```bash
sudo apt install -y vsftpd
# en /etc/vsftpd.conf
anonymous_enable=NO
local_enable=YES
ssl_enable=YES
force_local_logins_ssl=YES
```

**Verificación:** `tcpdump -A -i any port 21` durante un login. La contraseña ya no debe verse en
claro; el cliente tiene que negociar TLS.

**Caso real:** FTP transmite credenciales en texto plano por diseño. Cualquiera con acceso al
segmento de red las lee con `tcpdump`.

### HTTP y phpMyAdmin

```apache
<Directory /var/www/html/phpmyadmin>
    Require ip 192.168.0.0/24
    AuthType Basic
    AuthName "phpMyAdmin"
    AuthUserFile /etc/apache2/.htpasswd
    Require valid-user
</Directory>
```

Renombrar la ruta (`/pma-x7k2`) y actualizar phpMyAdmin.

**Verificación:** repetir el acceso desde fuera de la subred: debe dar 403. Desde dentro, pide
credenciales antes de llegar al formulario.

**Caso real:** CVE-2018-12613, LFI en phpMyAdmin 4.8.0–4.8.1 que permite leer archivos y ejecutar
código. Mitigación: actualizar y restringir por IP.

### WordPress

```bash
# Deshabilitar xmlrpc.php desde Apache
sudo tee /etc/apache2/conf-available/disable-xmlrpc.conf >/dev/null <<'EOF'
<Files xmlrpc.php>
    Require all denied
</Files>
EOF
sudo a2enconf disable-xmlrpc && sudo systemctl reload apache2
```

Además: limitar intentos de login con un plugin, 2FA en las cuentas administradoras, ocultar la
versión (`remove_action('wp_head','wp_generator')`) y desactivar la enumeración de usuarios.

**Verificación:** `wpscan --url ... --enumerate u` no debe listar usuarios. El multicall a
`xmlrpc.php` debe devolver 403.

**Caso real:** las campañas de fuerza bruta por `xmlrpc.php` con `system.multicall` prueban cientos
de contraseñas por petición y esquivan los límites del login normal. Deshabilitarlo es el control
estándar.

### MySQL

```
bind-address = 127.0.0.1
require_secure_transport = ON
skip-name-resolve
```

Y usuarios con host restringido:

```sql
CREATE USER 'app'@'192.168.0.%' IDENTIFIED BY '...';
REVOKE ALL ON *.* FROM 'app'@'192.168.0.%';
GRANT SELECT, INSERT, UPDATE ON app_db.* TO 'app'@'192.168.0.%';
```

**Verificación:** `nmap -sV -p 3306 IP` desde fuera de la red local: el puerto debe estar filtrado.

**Caso real:** el 3306 expuesto es vector de entrada de ransomware: se entra con `root` sin clave y
se cifra la base. Mitigación: bind local, claves fuertes, respaldos fuera de línea.

### Firewall y bloqueo automático

`honeypot/mitigation.py` lee la base del honeypot y propone bloquear toda IP con 5 o más intentos
(`--min-intentos N`) o que haya usado la credencial señuelo. Loopback nunca se bloquea; usa
`--excluir` para tu propia PC, el router o la IP de la máquina donde aplicas las reglas.

```bash
python -m honeypot.mitigation --informe > evidencia/informe-antes.md
python -m honeypot.mitigation --blocklist > evidencia/bloqueo.txt
python -m honeypot.mitigation --nftables --excluir 192.168.0.1 > evidencia/bloqueo.nft
```

En la VM Linux, con una copia de la base (`honeywatch.db`) y el repositorio:

```bash
sudo nft -f <(python3 -m honeypot.mitigation --nftables --db honeywatch.db --excluir 192.168.0.1)
```

El script borra y recrea la tabla `inet honeypot`, así que se puede repetir sin duplicar reglas.
Para que se actualice solo:

```bash
sudo crontab -e
*/10 * * * * cd /ruta/HoneyWatch && python3 -m honeypot.mitigation --nftables | nft -f -
```

**Verificación:** `nft list set inet honeypot bloqueadas` muestra las IPs; desde una IP bloqueada
`nc -zv IP 2222` da timeout.

## 4. Antes y después

Rellenar con los datos reales de las dos corridas:

| Ataque | Antes | Después | Reducción |
|---|---|---|---|
| Barrido `nmap` | puertos abiertos | puertos filtrados | |
| Hydra SSH | clave encontrada en N intentos | baneado a los 3 | |
| Hydra FTP | clave encontrada | TLS obligatorio | |
| XML-RPC multicall | 10 claves en 1 petición | 403 | |
| MySQL directo | acceso al handshake | filtrado | |

## 5. Límites

- Fail2ban bloquea por IP; un atacante con rotación de IP vuelve a entrar.
- Deshabilitar `xmlrpc.php` rompe la app móvil de WordPress si se usa.
- El bloqueo generado por HoneyWatch es local: no protege otros equipos de la red.
- Los controles se aplican sobre la VM de laboratorio, no sobre un servidor en producción.