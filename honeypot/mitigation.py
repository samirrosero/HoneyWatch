"""
HoneyWatch - mitigation.py
Fase verde: convierte lo capturado por el honeypot en medidas de defensa.

Uso:
    python -m honeypot.mitigation --informe      # informe Markdown con mapeo MITRE
    python -m honeypot.mitigation --blocklist    # IPs a bloquear, una por linea
    python -m honeypot.mitigation --nftables     # reglas listas para `nft -f`

Opciones:
    --db RUTA            leer otra base (ej. una copia llevada a la VM Linux)
    --min-intentos N     intentos minimos para bloquear una IP (default: 5)
    --excluir IP [IP..]  IPs que nunca se bloquean (ej. tu propia PC o el router)

Una IP entra en la lista de bloqueo si hizo N o mas intentos, o si uso la
credencial señuelo (eso indica que ya tiene la clave buena). Las direcciones
de loopback nunca se bloquean: son el propio equipo o el tunel de Cloudflare.
"""

import argparse
import ipaddress
import os
import sqlite3
import sys
from datetime import datetime

from honeypot.logger import BRUTE_THRESHOLD, DB_PATH

# Tecnica MITRE ATT&CK asociada a cada trampa (coincide con ATAQUE.md)
MITRE = {
    "SSH": [("T1110.001", "Fuerza bruta: adivinar contrasenas")],
    "FTP": [("T1110.001", "Fuerza bruta: adivinar contrasenas"),
            ("T1040", "Captura de trafico: credenciales en claro")],
    "HTTP": [("T1110.001", "Fuerza bruta: adivinar contrasenas"),
             ("T1190", "Explotar aplicacion expuesta (phpMyAdmin)")],
    "WordPress": [("T1592.002", "Enumeracion de software (CMS)"),
                  ("T1110.003", "Fuerza bruta masiva via xmlrpc.php")],
    "MySQL": [("T1190", "Acceso directo a base de datos expuesta")],
}
ESCANEO = ("T1595.001", "Barrido de puertos")
MARCA_ESCANEO = "(conexion sin datos"

# Control principal de cada servicio (detalle en MITIGACION.md)
CONTROLES = {
    "SSH": "fail2ban (3 intentos), PasswordAuthentication no, MaxAuthTries 3",
    "FTP": "anonymous_enable=NO, TLS obligatorio (force_local_logins_ssl=YES)",
    "HTTP": "phpMyAdmin restringido por IP + autenticacion basica, ruta renombrada",
    "WordPress": "xmlrpc.php denegado, limite de intentos, 2FA, sin enumeracion de usuarios",
    "MySQL": "bind-address=127.0.0.1, usuarios con host restringido, TLS",
}


# ----------------------------------------------------------------------------
# Lectura de la base
# ----------------------------------------------------------------------------
def _connect(db_path):
    if not os.path.exists(db_path):
        sys.exit(f"[!] No existe la base de datos: {db_path}\n"
                 f"    Ejecuta primero main.py o indica otra con --db")
    # Solo lectura: no interfiere con el honeypot si esta corriendo
    uri = "file:" + db_path.replace("\\", "/") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _ip_valida(texto):
    """Devuelve el objeto ip_address, o None si no es una IP (no se inserta en nft)."""
    try:
        return ipaddress.ip_address(texto)
    except ValueError:
        return None


def candidatos(conn, min_intentos, excluir=()):
    """IPs a bloquear con el motivo. Ordenadas de mas a menos intentos."""
    excluir = {str(ip) for ip in (_ip_valida(e) for e in excluir) if ip}
    rows = conn.execute(
        """SELECT ip, COUNT(*) AS intentos, SUM(valida) AS validas,
                  GROUP_CONCAT(DISTINCT service) AS servicios,
                  MIN(timestamp) AS primero, MAX(timestamp) AS ultimo,
                  MAX(country) AS pais
           FROM attempts GROUP BY ip ORDER BY intentos DESC"""
    ).fetchall()

    salida = []
    for r in rows:
        ip = _ip_valida(r["ip"])
        if ip is None or ip.is_loopback or str(ip) in excluir:
            continue
        motivos = []
        if r["intentos"] >= min_intentos:
            motivos.append(f"{r['intentos']} intentos")
        if r["validas"]:
            motivos.append("uso la credencial señuelo")
        if motivos:
            salida.append({**dict(r), "ip": str(ip), "version": ip.version,
                           "motivo": ", ".join(motivos)})
    return salida


# ----------------------------------------------------------------------------
# Salidas
# ----------------------------------------------------------------------------
def blocklist(ips):
    return "\n".join(c["ip"] for c in ips) + ("\n" if ips else "")


def nftables(ips):
    """Script idempotente: borra y recrea la tabla, asi sirve para el cron."""
    v4 = [c["ip"] for c in ips if c["version"] == 4]
    v6 = [c["ip"] for c in ips if c["version"] == 6]

    def _set(nombre, tipo, elems):
        cuerpo = f"    set {nombre} {{\n        type {tipo}\n"
        if elems:  # nft no acepta "elements = { }" vacio
            cuerpo += "        elements = { " + ", ".join(elems) + " }\n"
        return cuerpo + "    }\n"

    return (
        f"# Generado por HoneyWatch {datetime.now():%Y-%m-%d %H:%M:%S} - {len(ips)} IPs\n"
        "add table inet honeypot\n"
        "delete table inet honeypot\n"
        "table inet honeypot {\n"
        + _set("bloqueadas", "ipv4_addr", v4)
        + _set("bloqueadas6", "ipv6_addr", v6)
        + "    chain input {\n"
          "        type filter hook input priority -10; policy accept;\n"
          "        iif \"lo\" accept\n"
          "        ip saddr @bloqueadas drop\n"
          "        ip6 saddr @bloqueadas6 drop\n"
          "    }\n"
          "}\n"
    )


def _duracion(primero, ultimo):
    fmt = "%Y-%m-%d %H:%M:%S"
    seg = int((datetime.strptime(ultimo, fmt) - datetime.strptime(primero, fmt)).total_seconds())
    return f"{seg // 60} min {seg % 60} s" if seg >= 60 else f"{seg} s"


def informe(conn, ips, min_intentos):
    q = lambda sql, *a: conn.execute(sql, a).fetchall()  # noqa: E731
    total, unicas, validas, primero, ultimo = q(
        "SELECT COUNT(*), COUNT(DISTINCT ip), COALESCE(SUM(valida), 0), "
        "MIN(timestamp), MAX(timestamp) FROM attempts")[0]

    md = [f"# Informe HoneyWatch\n",
          f"Generado: {datetime.now():%Y-%m-%d %H:%M:%S}  ",
          f"Periodo capturado: {primero or '-'} a {ultimo or '-'}\n"]

    if not total:
        md.append("Sin intentos registrados.")
        return "\n".join(md) + "\n"

    escaneos = q("SELECT COUNT(*) FROM attempts WHERE payload LIKE ?", MARCA_ESCANEO + "%")[0][0]
    con_cred = q("SELECT COUNT(*) FROM attempts WHERE username IS NOT NULL")[0][0]

    md += ["## Metricas\n",
           "| Metrica | Valor |", "|---|---|",
           f"| Intentos registrados | {total} |",
           f"| Intentos con credenciales | {con_cred} |",
           f"| Credenciales validas capturadas | {validas} |",
           f"| Conexiones sin datos (escaneo) | {escaneos} |",
           f"| IPs unicas | {unicas} |",
           f"| IPs a bloquear (>= {min_intentos} intentos o señuelo) | {len(ips)} |",
           ""]

    md += ["## Por servicio y tecnica MITRE\n",
           "| Servicio | Intentos | Validas | Tecnicas | Control recomendado |",
           "|---|---|---|---|---|"]
    for r in q("SELECT service, COUNT(*) AS c, SUM(valida) AS v FROM attempts "
               "GROUP BY service ORDER BY c DESC"):
        tecnicas = "<br>".join(f"{t} {d}" for t, d in MITRE.get(r["service"], []))
        md.append(f"| {r['service']} | {r['c']} | {r['v'] or 0} | {tecnicas or '-'} "
                  f"| {CONTROLES.get(r['service'], '-')} |")
    if escaneos:
        md.append(f"| (escaneo) | {escaneos} | - | {ESCANEO[0]} {ESCANEO[1]} "
                  f"| firewall, puertos filtrados |")
    md.append("")

    md += ["## IPs a bloquear\n"]
    if ips:
        md += ["| IP | Pais | Intentos | Servicios | Duracion del ataque | Motivo |",
               "|---|---|---|---|---|---|"]
        for c in ips:
            md.append(f"| {c['ip']} | {c['pais'] or '-'} | {c['intentos']} | "
                      f"{(c['servicios'] or '').replace(',', ', ')} | "
                      f"{_duracion(c['primero'], c['ultimo'])} | {c['motivo']} |")
    else:
        md.append("Ninguna IP supera el umbral.")
    md.append("")

    md += ["## Credenciales mas probadas\n",
           "| Usuario | Contrasena | Servicio | Veces | Valida |", "|---|---|---|---|---|"]
    for r in q("SELECT username, password, service, COUNT(*) AS c, MAX(valida) AS v "
               "FROM attempts WHERE username IS NOT NULL "
               "GROUP BY username, password, service ORDER BY c DESC LIMIT 15"):
        cel = lambda s: (s or "").replace("|", "\\|")  # noqa: E731
        md.append(f"| {cel(r['username'])} | {cel(r['password'])} | {r['service']} "
                  f"| {r['c']} | {'si' if r['v'] else ''} |")

    return "\n".join(md) + "\n"


# ----------------------------------------------------------------------------
def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m honeypot.mitigation",
                                description="HoneyWatch - fase de mitigacion")
    modo = p.add_mutually_exclusive_group(required=True)
    modo.add_argument("--informe", action="store_true", help="informe Markdown")
    modo.add_argument("--blocklist", action="store_true", help="IPs a bloquear")
    modo.add_argument("--nftables", action="store_true", help="reglas nftables")
    p.add_argument("--db", default=DB_PATH, help="ruta de honeywatch.db")
    p.add_argument("--min-intentos", type=int, default=BRUTE_THRESHOLD,
                   help=f"intentos para bloquear una IP (default: {BRUTE_THRESHOLD})")
    p.add_argument("--excluir", nargs="*", default=[], metavar="IP",
                   help="IPs que nunca se bloquean")
    a = p.parse_args(argv)

    # Salida UTF-8 tambien al redirigir a archivo en Windows
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    with _connect(a.db) as conn:
        ips = candidatos(conn, max(1, a.min_intentos), a.excluir)
        if a.informe:
            sys.stdout.write(informe(conn, ips, a.min_intentos))
        elif a.blocklist:
            sys.stdout.write(blocklist(ips))
        else:
            sys.stdout.write(nftables(ips))


if __name__ == "__main__":
    main()
