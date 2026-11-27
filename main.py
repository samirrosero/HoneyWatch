"""
HoneyWatch - main.py
Arranca todos los traps en paralelo (un hilo por servicio) y el dashboard web.

Uso:
    python main.py                 # puertos reales: 22, 21, 80, 3306
    python main.py --alt-ports     # puertos alternos: 2222, 2121, 8888, 3307
    python main.py --clear         # borra los registros antes de empezar
    python main.py --no-dashboard  # solo captura, sin panel web
"""

import argparse
import atexit
import logging
import socket
import threading

from dashboard.app import create_app
from honeypot import logger
from honeypot.ftp_trap import FTPTrap
from honeypot.http_trap import HTTPTrap
from honeypot.mysql_trap import MySQLTrap
from honeypot.ssh_trap import SSHTrap

TRAPS = [
    # (clase, puerto real, puerto alterno)
    (SSHTrap, 22, 2222),
    (FTPTrap, 21, 2121),
    (HTTPTrap, 80, 8888),
    (MySQLTrap, 3306, 3307),
]

# Servicios que comparten puerto con otra trampa. Se declaran aqui para no
# cablear el caso concreto de HTTP dentro del bucle.
EXTRA_SERVICES = {
    HTTPTrap: ("WordPress",),
}

BANNER = r"""
  _   _                       __        __    _       _
 | | | | ___  _ __   ___ _   _\ \      / /_ _| |_ ___| |__
 | |_| |/ _ \| '_ \ / _ \ | | |\ \ /\ / / _` | __/ __| '_ \
 |  _  | (_) | | | |  __/ |_| | \ V  V / (_| | || (__| | | |
 |_| |_|\___/|_| |_|\___|\__, |  \_/\_/ \__,_|\__\___|_| |_|
                         |___/   Honeypot educativo - solo uso local
"""


def _port_free(host, port):
    """True si el puerto se puede reservar ahora mismo."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def main():
    parser = argparse.ArgumentParser(description="HoneyWatch honeypot")
    parser.add_argument("--alt-ports", action="store_true",
                        help="usar puertos alternos (2222, 2121, 8888, 3307)")
    parser.add_argument("--host", default="0.0.0.0",
                        help="interfaz donde escuchan los traps (default: todas)")
    parser.add_argument("--dashboard-host", default="127.0.0.1",
                        help="interfaz del dashboard (default: solo esta PC)")
    parser.add_argument("--dashboard-port", type=int, default=5000)
    parser.add_argument("--no-dashboard", action="store_true",
                        help="no levantar el panel web, solo capturar")
    parser.add_argument("--clear", action="store_true",
                        help="borrar registros anteriores")
    args = parser.parse_args()

    print(BANNER)
    logger.init_db()
    if args.clear:
        logger.clear_db()
        print("[*] Registros anteriores borrados")

    # Comprobar el puerto del dashboard antes de levantar nada, para no dejar
    # los traps arriba y morir despues con un error confuso
    if not args.no_dashboard and not _port_free(args.dashboard_host, args.dashboard_port):
        print(f"[!] El puerto {args.dashboard_port} del dashboard esta ocupado. "
              f"Usa --dashboard-port o --no-dashboard")
        return

    traps = []
    status = []

    def _shutdown():
        for t in traps:
            t.stop()

    atexit.register(_shutdown)

    for trap_cls, real_port, alt_port in TRAPS:
        port = alt_port if args.alt_ports else real_port
        trap = trap_cls(port=port, host=args.host)
        trap.start()
        traps.append(trap)
        trap.ready.wait(timeout=3)

        if trap.error:
            print(f"[!] {trap.service:<5} puerto {port:<5} NO disponible: {trap.error}")
            status.append({"service": trap.service, "port": port, "active": False})
        else:
            print(f"[+] {trap.service:<5} escuchando en {args.host}:{port}")
            status.append({"service": trap.service, "port": port, "active": True})

        for extra in EXTRA_SERVICES.get(trap_cls, ()):
            if not trap.error:
                print(f"    + {extra} en el mismo puerto")
            status.append({"service": extra, "port": port, "active": not trap.error})

    if not any(s["active"] for s in status):
        print("\n[!] Ningun trap pudo arrancar. Prueba con --alt-ports")
        return

    from honeypot import alerts
    print("[+] Alertas Telegram: activas" if alerts.is_configured()
          else "[-] Alertas Telegram: desactivadas (configura HW_TELEGRAM_TOKEN y HW_TELEGRAM_CHAT)")

    if args.no_dashboard:
        print("\n[*] Modo sin dashboard. Esperando conexiones... (Ctrl+C para salir)\n")
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
    else:
        print(f"\n[*] Dashboard: http://"
              f"{args.dashboard_host if args.dashboard_host != '0.0.0.0' else '127.0.0.1'}"
              f":{args.dashboard_port}")
        print("[*] Esperando conexiones... (Ctrl+C para salir)\n")

        logging.getLogger("werkzeug").setLevel(logging.ERROR)  # no ensuciar la consola
        app = create_app(trap_status=status)
        try:
            app.run(host=args.dashboard_host, port=args.dashboard_port,
                    debug=False, use_reloader=False, threaded=True)
        except KeyboardInterrupt:
            pass

    _shutdown()
    print("\n[*] HoneyWatch detenido.")


if __name__ == "__main__":
    main()