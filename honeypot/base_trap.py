"""
HoneyWatch - base_trap.py
Clase base para todos los servidores falsos. Cada trap solo implementa
`interact()`, que define como "conversa" con el atacante.
"""

import socket
import sys
import threading
from datetime import datetime

from honeypot import logger

# Tope de conexiones atendidas a la vez. Sin esto, un escaneo agresivo o un
# Hydra con muchas tareas crea miles de hilos y el proceso se arrastra.
MAX_CONCURRENT = 200
_slots = threading.BoundedSemaphore(MAX_CONCURRENT)

# Unica combinacion que "entra". Sirve para demostrar la cadena completa de
# ataque; detras no hay servicio real, asi que el riesgo no cambia.
ACEPTADAS = {("admin", "HoneyWatch2026!")}


class BaseTrap(threading.Thread):
    service = "GENERIC"

    def __init__(self, port, host="0.0.0.0", timeout=15):
        super().__init__(daemon=True, name=f"{self.service}-trap")
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = None
        self.ready = threading.Event()   # se activa cuando el bind termina (ok o error)
        self.error = None

    # ------------------------------------------------------------------
    def run(self):
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if sys.platform == "win32":
                # Evita que otro proceso "robe" el puerto en Windows
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind((self.host, self.port))
            self.sock.listen(50)
        except OSError as e:
            self.error = e
            if self.sock:
                try:
                    self.sock.close()
                except OSError:
                    pass
            self.ready.set()
            return

        self.ready.set()
        try:
            while True:
                try:
                    conn, addr = self.sock.accept()
                except OSError:
                    break
                if not _slots.acquire(blocking=False):
                    try:
                        conn.close()
                    except OSError:
                        pass
                    continue
                threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()
        finally:
            try:
                self.sock.close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    def _handle(self, conn, addr):
        ip, src_port = addr[0], addr[1]
        conn.settimeout(self.timeout)
        result = {"payload": "", "username": None, "password": None}

        try:
            self.interact(conn, addr, result)
        except (socket.timeout, ConnectionError, OSError):
            pass  # el atacante cerro o no envio nada: igual lo registramos
        except Exception as e:
            result["payload"] += f"\n[error interno: {e}]"
        finally:
            try:
                conn.close()
            except OSError:
                pass
            _slots.release()

        if not result["payload"].strip():
            result["payload"] = "(conexion sin datos - posible escaneo de puertos)"

        # Un trap puede cambiar la etiqueta por peticion (ej. HTTP -> WordPress)
        service = result.pop("service", None) or self.service
        # Un trap puede reportar la IP real (ej. visitante que llega por un tunel)
        ip = result.pop("ip", None) or ip
        # Un trap puede marcar que la credencial coincidio con el señuelo
        valida = result.pop("valida", False)

        try:
            logger.log_attempt(ip=ip, src_port=src_port, dst_port=self.port,
                               service=service, valida=valida, **result)
        except Exception as e:
            print(f"[!] no se pudo registrar el intento: {e}")

        creds = f"  user={result['username']!r} pass={result['password']!r}" \
            if result["username"] is not None else ""
        marca = " <== VALIDA" if valida else ""
        print(f"[{datetime.now():%H:%M:%S}] [{service:<5}] {ip}:{src_port} -> :{self.port}{creds}{marca}")

    # ------------------------------------------------------------------
    def interact(self, conn, addr, result):
        """Implementado por cada trap. Rellena result['payload'], ['username'], ['password']."""
        raise NotImplementedError

    def stop(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass


# ----------------------------------------------------------------------
# Utilidades compartidas
# ----------------------------------------------------------------------
def to_text(data: bytes) -> str:
    """Convierte bytes a texto legible; lo no imprimible se muestra como \\xNN."""
    out = []
    for b in data:
        if 32 <= b < 127 or b in (9, 10, 13):
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def recv_line(conn, max_len=1024) -> bytes:
    """Lee hasta un salto de linea (para protocolos de texto como FTP)."""
    buf = b""
    while not buf.endswith(b"\n") and len(buf) < max_len:
        chunk = conn.recv(1)
        if not chunk:
            break
        buf += chunk
    return buf