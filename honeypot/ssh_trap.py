"""
HoneyWatch - ssh_trap.py
SSH falso: envia el banner de un OpenSSH real, registra el banner del cliente
(clasificando la herramienta) y lo que envie despues, y cierra.
"""

from honeypot.base_trap import BaseTrap, to_text

SSH_BANNER = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"

# El banner del cliente delata con que ataca
HERRAMIENTAS = (
    ("libssh2", "libreria libssh2 (Hydra, bots de fuerza bruta)"),
    ("paramiko", "Paramiko (script en Python)"),
    ("Go", "cliente escrito en Go (bot)"),
    ("PuTTY", "PuTTY (persona en Windows)"),
    ("OpenSSH", "cliente OpenSSH (persona)"),
)


class SSHTrap(BaseTrap):
    service = "SSH"

    def interact(self, conn, addr, result):
        conn.sendall(SSH_BANNER)

        data = b""
        try:
            while len(data) < 4096:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                data += chunk
                # Con el banner del cliente + su KEXINIT ya tenemos suficiente
                if b"\n" in data and len(data) > 64:
                    break
        finally:
            text = to_text(data)
            client_banner = text.split("\n")[0].strip() if text.startswith("SSH-") else None
            if client_banner:
                herramienta = next((desc for clave, desc in HERRAMIENTAS
                                    if clave.lower() in client_banner.lower()),
                                   "desconocida")
                resto = text[len(client_banner):][:1500]
                result["payload"] = (f"Cliente: {client_banner}\n"
                                     f"Herramienta probable: {herramienta}\n{resto}")
            else:
                result["payload"] = text