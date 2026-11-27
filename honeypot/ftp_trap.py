"""
HoneyWatch - ftp_trap.py
FTP falso (imita vsFTPd). Acepta USER/PASS y captura las credenciales.
Responde "Login incorrect" salvo que el par coincida con el señuelo, en cuyo
caso abre una sesion falsa para poder demostrar la cadena completa.
"""

from honeypot.base_trap import ACEPTADAS, BaseTrap, recv_line, to_text

MAX_COMMANDS = 20


class FTPTrap(BaseTrap):
    service = "FTP"

    def interact(self, conn, addr, result):
        log = []
        logged = False
        try:
            conn.sendall(b"220 (vsFTPd 3.0.3)\r\n")

            for _ in range(MAX_COMMANDS):
                line = recv_line(conn)
                if not line:
                    break
                text = to_text(line).strip()
                log.append(text)
                cmd, _, arg = text.partition(" ")
                cmd = cmd.upper()

                if cmd == "USER":
                    result["username"] = arg
                    conn.sendall(b"331 Please specify the password.\r\n")
                elif cmd == "PASS":
                    result["password"] = arg
                    if (result.get("username"), arg) in ACEPTADAS:
                        logged = True
                        result["valida"] = True
                        conn.sendall(b"230 Login successful.\r\n")
                    else:
                        conn.sendall(b"530 Login incorrect.\r\n")
                elif cmd == "SYST":
                    conn.sendall(b"215 UNIX Type: L8\r\n")
                elif cmd == "FEAT":
                    conn.sendall(b"211-Features:\r\n EPRT\r\n EPSV\r\n PASV\r\n UTF8\r\n211 End\r\n")
                elif cmd == "QUIT":
                    conn.sendall(b"221 Goodbye.\r\n")
                    break
                elif logged:
                    # Comandos de sesion ya autenticada
                    if cmd == "PWD":
                        conn.sendall(b'257 "/" is the current directory\r\n')
                    elif cmd == "TYPE":
                        conn.sendall(b"200 Switching to Binary mode.\r\n")
                    elif cmd == "PASV":
                        conn.sendall(b"227 Entering Passive Mode (127,0,0,1,196,20).\r\n")
                    elif cmd == "LIST":
                        conn.sendall(b"150 Here comes the directory listing.\r\n"
                                     b"226 Directory send OK.\r\n")
                    else:
                        conn.sendall(b"200 Always in UTF8 mode.\r\n")
                else:
                    conn.sendall(b"530 Please login with USER and PASS.\r\n")
        finally:
            result["payload"] = "\n".join(log)