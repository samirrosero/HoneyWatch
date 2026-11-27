import hashlib
import socket
import sqlite3
import struct


def scramble(pw, salt):
    s1 = hashlib.sha1(pw).digest()
    s2 = hashlib.sha1(s1).digest()
    s3 = hashlib.sha1(salt + s2).digest()
    return bytes(a ^ b for a, b in zip(s1, s3))


s = socket.create_connection(("127.0.0.1", 3307), timeout=5)

cab = b""
while len(cab) < 4:
    cab += s.recv(4 - len(cab))
largo = int.from_bytes(cab[:3], "little")
body = b""
while len(body) < largo:
    body += s.recv(largo - len(body))

pos = body.index(b"\x00", 1) + 1 + 4
salt1 = body[pos:pos + 8]
pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10
salt2 = body[pos:pos + 12]
salt = salt1 + salt2
print("salt reconstruido:", salt.hex(), "largo:", len(salt))

pw = scramble(b"HoneyWatch2026!", salt)
user = b"admin"
payload = (struct.pack("<I", 0x000FA685) + struct.pack("<I", 16777216) + b"\x21"
           + b"\x00" * 23 + user + b"\x00" + bytes([len(pw)]) + pw
           + b"mysql_native_password\x00")
s.sendall(struct.pack("<I", len(payload))[:3] + b"\x01" + payload)
print("respuesta:", s.recv(1024)[13:].decode(errors="replace").strip())
s.close()

c = sqlite3.connect("data/honeywatch.db")
print(c.execute("select id, service, username, valida from attempts "
                "order by id desc limit 2").fetchall())