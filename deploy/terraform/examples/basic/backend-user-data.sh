#!/bin/bash
# Example test backend. Not for production.
set -euo pipefail
mkdir -p /srv/www
echo "hello from the nfsync example backend $(hostname)" > /srv/www/index.html

cat > /etc/systemd/system/backend-http.service <<'UNIT'
[Unit]
Description=example backend (plain HTTP on 8080)
[Service]
ExecStart=/usr/bin/python3 -m http.server 8080 --directory /srv/www
DynamicUser=yes
Restart=always
[Install]
WantedBy=multi-user.target
UNIT

cat > /usr/local/bin/pp2-echo.py <<'PY'
# HTTP server on 8081 that requires a PROXY protocol v2 header and answers
# with the source address it carries.
import socket, socketserver, struct
SIG = b"\r\n\r\n\x00\r\nQUIT\n"
class H(socketserver.StreamRequestHandler):
    def handle(self):
        hdr = self.rfile.read(16)
        if len(hdr) < 16 or hdr[:12] != SIG:
            self.wfile.write(b"HTTP/1.0 400 Bad Request\r\n\r\nno PROXY v2 header\n"); return
        fam, ln = hdr[13], struct.unpack("!H", hdr[14:16])[0]
        body = self.rfile.read(ln)
        if fam == 0x11:
            src = socket.inet_ntop(socket.AF_INET, body[0:4])
        elif fam == 0x21:
            src = socket.inet_ntop(socket.AF_INET6, body[0:16])
        else:
            src = "local"
        while self.rfile.readline() not in (b"\r\n", b"\n", b""):
            pass
        msg = ("client=%s via=%s\n" % (src, self.client_address[0])).encode()
        self.wfile.write(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % len(msg) + msg)
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
S(("0.0.0.0", 8081), H).serve_forever()
PY

cat > /etc/systemd/system/backend-pp2.service <<'UNIT'
[Unit]
Description=example backend (PROXY v2 echo on 8081)
[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/pp2-echo.py
DynamicUser=yes
Restart=always
[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now backend-http.service backend-pp2.service
