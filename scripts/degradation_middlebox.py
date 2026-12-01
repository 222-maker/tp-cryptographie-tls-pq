"""Proxy TCP de laboratoire, sans terminaison TLS.

Modèle d'intolérance : le premier enregistrement ClientHello ne doit pas
dépasser 1460 octets (en-tête TLS compris). Ce n'est pas un filtre IP et les
recv() ne sont jamais interprétés comme des segments TCP. La segmentation
effective est vérifiée séparément dans le pcap côté client.
"""
import json
import select
import socket
import socketserver
import struct
import threading
from datetime import datetime, timezone
from pathlib import Path

LIMIT = 1460
LOCK = threading.Lock()
EVENTS = Path("/tls/results/degradation/middlebox_events.jsonl")


def receive_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("enregistrement TLS incomplet")
        data += chunk
    return data


def first_record(sock):
    header = receive_exact(sock, 5)
    size = int.from_bytes(header[3:5], "big")
    if header[0] != 22 or size > 16384 or size < 4:
        raise ValueError("premier enregistrement handshake attendu")
    data = header + receive_exact(sock, size)
    if data[5] != 1:
        raise ValueError("ClientHello attendu")
    return data


def relay(left, right):
    peers = {left: right, right: left}
    while peers:
        readable, _, _ = select.select(list(peers), [], [], 10)
        if not readable:
            return
        for source in readable:
            data = source.recv(65536)
            if not data:
                peers[source].shutdown(socket.SHUT_WR)
                del peers[source]
            else:
                peers[source].sendall(data)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(6)
        try:
            record = first_record(client)
            mode = self.server.mode
            action = mode if len(record) > LIMIT else "pass"
            with LOCK:
                with EVENTS.open("a", encoding="utf-8") as f:
                    f.write(json.dumps({"date_utc": datetime.now(timezone.utc).isoformat(),
                                        "client_port": self.client_address[1],
                                        "listen_port": self.server.server_address[1],
                                        "record_bytes": len(record), "limit": LIMIT,
                                        "action": action}) + "\n")
            if action == "rst":
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
            if action == "drop":
                # Trou noir applicatif : TCP acquitte, mais aucun octet TLS
                # n'est transmis au serveur. Attendre la fermeture du client.
                while client.recv(4096):
                    pass
                return
            with socket.create_connection(("127.0.0.1", 4449), timeout=6) as backend:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                backend.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                backend.sendall(record)
                relay(client, backend)
        except (OSError, EOFError, ValueError):
            # Inclut les sondes TCP sans ClientHello et les fermetures du pair.
            return


class Proxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_proxies():
    EVENTS.parent.mkdir(parents=True, exist_ok=True)
    EVENTS.write_text("", encoding="utf-8")
    proxies = []
    for port, mode in [(4446, "pass"), (4447, "rst"), (4448, "drop")]:
        server = Proxy(("0.0.0.0", port), Handler)
        server.mode = mode
        threading.Thread(target=server.serve_forever, daemon=True).start()
        proxies.append(server)
    return proxies
