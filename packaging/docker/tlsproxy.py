"""TLS terminator: LAN TLS on the published port -> the loopback console."""
import socket, ssl, sys, threading, time
from pathlib import Path

data, port = Path(sys.argv[1]), int(sys.argv[2])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(data / "lan.crt", data / "lan.key")
UPSTREAM = ("127.0.0.1", 7777)
# The console itself speaks TLS on loopback: the upstream leg is re-encrypted
# and verified against the deployment CA.
UPSTREAM_CTX = ssl.create_default_context(cafile=str(data / "ca.crt"))

def pipe(src, dst):
    try:
        while True:
            chunk = src.recv(65536)
            if not chunk:
                break
            dst.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def connect_upstream():
    # The terminator listens before the console is ready; retry briefly
    # instead of failing the first requests.
    for _ in range(40):
        try:
            return socket.create_connection(UPSTREAM, timeout=5)
        except OSError:
            time.sleep(0.5)
    raise OSError('upstream did not come up')


def handle(conn):
    upstream = None
    try:
        raw = connect_upstream()
        upstream = UPSTREAM_CTX.wrap_socket(raw, server_hostname="localhost")
        threading.Thread(target=pipe, args=(conn, upstream), daemon=True).start()
        pipe(upstream, conn)
    except OSError:
        pass
    finally:
        for sock in (conn, upstream):
            try:
                if sock is not None:
                    sock.close()
            except OSError:
                pass

with socket.create_server(("0.0.0.0", port)) as srv:
    while True:
        conn, _ = srv.accept()
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
        except ssl.SSLError:
            conn.close()
            continue
        threading.Thread(target=handle, args=(tls,), daemon=True).start()
