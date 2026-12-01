"""Serveurs réservés à la section 7.3 ; aucun port publié sur l'hôte."""
import signal
import subprocess
import time
from degradation_middlebox import start_proxies


def main():
    processes = []
    proxies = []
    def stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    try:
        for port, group in [(4443, "X25519MLKEM768"), (4444, "X25519"), (4445, "P-256"),
                            (4449, "X25519MLKEM768:X25519:P-256")]:
            path = "/tls/certs/ecdsa-p256/"
            processes.append(subprocess.Popen([
                "openssl", "s_server", "-accept", str(port), "-tls1_3",
                "-groups", group, "-cert", path + "leaf.crt",
                "-key", path + "leaf.key", "-cert_chain", path + "intermediate.crt",
                "-quiet", "-www"], stdin=subprocess.DEVNULL))
        proxies = start_proxies()
        while all(p.poll() is None for p in processes):
            time.sleep(.2)
        raise RuntimeError("Un serveur TLS s'est arrêté")
    except KeyboardInterrupt:
        pass
    finally:
        for proxy in proxies:
            proxy.shutdown()
            proxy.server_close()
        for p in processes:
            if p.poll() is None:
                p.terminate()
        for p in processes:
            p.wait(timeout=5)


if __name__ == "__main__":
    main()
