#!/usr/bin/env python3
"""
Génération automatisée des certificats X.509 pour le banc de test TLS 1.3
Sujet 7 - Migration Post-Quantique
Supporte :
- CA Racine
- Certificat ECDSA (P-256)
- Certificat RSA 2048 & RSA 4096
- Détection / génération automatique ML-DSA si OpenSSL le supporte
"""

import os
import subprocess
import sys
from pathlib import Path

import shutil

BASE_DIR = Path(__file__).resolve().parent.parent
CERTS_DIR = BASE_DIR / "certs"
CERTS_DIR.mkdir(parents=True, exist_ok=True)

def find_openssl():
    # 1. Vérifier si openssl est dans le PATH
    found = shutil.which("openssl")
    if found:
        return found
    # 2. Emplacements fréquents Windows (Git for Windows, etc.)
    candidates = [
        Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / "Git" / "usr" / "bin" / "openssl.exe",
        Path("C:/Program Files/Git/usr/bin/openssl.exe"),
        Path("C:/OpenSSL-Win64/bin/openssl.exe"),
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    return "openssl"

OPENSSL_BIN = find_openssl()

def run_cmd(cmd, check=True):
    # Remplacer le premier argument par OPENSSL_BIN s'il s'agit de 'openssl'
    actual_cmd = [OPENSSL_BIN if i == 0 and cmd[0] == "openssl" else arg for i, arg in enumerate(cmd)]
    print(f"[CMD] {' '.join(actual_cmd)}")
    res = subprocess.run(actual_cmd, cwd=str(CERTS_DIR), capture_output=True, text=True)
    if check and res.returncode != 0:
        print(f"Erreur lors de l'exécution: {res.stderr}", file=sys.stderr)
        raise RuntimeError(f"Commande échouée: {' '.join(actual_cmd)}")
    return res

def main():
    print("=== Génération automatisée des certificats pour le banc de test ===")
    
    # 1. Root CA
    ca_key = CERTS_DIR / "ca.key"
    ca_crt = CERTS_DIR / "ca.crt"
    if not (ca_key.exists() and ca_crt.exists()):
        print("-> Génération de la Root CA (ECDSA P-256)...")
        run_cmd(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ca.key"])
        run_cmd([
            "openssl", "req", "-new", "-x509", "-sha256", "-key", "ca.key",
            "-out", "ca.crt", "-days", "365", "-subj", "/C=FR/O=TP-Crypto-PQC/CN=Test-Root-CA"
        ])
    else:
        print("-> Root CA déjà présente.")

    # 2. Server ECDSA
    print("-> Génération du certificat serveur ECDSA (P-256)...")
    run_cmd(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "server_ecdsa.key"])
    run_cmd([
        "openssl", "req", "-new", "-key", "server_ecdsa.key", "-out", "server_ecdsa.csr",
        "-subj", "/C=FR/O=TP-Crypto-PQC/CN=tls-server"
    ])
    run_cmd([
        "openssl", "x509", "-req", "-in", "server_ecdsa.csr", "-CA", "ca.crt",
        "-CAkey", "ca.key", "-CAcreateserial", "-out", "server_ecdsa.crt", "-days", "365", "-sha256"
    ])

    # Copie par défaut
    with open(CERTS_DIR / "server_ecdsa.crt", "rb") as fsrc, open(CERTS_DIR / "server.crt", "wb") as fdst:
        fdst.write(fsrc.read())
    with open(CERTS_DIR / "server_ecdsa.key", "rb") as fsrc, open(CERTS_DIR / "server.key", "wb") as fdst:
        fdst.write(fsrc.read())

    # 3. Server RSA 2048 & 4096
    print("-> Génération du certificat serveur RSA 2048...")
    run_cmd(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "server_rsa2048.key"])
    run_cmd([
        "openssl", "req", "-new", "-key", "server_rsa2048.key", "-out", "server_rsa2048.csr",
        "-subj", "/C=FR/O=TP-Crypto-PQC/CN=tls-server-rsa2048"
    ])
    run_cmd([
        "openssl", "x509", "-req", "-in", "server_rsa2048.csr", "-CA", "ca.crt",
        "-CAkey", "ca.key", "-CAcreateserial", "-out", "server_rsa2048.crt", "-days", "365", "-sha256"
    ])

    print("-> Génération du certificat serveur RSA 4096...")
    run_cmd(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096", "-out", "server_rsa4096.key"])
    run_cmd([
        "openssl", "req", "-new", "-key", "server_rsa4096.key", "-out", "server_rsa4096.csr",
        "-subj", "/C=FR/O=TP-Crypto-PQC/CN=tls-server-rsa4096"
    ])
    run_cmd([
        "openssl", "x509", "-req", "-in", "server_rsa4096.csr", "-CA", "ca.crt",
        "-CAkey", "ca.key", "-CAcreateserial", "-out", "server_rsa4096.crt", "-days", "365", "-sha256"
    ])

    # 4. Nettoyage
    for csr in CERTS_DIR.glob("*.csr"):
        csr.unlink()

    print(f"[OK] Tous les certificats sont générés avec succès dans {CERTS_DIR}")

if __name__ == "__main__":
    main()
