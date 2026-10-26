#!/bin/bash
set -e

GROUP="${GROUP:-X25519MLKEM768}"
CERT="${CERT_FILE:-/tls/certs/server.crt}"
KEY="${KEY_FILE:-/tls/certs/server.key}"
PORT="${SERVER_PORT:-4433}"
EXTRA_OPTS="${EXTRA_SERVER_OPTS:-}"

echo "[SERVER] Démarrage du serveur TLS 1.3 OpenSSL..."
echo "[SERVER] OpenSSL Version: $(openssl version)"
echo "[SERVER] Port: $PORT | Groupe(s): $GROUP"
echo "[SERVER] Certificat: $CERT"

# Boucle pour redémarrer le serveur à chaque session ou maintenir en continu
# s_server avec -www permet de servir une réponse HTTP statique avec les détails de session TLS
while true; do
    echo "[SERVER] Écoute sur le port $PORT..."
    openssl s_server \
        -accept "$PORT" \
        -tls1_3 \
        -cert "$CERT" \
        -key "$KEY" \
        -groups "$GROUP" \
        -www \
        $EXTRA_OPTS
    echo "[SERVER] Connexion traitée ou arrêt. Redémarrage dans 1s..."
    sleep 1
done
